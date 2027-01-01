use std::collections::VecDeque;
use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tracing::{info, warn};

/// Severity level of a tool action — determines whether confirmation is needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Severity {
    /// Read-only, always allowed.
    Info,
    /// Potentially modifies state (clicks, key presses). Configurable gate.
    Normal,
    /// Destructive (shell command, clipboard write). Always gated if enabled.
    Dangerous,
}

/// A single audit log entry.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditEntry {
    pub id: u64,
    pub session_id: String,
    pub tool: String,
    pub args: serde_json::Value,
    pub result: serde_json::Value,
    pub duration_ms: u64,
    pub timestamp: String,
}

/// Ring-buffer audit log.
pub struct AuditLog {
    entries: Mutex<VecDeque<AuditEntry>>,
    capacity: usize,
    next_id: AtomicU64,
}

impl AuditLog {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
            next_id: AtomicU64::new(1),
        }
    }

    pub async fn record(&self, session_id: &str, tool: &str, args: &serde_json::Value, result: &serde_json::Value, duration_ms: u64) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let timestamp = chrono::Utc::now().to_rfc3339();
        let entry = AuditEntry {
            id,
            session_id: session_id.to_string(),
            tool: tool.to_string(),
            args: crate::audit::redact_json_value(args),
            result: crate::audit::redact_json_value(result),
            duration_ms,
            timestamp,
        };
        let mut entries = self.entries.lock().await;
        if entries.len() >= self.capacity {
            entries.pop_front();
        }
        entries.push_back(entry);
        id
    }

    pub async fn recent(&self, n: usize) -> Vec<AuditEntry> {
        let entries = self.entries.lock().await;
        entries.iter().rev().take(n).cloned().collect()
    }
}

/// Sandbox — checks paths, commands, and network hosts against allowlists.
pub struct Sandbox {
    pub enabled: bool,
    pub allowed_paths: Vec<String>,
    pub allowed_network: Vec<String>,
    pub allowed_commands: Vec<String>,
}

impl Sandbox {
    pub fn new(enabled: bool, allowed_paths: Vec<String>, allowed_network: Vec<String>, allowed_commands: Vec<String>) -> Self {
        Self { enabled, allowed_paths, allowed_network, allowed_commands }
    }

    pub fn check_command(&self, command: &str) -> Result<(), String> {
        if !self.enabled || self.allowed_commands.is_empty() {
            return Ok(());
        }
        let cmd_name = command.split_whitespace().next().unwrap_or("");
        if self.allowed_commands.iter().any(|a| cmd_name == a || command.starts_with(a)) {
            return Ok(());
        }
        Err(format!("Command '{}' is not in the allowed commands list", cmd_name))
    }

    pub fn check_network(&self, host: &str) -> Result<(), String> {
        if !self.enabled || self.allowed_network.is_empty() {
            return Ok(());
        }
        if self.allowed_network.iter().any(|pattern| {
            if pattern.starts_with("*.") {
                host.ends_with(&pattern[1..])
            } else {
                host == pattern.as_str()
            }
        }) {
            return Ok(());
        }
        Err(format!("Host '{}' is not in the network allowlist", host))
    }

    pub fn check_path(&self, path: &str) -> Result<(), String> {
        if !self.enabled || self.allowed_paths.is_empty() {
            return Ok(());
        }
        let canonical = std::path::Path::new(path);
        if self.allowed_paths.iter().any(|p| canonical.starts_with(p)) {
            return Ok(());
        }
        Err(format!("Path '{}' is not in the allowed paths list", path))
    }
}

/// Rate limiter — enforces a maximum number of actions per time window.
pub struct RateLimiter {
    enabled: bool,
    max_actions: u32,
    window_secs: u64,
    timestamps: Mutex<VecDeque<Instant>>,
}

impl RateLimiter {
    pub fn new(enabled: bool, max_actions: u32, window_secs: u64) -> Self {
        Self { enabled, max_actions, window_secs, timestamps: Mutex::new(VecDeque::new()) }
    }

    pub async fn check(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        let mut timestamps = self.timestamps.lock().await;
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(self.window_secs);

        while timestamps.front().map_or(false, |t| *t < cutoff) {
            timestamps.pop_front();
        }

        if timestamps.len() as u32 >= self.max_actions {
            let oldest = timestamps.front().copied().unwrap();
            let retry_after = (oldest + Duration::from_secs(self.window_secs)).saturating_duration_since(now);
            return Err(format!("Rate limit exceeded. Max {} actions per {}s. Retry after {}ms.",
                self.max_actions, self.window_secs, retry_after.as_millis()));
        }

        timestamps.push_back(now);
        Ok(())
    }
}

/// Confirmation gate — intercepts destructive actions and prompts the user.
/// Safe for MCP stdio transport: never reads from a piped stdin (which carries JSON-RPC).
pub struct ConfirmationGate {
    pub enabled: bool,
}

impl ConfirmationGate {
    pub const fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    /// Returns true if the action is approved.
    pub async fn confirm(&self, tool: &str, args: &serde_json::Value, severity: &Severity) -> bool {
        if !self.enabled || *severity == Severity::Info {
            return true;
        }

        // Never read from piped stdin (e.g. MCP stdio JSON-RPC transport) — doing so would
        // deadlock or corrupt the protocol stream. Try /dev/tty on Unix when interactive,
        // otherwise deny safely and instruct the user.
        if !std::io::stdin().is_terminal() {
            #[cfg(unix)]
            {
                use std::io::{BufRead, Write};
                if let Ok(mut tty_out) = std::fs::OpenOptions::new().write(true).open("/dev/tty") {
                    if let Ok(tty_in) = std::fs::File::open("/dev/tty") {
                        let _ = writeln!(tty_out, "\n⚠️  Confirmation required for tool: {}", tool);
                        let _ = writeln!(tty_out, "   Args: {}", serde_json::to_string(args).unwrap_or_default());
                        let _ = write!(tty_out, "   Proceed? (y/N): ");
                        let _ = tty_out.flush();
                        let mut reader = std::io::BufReader::new(tty_in);
                        let mut input = String::new();
                        if reader.read_line(&mut input).is_ok() {
                            let approved = matches!(input.trim().to_lowercase().as_str(), "y" | "yes");
                            if approved {
                                info!("Action approved via /dev/tty: {}", tool);
                            } else {
                                info!("Action denied via /dev/tty: {}", tool);
                            }
                            return approved;
                        }
                    }
                }
            }

            warn!(
                "Confirmation gate is enabled for '{}' but stdin is not a TTY (MCP stdio mode). \
                 Denying action to avoid corrupting JSON-RPC. Set confirm.enabled=false in config \
                 when using an MCP client with its own approval UI.",
                tool
            );
            return false;
        }

        // Print prompt to stderr (clean JSON-RPC on stdout)
        eprintln!("\n⚠️  Confirmation required for tool: {}", tool);
        eprintln!("   Args: {}", serde_json::to_string(args).unwrap_or_default());
        eprint!("   Proceed? (y/N): ");

        // Read a single line from interactive stdin
        let mut input = String::new();
        if std::io::stdin().read_line(&mut input).is_err() {
            eprintln!("   Failed to read confirmation. Denying.");
            return false;
        }

        let approved = matches!(input.trim().to_lowercase().as_str(), "y" | "yes");
        if approved {
            info!("Action approved: {}", tool);
        } else {
            info!("Action denied: {}", tool);
        }
        approved
    }
}

/// Emergency hardware/software kill switch (inspired by OpenAI Skydive's double-Esc halt).
/// When tripped, all mutating/desktop-control tool calls are immediately rejected until reset.
pub struct KillSwitch {
    tripped: AtomicBool,
    reason: std::sync::Mutex<Option<String>>,
}

impl KillSwitch {
    pub fn new() -> Self {
        Self {
            tripped: AtomicBool::new(false),
            reason: std::sync::Mutex::new(None),
        }
    }

    pub fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }

    pub fn trip(&self, reason: impl Into<String>) {
        let msg = reason.into();
        if let Ok(mut guard) = self.reason.lock() {
            *guard = Some(msg.clone());
        }
        self.tripped.store(true, Ordering::SeqCst);
        warn!("EMERGENCY KILL SWITCH TRIPPED: {}", msg);
    }

    pub fn reset(&self) {
        self.tripped.store(false, Ordering::SeqCst);
        if let Ok(mut guard) = self.reason.lock() {
            *guard = None;
        }
        info!("Kill switch reset");
    }

    pub fn reason(&self) -> Option<String> {
        self.reason.lock().ok().and_then(|g| g.clone())
    }

    pub fn check(&self) -> Result<(), String> {
        if self.is_tripped() {
            let reason = self.reason().unwrap_or_else(|| "Emergency halt activated".into());
            return Err(format!(
                "Kill switch is active ({}). All desktop actions are halted until reset via safety_kill_switch.",
                reason
            ));
        }
        Ok(())
    }
}

impl Default for KillSwitch {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-session state for session isolation.
/// Each MCP session (e.g., each SSE connection) gets its own `Session` instance
/// with independent audit log and rate limiter.
pub struct Session {
    pub id: String,
    pub audit_log: AuditLog,
    pub rate_limiter: RateLimiter,
}

impl Session {
    pub fn new(id: String, audit_capacity: usize, rate_limit_enabled: bool, max_actions: u32, window_secs: u64) -> Self {
        Self {
            id,
            audit_log: AuditLog::new(audit_capacity),
            rate_limiter: RateLimiter::new(rate_limit_enabled, max_actions, window_secs),
        }
    }
}

/// Alias for thread-safe shared state.
pub type SharedSession = Arc<Session>;
pub type SharedSandbox = Arc<Sandbox>;
pub type SharedGate = Arc<ConfirmationGate>;
