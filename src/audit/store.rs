use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use base64::Engine;
use rand::RngCore;
use regex::Regex;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::broadcast;
use tracing::warn;

const SENSITIVE_KEY_SUBSTRINGS: &[&str] = &[
    "password",
    "passwd",
    "passcode",
    "secret",
    "token",
    "cookie",
    "authorization",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "ssh_key",
    "client_secret",
    "session_id",
    "csrf",
    "xsrf",
    "credential",
    "bearer",
    "jwt",
    "otp",
    "totp",
];

/// Returns true if a UI element's role or label indicates a password/secret input.
pub fn is_sensitive_field(role: &str, label: &str) -> bool {
    let r = role.to_lowercase();
    let l = label.to_lowercase();
    r.contains("securetext")
        || r.contains("password")
        || SENSITIVE_KEY_SUBSTRINGS
            .iter()
            .any(|k| l.contains(k) || l.contains(&k.replace('_', " ")))
}

struct RedactPatterns {
    pem: Regex,
    url_creds: Regex,
    url_query: Regex,
    bearer_basic: Regex,
    provider_tokens: Regex,
    kv_assign: Regex,
    cli_flags: Regex,
    curl_user: Regex,
}

fn redact_patterns() -> &'static RedactPatterns {
    static PATTERNS: OnceLock<RedactPatterns> = OnceLock::new();
    PATTERNS.get_or_init(|| RedactPatterns {
        pem: Regex::new(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .unwrap(),
        url_creds: Regex::new(
            r"(?i)\b((?:https?|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqp|ftp|sftp)://)([^:\s/@]+:[^@\s/]+)@",
        )
        .unwrap(),
        url_query: Regex::new(
            r#"(?i)([?&](?:api[_-]?key|token|access[_-]?token|refresh[_-]?token|secret|password|passwd|auth|sig|signature|code|jwt|session[_-]?id|key|client[_-]?secret)=)[^&\s"'#]+"#,
        )
        .unwrap(),
        bearer_basic: Regex::new(
            r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}",
        )
        .unwrap(),
        provider_tokens: Regex::new(
            r"\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{30,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|hf_[A-Za-z0-9]{20,}|rpa_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
        )
        .unwrap(),
        kv_assign: Regex::new(
            r#"(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|PASSCODE|SECRET|API[_-]?KEY|TOKEN|AUTHORIZATION|CREDENTIAL|COOKIE|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|CLIENT[_-]?SECRET)[A-Z0-9_]*)\s*([:=])\s*(?:"[^"]*"|'[^']*'|[^\s,;}\]]+)"#,
        )
        .unwrap(),
        cli_flags: Regex::new(
            r#"(?i)(--?(?:password|passwd|pass|token|api-key|apikey|secret|auth-token|client-secret)(?:=|\s+))(?:"[^"]*"|'[^']*'|[^\s]+)"#,
        )
        .unwrap(),
        curl_user: Regex::new(r#"(?i)(\bcurl\b[^\n]*?\s(?:-u|--user)\s+)(?:"[^"]*"|'[^']*'|[^\s]+)"#)
            .unwrap(),
    })
}

/// Default data directory: `~/.ja-agent-computer-use` (or `JA_COMPUTER_DATA_DIR`).
pub fn default_data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("JA_COMPUTER_DATA_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".ja-agent-computer-use")
}

fn chmod_safe(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

fn generate_random_token(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes)
}

/// Return the per-user 256-bit bearer token, creating it with `0600` permissions if absent.
pub fn ensure_auth_token(data_dir: &Path) -> Result<String> {
    if let Ok(env_tok) = std::env::var("JA_COMPUTER_TOKEN") {
        let trimmed = env_tok.trim();
        if !trimmed.is_empty() {
            if trimmed.len() < 24 {
                anyhow::bail!("JA_COMPUTER_TOKEN must be at least 24 characters long");
            }
            return Ok(trimmed.to_string());
        }
    }

    fs::create_dir_all(data_dir)?;
    chmod_safe(data_dir, 0o700);
    let token_path = data_dir.join("auth.token");

    if token_path.exists() {
        if let Ok(existing) = fs::read_to_string(&token_path) {
            let trimmed = existing.trim();
            if trimmed.len() >= 24 {
                chmod_safe(&token_path, 0o600);
                return Ok(trimmed.to_string());
            }
        }
    }

    let tok = generate_random_token(32);
    fs::write(&token_path, format!("{}\n", tok))?;
    chmod_safe(&token_path, 0o600);
    Ok(tok)
}

/// Mask a secret value by keeping only the first and last few characters (e.g. `sk-a***7890`,
/// `h***2`) so operators can identify which credential was used without exposing it.
/// Very short values (<= 4 chars, e.g. PINs) are fully replaced with `[REDACTED]`.
pub fn mask_secret(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.contains("***") || trimmed.starts_with("[REDACTED") {
        return trimmed.to_string();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    let n = chars.len();
    if n <= 4 {
        return "[REDACTED]".to_string();
    }
    let keep = if n <= 8 {
        1
    } else if n <= 16 {
        2
    } else {
        4
    };
    let head: String = chars[..keep].iter().collect();
    let tail: String = chars[n - keep..].iter().collect();
    format!("{}***{}", head, tail)
}

/// Mask `user:pass` pairs while preserving the username and masking the password.
fn mask_user_pass(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if let Some((user, pass)) = trimmed.split_once(':') {
        format!("{}:{}", user, mask_secret(pass))
    } else {
        mask_secret(trimmed)
    }
}

/// Redact PEM private keys, provider API keys, JWTs, Bearer/Basic auth, URL credentials,
/// secret query params, env/key-value assignments, and CLI secret flags from text,
/// preserving only the first and last characters of each secret.
pub fn redact_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let p = redact_patterns();
    let s = p.pem.replace_all(input, "[REDACTED_PRIVATE_KEY]");
    let s = p.url_creds.replace_all(&s, |caps: &regex::Captures| {
        format!("{}{}@", &caps[1], mask_user_pass(&caps[2]))
    });
    let s = p.url_query.replace_all(&s, |caps: &regex::Captures| {
        let full = &caps[0];
        let prefix = &caps[1];
        let val = &full[prefix.len()..];
        format!("{}{}", prefix, mask_secret(val))
    });
    let s = p.bearer_basic.replace_all(&s, |caps: &regex::Captures| {
        let full = &caps[0];
        let scheme = &caps[1];
        let val = full[scheme.len()..].trim();
        format!("{} {}", scheme, mask_secret(val))
    });
    let s = p.provider_tokens.replace_all(&s, |caps: &regex::Captures| mask_secret(&caps[0]));
    let s = p.curl_user.replace_all(&s, |caps: &regex::Captures| {
        let full = &caps[0];
        let prefix = &caps[1];
        let val = &full[prefix.len()..];
        format!("{}{}", prefix, mask_user_pass(val))
    });
    let s = p.cli_flags.replace_all(&s, |caps: &regex::Captures| {
        let full = &caps[0];
        let prefix = &caps[1];
        let val = &full[prefix.len()..];
        format!("{}{}", prefix, mask_secret(val))
    });
    let s = p.kv_assign.replace_all(&s, |caps: &regex::Captures| {
        let full = &caps[0];
        let key = &caps[1];
        let sep = &caps[2];
        let sep_pos = full.find(sep).unwrap_or(key.len());
        let val = full[sep_pos + sep.len()..].trim();
        format!("{}{}{}", key, sep, mask_secret(val))
    });
    s.into_owned()
}

/// Recursively redact sensitive keys and secret patterns in JSON values.
pub fn redact_json_value(val: &Value) -> Value {
    match val {
        Value::String(s) => Value::String(redact_text(s)),
        Value::Array(arr) => Value::Array(arr.iter().map(redact_json_value).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let kl = k.to_lowercase();
                if SENSITIVE_KEY_SUBSTRINGS.iter().any(|s| kl.contains(s)) {
                    let masked = match v {
                        Value::String(s) => mask_secret(s),
                        _ => "[REDACTED]".into(),
                    };
                    out.insert(k.clone(), Value::String(masked));
                } else {
                    out.insert(k.clone(), redact_json_value(v));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Estimate LLM tokens for text/JSON (~4 chars per token).
pub fn estimate_text_tokens(text: &str) -> u64 {
    let chars = text.chars().count();
    if chars == 0 {
        0
    } else {
        ((chars + 3) / 4) as u64
    }
}

/// Estimate vision-model image tokens from raw PNG/JPEG bytes using `(width * height) / 750`
/// (matches Anthropic/Gemini/OpenAI high-detail image tokenization within ~15%).
pub fn estimate_image_tokens(img_bytes: &[u8]) -> u64 {
    if let Ok(img) = image::load_from_memory(img_bytes) {
        let pixels = (img.width() as u64) * (img.height() as u64);
        (pixels / 750).max(85)
    } else {
        // Fallback if header unreadable
        ((img_bytes.len() as u64) / 1000).max(85)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventRow {
    pub id: String,
    pub session_id: String,
    pub client: String,
    pub ts: f64,
    pub tool: String,
    pub app_name: String,
    pub window_title: String,
    pub params_json: String,
    pub result_summary: String,
    pub meta_json: String,
    pub status: String,
    pub error: Option<String>,
    pub duration_ms: u64,
    pub llm_turn_ms: u64,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub screenshot_file: Option<String>,
    pub before_screenshot_file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditStats {
    pub total: u64,
    pub sessions: u64,
    pub frames: u64,
    pub errors: u64,
    pub avg_ms: f64,
    pub avg_llm_turn_ms: f64,
    pub total_tokens_in: u64,
    pub total_tokens_out: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub client: String,
    pub started_at: f64,
    pub ended_at: f64,
    pub event_count: u64,
    pub frame_count: u64,
    pub error_count: u64,
    pub total_tokens_in: u64,
    pub total_tokens_out: u64,
    pub avg_llm_turn_ms: f64,
    pub apps: Vec<String>,
}

pub struct AuditStore {
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
    pub screenshot_dir: PathBuf,
    pub save_screenshots: bool,
    pub retention_days: f64,
    pub max_screenshots: usize,
    conn: Mutex<Connection>,
    tx: broadcast::Sender<String>,
}

impl AuditStore {
    pub fn open(data_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&data_dir)?;
        chmod_safe(&data_dir, 0o700);
        let screenshot_dir = data_dir.join("screenshots");
        fs::create_dir_all(&screenshot_dir)?;
        chmod_safe(&screenshot_dir, 0o700);

        let db_path = data_dir.join("audit.db");
        let conn = Connection::open(&db_path)
            .with_context(|| format!("Failed to open SQLite audit DB at {}", db_path.display()))?;
        chmod_safe(&db_path, 0o600);

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS audit_events (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                client TEXT NOT NULL DEFAULT 'agent',
                ts REAL NOT NULL,
                tool TEXT NOT NULL,
                app_name TEXT NOT NULL DEFAULT '',
                window_title TEXT NOT NULL DEFAULT '',
                params_json TEXT NOT NULL DEFAULT '{}',
                result_summary TEXT NOT NULL DEFAULT '',
                meta_json TEXT NOT NULL DEFAULT '{}',
                status TEXT NOT NULL,
                error TEXT,
                duration_ms INTEGER NOT NULL,
                llm_turn_ms INTEGER NOT NULL DEFAULT 0,
                tokens_in INTEGER NOT NULL DEFAULT 0,
                tokens_out INTEGER NOT NULL DEFAULT 0,
                screenshot_file TEXT,
                before_screenshot_file TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts DESC);
             CREATE INDEX IF NOT EXISTS idx_audit_tool ON audit_events(tool);
             CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_events(session_id);
             CREATE TABLE IF NOT EXISTS shared_state (
                key TEXT PRIMARY KEY,
                val TEXT NOT NULL
             );",
        )?;

        // Non-destructive schema migration for existing audit.db files
        for alter in [
            "ALTER TABLE audit_events ADD COLUMN llm_turn_ms INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE audit_events ADD COLUMN tokens_in INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE audit_events ADD COLUMN tokens_out INTEGER NOT NULL DEFAULT 0",
        ] {
            let _ = conn.execute(alter, []);
        }

        let save_screenshots = std::env::var("JA_COMPUTER_SAVE_SCREENSHOTS")
            .map(|v| !matches!(v.to_lowercase().as_str(), "0" | "false" | "no"))
            .unwrap_or(true);
        let retention_days = std::env::var("JA_COMPUTER_RETENTION_DAYS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(7.0);
        let max_screenshots = std::env::var("JA_COMPUTER_MAX_SCREENSHOTS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(500);

        let (tx, _) = broadcast::channel(256);
        let store = Self {
            data_dir,
            db_path,
            screenshot_dir,
            save_screenshots,
            retention_days,
            max_screenshots,
            conn: Mutex::new(conn),
            tx,
        };
        store.prune_old_screenshots();
        Ok(store)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<String> {
        self.tx.subscribe()
    }

    fn broadcast_json(&self, val: &Value) {
        if let Ok(s) = serde_json::to_string(val) {
            let _ = self.tx.send(s);
        }
    }

    pub fn save_screenshot_bytes(
        &self,
        event_id: &str,
        bytes: &[u8],
        ext: &str,
        suffix: &str,
    ) -> Option<String> {
        if !self.save_screenshots || bytes.is_empty() {
            return None;
        }
        let safe_ext = if ext == "jpg" || ext == "jpeg" { "jpg" } else { "png" };
        let tag = if suffix.is_empty() {
            String::new()
        } else {
            format!("_{}", suffix)
        };
        let filename = format!("{}{}.{}", event_id, tag, safe_ext);
        let path = self.screenshot_dir.join(&filename);
        if let Err(e) = fs::write(&path, bytes) {
            warn!("Failed to save replay screenshot {}: {}", path.display(), e);
            return None;
        }
        chmod_safe(&path, 0o600);
        Some(filename)
    }

    pub fn prune_old_screenshots(&self) {
        let Ok(entries) = fs::read_dir(&self.screenshot_dir) else {
            return;
        };
        let mut files: Vec<(PathBuf, SystemTime)> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && matches!(
                        p.extension().and_then(|s| s.to_str()),
                        Some("png" | "jpg" | "jpeg")
                    )
            })
            .filter_map(|p| {
                let mtime = p.metadata().ok()?.modified().ok()?;
                Some((p, mtime))
            })
            .collect();

        files.sort_by(|a, b| b.1.cmp(&a.1));
        let now = SystemTime::now();
        let max_age_secs = (self.retention_days * 86400.0).max(0.0) as u64;

        for (idx, (path, mtime)) in files.into_iter().enumerate() {
            let too_old = max_age_secs > 0
                && now
                    .duration_since(mtime)
                    .map(|d| d.as_secs() > max_age_secs)
                    .unwrap_or(false);
            if idx >= self.max_screenshots || too_old {
                let _ = fs::remove_file(path);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        session_id: &str,
        client: &str,
        tool: &str,
        params: &Value,
        result_summary: &str,
        meta: &Value,
        status: &str,
        error: Option<&str>,
        duration_ms: u64,
        llm_turn_ms: u64,
        tokens_in: u64,
        tokens_out: u64,
        app_name: &str,
        window_title: &str,
        before_frame: Option<(&[u8], &str)>,
        after_frame: Option<(&[u8], &str)>,
    ) -> AuditEventRow {
        let id = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);

        let before_screenshot_file = before_frame
            .and_then(|(bytes, ext)| self.save_screenshot_bytes(&id, bytes, ext, "before"));
        let screenshot_file = after_frame
            .and_then(|(bytes, ext)| self.save_screenshot_bytes(&id, bytes, ext, ""));

        let safe_params = truncate_str(
            &serde_json::to_string(&redact_json_value(params)).unwrap_or_else(|_| "{}".into()),
            4000,
        );
        let safe_result = truncate_str(&redact_text(result_summary), 4000);
        let safe_meta =
            serde_json::to_string(&redact_json_value(meta)).unwrap_or_else(|_| "{}".into());
        let safe_error = error.map(|e| truncate_str(&redact_text(e), 2000));

        let row = AuditEventRow {
            id: id.clone(),
            session_id: session_id.to_string(),
            client: client.to_string(),
            ts,
            tool: tool.to_string(),
            app_name: app_name.to_string(),
            window_title: window_title.to_string(),
            params_json: safe_params,
            result_summary: safe_result,
            meta_json: safe_meta,
            status: status.to_string(),
            error: safe_error,
            duration_ms,
            llm_turn_ms,
            tokens_in,
            tokens_out,
            screenshot_file: screenshot_file.clone(),
            before_screenshot_file: before_screenshot_file.clone(),
        };

        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "INSERT INTO audit_events (
                    id, session_id, client, ts, tool, app_name, window_title,
                    params_json, result_summary, meta_json, status, error, duration_ms,
                    llm_turn_ms, tokens_in, tokens_out,
                    screenshot_file, before_screenshot_file
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
                params![
                    row.id,
                    row.session_id,
                    row.client,
                    row.ts,
                    row.tool,
                    row.app_name,
                    row.window_title,
                    row.params_json,
                    row.result_summary,
                    row.meta_json,
                    row.status,
                    row.error,
                    row.duration_ms as i64,
                    row.llm_turn_ms as i64,
                    row.tokens_in as i64,
                    row.tokens_out as i64,
                    row.screenshot_file,
                    row.before_screenshot_file,
                ],
            );
        }

        if screenshot_file.is_some() || before_screenshot_file.is_some() {
            self.prune_old_screenshots();
        }

        self.broadcast_json(&serde_json::json!({ "type": "audit_event", "event": &row }));
        row
    }

    pub fn list_events(
        &self,
        limit: usize,
        tool: Option<&str>,
        status: Option<&str>,
        client: Option<&str>,
        query: Option<&str>,
    ) -> Vec<AuditEventRow> {
        let Ok(conn) = self.conn.lock() else {
            return vec![];
        };

        let mut clauses: Vec<String> = Vec::new();
        let mut values: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(t) = tool.filter(|s| !s.is_empty()) {
            clauses.push("tool = ?".into());
            values.push(t.to_string().into());
        }
        if let Some(s) = status.filter(|s| !s.is_empty()) {
            clauses.push("status = ?".into());
            values.push(s.to_string().into());
        }
        if let Some(c) = client.filter(|s| !s.is_empty()) {
            clauses.push("client = ?".into());
            values.push(c.to_string().into());
        }
        if let Some(q) = query.filter(|s| !s.is_empty()) {
            let like = format!("%{}%", q);
            clauses.push(
                "(app_name LIKE ? OR window_title LIKE ? OR params_json LIKE ? OR result_summary LIKE ? OR error LIKE ? OR client LIKE ? OR tool LIKE ?)".into(),
            );
            for _ in 0..7 {
                values.push(like.clone().into());
            }
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let lim = limit.clamp(1, 500) as i64;
        values.push(lim.into());

        let sql = format!(
            "SELECT id, session_id, client, ts, tool, app_name, window_title,
                    params_json, result_summary, meta_json, status, error, duration_ms,
                    llm_turn_ms, tokens_in, tokens_out,
                    screenshot_file, before_screenshot_file
             FROM audit_events {} ORDER BY ts DESC LIMIT ?",
            where_sql
        );

        let Ok(mut stmt) = conn.prepare(&sql) else {
            return vec![];
        };
        let rows = stmt.query_map(rusqlite::params_from_iter(values), row_to_event);
        match rows {
            Ok(iter) => iter.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        }
    }

    pub fn stats(&self) -> AuditStats {
        let empty = AuditStats {
            total: 0,
            sessions: 0,
            frames: 0,
            errors: 0,
            avg_ms: 0.0,
            avg_llm_turn_ms: 0.0,
            total_tokens_in: 0,
            total_tokens_out: 0,
        };
        let Ok(conn) = self.conn.lock() else {
            return empty;
        };
        conn.query_row(
            "SELECT
                COUNT(*),
                COUNT(DISTINCT session_id),
                COALESCE(SUM(CASE WHEN (screenshot_file IS NOT NULL AND screenshot_file != '')
                                   OR (before_screenshot_file IS NOT NULL AND before_screenshot_file != '')
                                 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END), 0),
                COALESCE(AVG(duration_ms), 0.0),
                COALESCE(AVG(CASE WHEN llm_turn_ms > 0 THEN llm_turn_ms END), 0.0),
                COALESCE(SUM(tokens_in), 0),
                COALESCE(SUM(tokens_out), 0)
             FROM audit_events",
            [],
            |r| {
                let avg: f64 = r.get(4)?;
                let avg_llm: f64 = r.get(5)?;
                Ok(AuditStats {
                    total: r.get::<_, i64>(0)?.max(0) as u64,
                    sessions: r.get::<_, i64>(1)?.max(0) as u64,
                    frames: r.get::<_, i64>(2)?.max(0) as u64,
                    errors: r.get::<_, i64>(3)?.max(0) as u64,
                    avg_ms: (avg * 10.0).round() / 10.0,
                    avg_llm_turn_ms: (avg_llm * 10.0).round() / 10.0,
                    total_tokens_in: r.get::<_, i64>(6)?.max(0) as u64,
                    total_tokens_out: r.get::<_, i64>(7)?.max(0) as u64,
                })
            },
        )
        .unwrap_or(empty)
    }

    pub fn list_sessions(&self, limit: usize) -> Vec<SessionSummary> {
        let Ok(conn) = self.conn.lock() else {
            return vec![];
        };
        let lim = limit.clamp(1, 200) as i64;
        let Ok(mut stmt) = conn.prepare(
            "SELECT
                session_id,
                MAX(client) AS client,
                MIN(ts) AS started_at,
                MAX(ts) AS ended_at,
                COUNT(*) AS event_count,
                COALESCE(SUM(CASE WHEN (screenshot_file IS NOT NULL AND screenshot_file != '')
                                   OR (before_screenshot_file IS NOT NULL AND before_screenshot_file != '')
                                 THEN 1 ELSE 0 END), 0) AS frame_count,
                COALESCE(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END), 0) AS error_count,
                COALESCE(SUM(tokens_in), 0) AS total_tokens_in,
                COALESCE(SUM(tokens_out), 0) AS total_tokens_out,
                COALESCE(AVG(CASE WHEN llm_turn_ms > 0 THEN llm_turn_ms END), 0.0) AS avg_llm_turn_ms,
                COALESCE(GROUP_CONCAT(DISTINCT CASE WHEN app_name != '' THEN app_name END), '') AS apps
             FROM audit_events
             GROUP BY session_id
             ORDER BY ended_at DESC
             LIMIT ?",
        ) else {
            return vec![];
        };

        let rows = stmt.query_map([lim], |r| {
            let apps_csv: String = r.get(10)?;
            let avg_llm: f64 = r.get(9)?;
            let apps = apps_csv
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            Ok(SessionSummary {
                session_id: r.get(0)?,
                client: r.get(1)?,
                started_at: r.get(2)?,
                ended_at: r.get(3)?,
                event_count: r.get::<_, i64>(4)?.max(0) as u64,
                frame_count: r.get::<_, i64>(5)?.max(0) as u64,
                error_count: r.get::<_, i64>(6)?.max(0) as u64,
                total_tokens_in: r.get::<_, i64>(7)?.max(0) as u64,
                total_tokens_out: r.get::<_, i64>(8)?.max(0) as u64,
                avg_llm_turn_ms: (avg_llm * 10.0).round() / 10.0,
                apps,
            })
        });

        match rows {
            Ok(iter) => iter.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        }
    }

    pub fn get_session_events(&self, session_id: &str) -> Vec<AuditEventRow> {
        let Ok(conn) = self.conn.lock() else {
            return vec![];
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, session_id, client, ts, tool, app_name, window_title,
                    params_json, result_summary, meta_json, status, error, duration_ms,
                    llm_turn_ms, tokens_in, tokens_out,
                    screenshot_file, before_screenshot_file
             FROM audit_events WHERE session_id = ?1 ORDER BY ts ASC",
        ) else {
            return vec![];
        };
        let rows = stmt.query_map([session_id], row_to_event);
        match rows {
            Ok(iter) => iter.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        }
    }

    pub fn set_shared_kill_switch(&self, tripped: bool, reason: Option<&str>) {
        let payload = serde_json::json!({ "tripped": tripped, "reason": reason }).to_string();
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "INSERT INTO shared_state(key, val) VALUES ('kill_switch', ?1)
                 ON CONFLICT(key) DO UPDATE SET val = excluded.val",
                params![payload],
            );
        }
        self.broadcast_json(&serde_json::json!({
            "type": "kill_switch",
            "tripped": tripped,
            "reason": reason
        }));
    }

    pub fn get_shared_kill_switch(&self) -> Option<(bool, Option<String>)> {
        let conn = self.conn.lock().ok()?;
        let raw: String = conn
            .query_row(
                "SELECT val FROM shared_state WHERE key = 'kill_switch'",
                [],
                |r| r.get(0),
            )
            .ok()?;
        let parsed: Value = serde_json::from_str(&raw).ok()?;
        let tripped = parsed.get("tripped").and_then(|v| v.as_bool()).unwrap_or(false);
        let reason = parsed
            .get("reason")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        Some((tripped, reason))
    }

    pub fn add_dashboard_session(&self, sid: &str, token_fp: &str) {
        if let Ok(conn) = self.conn.lock() {
            let key = format!("dash_sid:{}", sid);
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let val = format!("{}:{}", ts, token_fp);
            let _ = conn.execute(
                "INSERT INTO shared_state(key, val) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET val = excluded.val",
                params![key, val],
            );
        }
    }

    pub fn has_dashboard_session(&self, sid: &str, expected_token_fp: &str) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        let key = format!("dash_sid:{}", sid);
        let Ok(val) = conn.query_row::<String, _, _>(
            "SELECT val FROM shared_state WHERE key = ?1",
            params![key],
            |r| r.get(0),
        ) else {
            return false;
        };
        let Some((ts_str, stored_fp)) = val.split_once(':') else {
            return false;
        };
        // Rotating auth.token immediately invalidates all prior persisted cookies
        if stored_fp != expected_token_fp {
            return false;
        }
        let created: u64 = ts_str.parse().unwrap_or(0);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // Valid for 7 days
        now.saturating_sub(created) < 7 * 86400
    }

    pub fn clear(&self) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute("DELETE FROM audit_events", []);
        }
        if let Ok(entries) = fs::read_dir(&self.screenshot_dir) {
            for e in entries.flatten() {
                let p = e.path();
                if matches!(
                    p.extension().and_then(|s| s.to_str()),
                    Some("png" | "jpg" | "jpeg")
                ) {
                    let _ = fs::remove_file(p);
                }
            }
        }
        self.broadcast_json(&serde_json::json!({ "type": "cleared" }));
    }
}

fn row_to_event(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEventRow> {
    Ok(AuditEventRow {
        id: r.get(0)?,
        session_id: r.get(1)?,
        client: r.get(2)?,
        ts: r.get(3)?,
        tool: r.get(4)?,
        app_name: r.get(5)?,
        window_title: r.get(6)?,
        params_json: r.get(7)?,
        result_summary: r.get(8)?,
        meta_json: r.get(9)?,
        status: r.get(10)?,
        error: r.get(11)?,
        duration_ms: r.get::<_, i64>(12)?.max(0) as u64,
        llm_turn_ms: r.get::<_, i64>(13)?.max(0) as u64,
        tokens_in: r.get::<_, i64>(14)?.max(0) as u64,
        tokens_out: r.get::<_, i64>(15)?.max(0) as u64,
        screenshot_file: r.get(16)?,
        before_screenshot_file: r.get(17)?,
    })
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        s.chars().take(max_chars).collect()
    }
}
