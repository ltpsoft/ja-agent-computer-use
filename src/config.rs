use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserConfig {
    pub enabled: bool,
    pub debug_url: String,
    pub auto_launch: bool,
    pub browser_path: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_transport")]
    pub transport: TransportConfig,
    #[serde(default = "default_display")]
    pub display: DisplayConfig,
    #[serde(default = "default_sandbox")]
    pub sandbox: SandboxConfig,
    #[serde(default = "default_vision")]
    pub vision: VisionConfig,
    #[serde(default = "default_llm")]
    pub llm: LlmRawConfig,
    #[serde(default = "default_browser")]
    pub browser: BrowserConfig,
    #[serde(default = "default_logging")]
    pub logging: LoggingConfig,
    #[serde(default = "default_confirm")]
    pub confirm: ConfirmConfig,
    #[serde(default = "default_audit")]
    pub audit: AuditConfig,
    #[serde(default = "default_rate_limit")]
    pub rate_limit: RateLimitConfig,
    #[serde(default = "default_kill_switch")]
    pub kill_switch: KillSwitchConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillSwitchConfig {
    pub enabled: bool,
    /// Time window in ms for double-Escape press (default: 1000ms)
    pub double_esc_window_ms: u64,
}

fn default_transport() -> TransportConfig { Config::default().transport }
fn default_display() -> DisplayConfig { Config::default().display }
fn default_sandbox() -> SandboxConfig { Config::default().sandbox }
fn default_vision() -> VisionConfig { Config::default().vision }
fn default_llm() -> LlmRawConfig { Config::default().llm }
fn default_browser() -> BrowserConfig { Config::default().browser }
fn default_logging() -> LoggingConfig { Config::default().logging }
fn default_confirm() -> ConfirmConfig { Config::default().confirm }
fn default_audit() -> AuditConfig { Config::default().audit }
fn default_rate_limit() -> RateLimitConfig { Config::default().rate_limit }
fn default_kill_switch() -> KillSwitchConfig { Config::default().kill_switch }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfirmConfig {
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditConfig {
    pub enabled: bool,
    pub max_entries: usize,
    #[serde(default = "default_dashboard_enabled")]
    pub dashboard_enabled: bool,
    #[serde(default = "default_dashboard_port")]
    pub dashboard_port: u16,
}

fn default_dashboard_enabled() -> bool { true }
fn default_dashboard_port() -> u16 { 18766 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub max_actions: u32,
    pub window_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmProviderType {
    Ollama,
    OpenAI,
    Anthropic,
    Local,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmRawConfig {
    pub enabled: bool,
    pub provider: LlmProviderType,
    pub text_model: String,
    pub vision_model: String,
    pub endpoint: String,
    pub api_key: Option<String>,
    pub model_path: Option<String>,
    pub n_gpu_layers: u32,
    pub max_tokens: u32,
    pub temperature: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportConfig {
    Stdio,
    Sse { port: u16 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayConfig {
    pub number: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    pub enabled: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    #[serde(default)]
    pub allowed_network: Vec<String>,
    #[serde(default)]
    pub blocked_network: Vec<String>,
    #[serde(default)]
    pub allowed_commands: Vec<String>,
    #[serde(default)]
    pub blocked_commands: Vec<String>,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    #[serde(default)]
    pub blocked_tools: Vec<String>,
    #[serde(default)]
    pub allowed_apps: Vec<String>,
    #[serde(default)]
    pub blocked_apps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisionConfig {
    pub enabled: bool,
    pub provider: String,
    pub model: String,
    pub endpoint: String,
    pub api_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    pub level: String,
    pub file: Option<String>,
}

/// Default sensitive desktop applications blocked by the Policy Engine (all major password managers).
pub fn default_blocked_apps() -> Vec<String> {
    vec![
        "1Password".into(),
        "Keychain Access".into(),
        "Passwords".into(),
        "Bitwarden".into(),
        "Dashlane".into(),
        "LastPass".into(),
        "KeePassXC".into(),
        "KeePass".into(),
        "Proton Pass".into(),
        "NordPass".into(),
        "Keeper".into(),
        "Enpass".into(),
        "RoboForm".into(),
    ]
}

impl Default for Config {
    fn default() -> Self {
        Self {
            transport: TransportConfig::Stdio,
            display: DisplayConfig { number: 0 },
            sandbox: SandboxConfig {
                enabled: true,
                dry_run: false,
                allowed_paths: vec![],
                allowed_network: vec![],
                blocked_network: vec![],
                allowed_commands: vec![],
                blocked_commands: vec![
                    "rm -rf /".into(),
                    "mkfs".into(),
                    "shutdown".into(),
                    "reboot".into(),
                ],
                allowed_tools: vec![],
                blocked_tools: vec![],
                allowed_apps: vec![],
                blocked_apps: default_blocked_apps(),
            },
            vision: VisionConfig {
                enabled: false,
                provider: "ollama".into(),
                model: "llama3.2-vision".into(),
                endpoint: "http://localhost:11434".into(),
                api_key: None,
            },
            llm: LlmRawConfig {
                enabled: false,
                provider: LlmProviderType::Ollama,
                text_model: "llama3.2:3b".into(),
                vision_model: "llama3.2-vision:11b".into(),
                endpoint: "http://localhost:11434".into(),
                api_key: None,
                model_path: None,
                n_gpu_layers: 0,
                max_tokens: 2048,
                temperature: 0.1,
            },
            browser: BrowserConfig {
                enabled: false,
                debug_url: "http://localhost:9222".into(),
                auto_launch: false,
                browser_path: None,
            },
            logging: LoggingConfig {
                level: "info".into(),
                file: None,
            },
            confirm: ConfirmConfig {
                enabled: false,
            },
            audit: AuditConfig {
                enabled: true,
                max_entries: 1000,
                dashboard_enabled: true,
                dashboard_port: 18766,
            },
            rate_limit: RateLimitConfig {
                enabled: true,
                max_actions: 30,
                window_secs: 1,
            },
            kill_switch: KillSwitchConfig {
                enabled: true,
                double_esc_window_ms: 1000,
            },
        }
    }
}

impl Config {
    pub async fn load(path: Option<&str>) -> Result<Self> {
        if let Some(path) = path {
            let content = tokio::fs::read_to_string(path).await?;
            Ok(serde_json::from_str(&content)?)
        } else {
            Ok(Self::default())
        }
    }
}
