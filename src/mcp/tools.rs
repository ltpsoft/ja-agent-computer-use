use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;

use crate::audit::AuditStore;
use crate::browser::CdpClient;
use crate::llm::LocalLlm;
use crate::platform::{self, Platform, ScreenCapture, InputSimulation, AccessibilityTree, SystemTools};
use crate::safety::{AuditLog, ConfirmationGate, KillSwitch, RateLimiter, Sandbox, Severity};
use crate::vision::VisionAnalyser;

/// Context passed to every tool handler invocation.
pub struct McpContext<'a> {
    pub platform: &'a Platform,
    pub llm: Option<&'a LocalLlm>,
    pub browser: Option<&'a CdpClient>,
    pub vision: Option<&'a VisionAnalyser>,
    pub audit_log: Option<&'a AuditLog>,
    pub audit_store: Option<&'a AuditStore>,
    pub dashboard_url: Option<&'a str>,
    pub sandbox: Option<&'a Sandbox>,
    pub kill_switch: &'a KillSwitch,
    pub session_id: &'a str,
    pub client_name: &'a str,
    pub args: Value,
}

/// A registered MCP tool
pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
    pub handler: Box<dyn ToolHandler + Send + Sync>,
}

#[async_trait]
pub trait ToolHandler: Send + Sync {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value>;
}

/// Registry of all available MCP tools.
/// Shared state (platform, llm, browser) is behind Arc for cheap cloning.
pub struct ToolRegistry {
    tools: Vec<Tool>,
    pub platform: Arc<Platform>,
    pub llm: Option<Arc<LocalLlm>>,
    pub browser: Option<Arc<CdpClient>>,
    pub vision: Option<Arc<VisionAnalyser>>,
    pub audit_log: AuditLog,
    pub audit_store: Option<Arc<AuditStore>>,
    pub dashboard_url: Option<String>,
    pub sandbox: Arc<Sandbox>,
    pub confirmation_gate: Arc<ConfirmationGate>,
    pub kill_switch: Arc<KillSwitch>,
    pub rate_limiter: RateLimiter,
    pub session_id: String,
    pub client_name: String,
    last_tool_end: std::sync::Mutex<Option<std::time::Instant>>,
}

impl ToolRegistry {
    pub fn new(
        platform: Platform,
        llm: Option<LocalLlm>,
        browser: Option<CdpClient>,
        vision: Option<VisionAnalyser>,
        sandbox: Sandbox,
        confirmation_gate: ConfirmationGate,
        rate_limiter: RateLimiter,
        session_id: String,
    ) -> Self {
        Self::with_kill_switch(
            platform,
            llm,
            browser,
            vision,
            sandbox,
            confirmation_gate,
            Arc::new(KillSwitch::new()),
            rate_limiter,
            session_id,
        )
    }

    pub fn with_kill_switch(
        platform: Platform,
        llm: Option<LocalLlm>,
        browser: Option<CdpClient>,
        vision: Option<VisionAnalyser>,
        sandbox: Sandbox,
        confirmation_gate: ConfirmationGate,
        kill_switch: Arc<KillSwitch>,
        rate_limiter: RateLimiter,
        session_id: String,
    ) -> Self {
        let mut reg = Self {
            tools: vec![],
            platform: Arc::new(platform),
            llm: llm.map(Arc::new),
            browser: browser.map(Arc::new),
            vision: vision.map(Arc::new),
            audit_log: AuditLog::new(1000),
            audit_store: None,
            dashboard_url: None,
            sandbox: Arc::new(sandbox),
            confirmation_gate: Arc::new(confirmation_gate),
            kill_switch,
            rate_limiter,
            client_name: session_id.clone(),
            session_id,
            last_tool_end: std::sync::Mutex::new(None),
        };
        reg.register_all();
        reg
    }

    /// Attach a persistent SQLite `AuditStore` + client name + dashboard URL for live Audit & Replay.
    pub fn set_audit_store(
        &mut self,
        store: Arc<AuditStore>,
        client_name: String,
        dashboard_url: Option<String>,
    ) {
        self.audit_store = Some(store);
        self.client_name = client_name;
        self.dashboard_url = dashboard_url;
    }

    /// Create a new registry sharing the same backend state but with an isolated session.
    /// Used by SSE transport for per-connection session isolation.
    pub fn clone_with_session(&self, session_id: &str) -> Self {
        let mut reg = Self {
            tools: vec![],
            platform: self.platform.clone(),
            llm: self.llm.clone(),
            browser: self.browser.clone(),
            vision: self.vision.clone(),
            audit_log: AuditLog::new(1000),
            audit_store: self.audit_store.clone(),
            dashboard_url: self.dashboard_url.clone(),
            sandbox: self.sandbox.clone(),
            confirmation_gate: self.confirmation_gate.clone(),
            kill_switch: self.kill_switch.clone(),
            rate_limiter: RateLimiter::new(true, 30, 1),
            session_id: session_id.to_string(),
            client_name: self.client_name.clone(),
            last_tool_end: std::sync::Mutex::new(None),
        };
        reg.register_all();
        reg
    }

    fn register(&mut self, tool: Tool) {
        self.tools.push(tool);
    }

    pub async fn call(&self, name: &str, args: Value) -> anyhow::Result<Value> {
        let canonical = name.replace('/', "_");
        let name = canonical.as_str();

        // Rate limiting check
        self.rate_limiter.check().await.map_err(|e| anyhow::anyhow!("{}", e))?;

        // Find the tool
        let tool = self.tools.iter().find(|t| t.name == name)
            .ok_or_else(|| anyhow::anyhow!("Tool not found: {}", name))?;

        let severity = classify_severity(name, &args);

        let active_app = self.platform.active_app_name().await.unwrap_or_default();

        // Emergency kill switch check (allow read-only meta/safety tools so user can inspect or reset)
        if !matches!(name, "health_get" | "audit_recent" | "audit_summary" | "system_permissions" | "safety_kill_switch" | "safety_policy") {
            if let Err(e) = self.kill_switch.check() {
                if let Some(ref store) = self.audit_store {
                    let args_s = serde_json::to_string(&args).unwrap_or_default();
                    let tok_in = crate::audit::estimate_text_tokens(name) + crate::audit::estimate_text_tokens(&args_s);
                    store.record(
                        &self.session_id,
                        &self.client_name,
                        name,
                        &args,
                        "",
                        &serde_json::json!({ "blocked_by": "kill_switch" }),
                        "blocked",
                        Some(&e),
                        0,
                        0,
                        tok_in,
                        0,
                        &active_app,
                        "",
                        None,
                        None,
                    );
                }
                return Err(anyhow::anyhow!("{}", e));
            }
        }

        // Policy Engine / Sandbox checks (tool allowlist/blocklist, command, URL, active app)
        if let Err(e) = self.check_sandbox(name, &args, &active_app).await {
            if let Some(ref store) = self.audit_store {
                let msg = e.to_string();
                let args_s = serde_json::to_string(&args).unwrap_or_default();
                let tok_in = crate::audit::estimate_text_tokens(name) + crate::audit::estimate_text_tokens(&args_s);
                store.record(
                    &self.session_id,
                    &self.client_name,
                    name,
                    &args,
                    "",
                    &serde_json::json!({ "blocked_by": "policy" }),
                    "blocked",
                    Some(&msg),
                    0,
                    0,
                    tok_in,
                    0,
                    &active_app,
                    "",
                    None,
                    None,
                );
            }
            return Err(e);
        }

        // Optional focus lock (`expected_app`): abort immediately if frontmost app drifted
        if let Some(expected) = args.get("expected_app").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
            let actual = if active_app.is_empty() {
                self.platform.active_app_name().await.unwrap_or_default()
            } else {
                active_app.clone()
            };
            if !actual.to_lowercase().contains(&expected.to_lowercase()) {
                let msg = format!(
                    "Focus mismatch: expected app '{}', but active app is '{}'. Aborting to prevent misclicks.",
                    expected,
                    if actual.is_empty() { "unknown" } else { &actual }
                );
                if let Some(ref store) = self.audit_store {
                    let args_s = serde_json::to_string(&args).unwrap_or_default();
                    let tok_in = crate::audit::estimate_text_tokens(name) + crate::audit::estimate_text_tokens(&args_s);
                    store.record(
                        &self.session_id,
                        &self.client_name,
                        name,
                        &args,
                        "",
                        &serde_json::json!({ "blocked_by": "focus_lock", "expected_app": expected, "actual_app": actual }),
                        "blocked",
                        Some(&msg),
                        0,
                        0,
                        tok_in,
                        0,
                        &actual,
                        "",
                        None,
                        None,
                    );
                }
                return Err(anyhow::anyhow!("{}", msg));
            }
        }

        // Confirmation gate
        if !self.confirmation_gate.confirm(name, &args, &severity).await {
            return Ok(serde_json::json!({ "cancelled": true, "reason": "User denied confirmation" }));
        }

        // Dry-run preview mode: animate overlay preview without injecting real input
        let is_mutating_desktop = matches!(
            name,
            "computer_click"
                | "computer_drag"
                | "computer_type"
                | "computer_key"
                | "computer_scroll"
                | "a11y_click"
                | "a11y_type"
        );
        if self.sandbox.is_dry_run() && is_mutating_desktop {
            if let (Some(x), Some(y)) = (args.get("x").and_then(|v| v.as_i64()), args.get("y").and_then(|v| v.as_i64())) {
                self.platform.preview_overlay_action(x as i32, y as i32, name == "computer_click");
            }
            self.platform.set_overlay_status(Some(&format!("DRY RUN · {} · Double-Esc to halt", name)));
            return Ok(serde_json::json!({
                "dry_run": true,
                "would_execute": name,
                "args": crate::audit::redact_json_value(&args),
            }));
        }

        if is_mutating_desktop || name == "computer_batch" {
            self.platform.set_overlay_status(Some(&format!(
                "{} · {} · Double-Esc to halt",
                self.client_name, name
            )));
        }

        // Optional pre-action replay frame & target metadata for visual desktop actions
        let is_visual_action = matches!(
            name,
            "computer_click"
                | "computer_drag"
                | "computer_type"
                | "computer_key"
                | "computer_scroll"
                | "computer_batch"
                | "a11y_click"
                | "a11y_type"
        );
        // Detect sensitive password/secure fields on a11y_type AND computer_type
        // so we mask typed text AND skip screenshots
        let mut is_password_action = false;
        let mut audit_args = args.clone();
        if name == "a11y_type" {
            if let Some(ref_id) = args.get("ref_id").and_then(|v| v.as_str()) {
                if let Ok(info) = self.platform.get_element_info(ref_id).await {
                    if crate::audit::is_sensitive_field(&info.role, &info.label) {
                        is_password_action = true;
                    }
                }
            }
        } else if name == "computer_type" && self.platform.is_focused_element_sensitive().await {
            is_password_action = true;
        }
        if is_password_action {
            if let Some(obj) = audit_args.as_object_mut() {
                if let Some(raw_text) = obj.get("text").and_then(|v| v.as_str()).map(String::from) {
                    obj.insert("text".into(), serde_json::json!(crate::audit::mask_secret(&raw_text)));
                }
            }
        }

        let capture_replay = is_visual_action
            && !is_password_action
            && self
                .audit_store
                .as_ref()
                .map_or(false, |s| s.save_screenshots);

        let mut replay_meta = serde_json::json!({});
        let before_jpeg = if capture_replay {
            if let Ok(di) = self.platform.display_info().await {
                replay_meta["viewport"] = serde_json::json!({
                    "width": di.logical_width,
                    "height": di.logical_height,
                    "scale_factor": di.scale_factor
                });
            }
            if let (Some(x), Some(y)) = (args.get("x").and_then(|v| v.as_i64()), args.get("y").and_then(|v| v.as_i64())) {
                replay_meta["x"] = serde_json::json!(x);
                replay_meta["y"] = serde_json::json!(y);
            } else if let (Some(x), Some(y)) = (args.get("end_x").and_then(|v| v.as_i64()), args.get("end_y").and_then(|v| v.as_i64())) {
                replay_meta["x"] = serde_json::json!(x);
                replay_meta["y"] = serde_json::json!(y);
            } else if let Some(actions) = args.get("actions").and_then(|v| v.as_array()) {
                // For computer_batch, record the first click/move coordinate for replay cursor overlay
                for step in actions {
                    if let (Some(x), Some(y)) = (step.get("x").and_then(|v| v.as_i64()), step.get("y").and_then(|v| v.as_i64())) {
                        replay_meta["x"] = serde_json::json!(x);
                        replay_meta["y"] = serde_json::json!(y);
                        break;
                    }
                }
            } else if let Some(ref_id) = args.get("ref_id").and_then(|v| v.as_str()) {
                replay_meta["ref"] = serde_json::json!(ref_id);
                if let Ok(info) = self.platform.get_element_info(ref_id).await {
                    let cx = info.bounds.x + (info.bounds.w / 2) as i32;
                    let cy = info.bounds.y + (info.bounds.h / 2) as i32;
                    replay_meta["x"] = serde_json::json!(cx);
                    replay_meta["y"] = serde_json::json!(cy);
                    replay_meta["box"] = serde_json::json!({
                        "x": info.bounds.x,
                        "y": info.bounds.y,
                        "w": info.bounds.w,
                        "h": info.bounds.h
                    });
                }
            }
            capture_replay_jpeg(&self.platform).await
        } else {
            None
        };

        // Measure LLM turn/thinking time since the previous tool call finished in this session
        // (cap at 5 minutes so human idle gaps don't skew LLM turn averages).
        let call_arrived = std::time::Instant::now();
        let llm_turn_ms = self
            .last_tool_end
            .lock()
            .ok()
            .and_then(|g| *g)
            .map(|prev| call_arrived.saturating_duration_since(prev).as_millis() as u64)
            .filter(|&ms| ms <= 300_000)
            .unwrap_or(0);

        // Execute
        let start = std::time::Instant::now();
        let ctx = McpContext {
            platform: &*self.platform,
            llm: self.llm.as_deref(),
            browser: self.browser.as_deref(),
            vision: self.vision.as_deref(),
            audit_log: Some(&self.audit_log),
            audit_store: self.audit_store.as_deref(),
            dashboard_url: self.dashboard_url.as_deref(),
            sandbox: Some(&self.sandbox),
            kill_switch: &*self.kill_switch,
            session_id: &self.session_id,
            client_name: &self.client_name,
            args: args.clone(),
        };
        let result = tool.handler.call(ctx).await;
        let duration_ms = start.elapsed().as_millis() as u64;

        // If a11y tool failed and vision fallback is available, retry via vision
        let result = match &result {
            Err(e) if name.starts_with("a11y_") && self.vision.is_some() => {
                tracing::info!("a11y tool '{}' failed ({}), falling back to vision", name, e);
                self.fallback_vision(name, &args).await
            }
            _ => result,
        };

        // In-memory audit log (automatically redacted in AuditLog::record + password-field masked)
        let session_id = &self.session_id;
        match &result {
            Ok(val) => { self.audit_log.record(session_id, name, &audit_args, val, duration_ms).await; }
            Err(e) => {
                let err_val = serde_json::json!({ "error": e.to_string() });
                self.audit_log.record(session_id, name, &audit_args, &err_val, duration_ms).await;
            }
        }

        // Update last_tool_end for measuring the next LLM turn duration
        if let Ok(mut guard) = self.last_tool_end.lock() {
            *guard = Some(std::time::Instant::now());
        }

        // Persistent SQLite Audit & Replay Store
        if let Some(ref store) = self.audit_store {
            if !matches!(name, "audit_recent" | "audit_summary") {
                let after_frame_owned: Option<(Vec<u8>, &'static str)> = if name == "computer_screenshot" {
                    result.as_ref().ok().and_then(|val| {
                        let b64 = val.get("data")?.as_str()?;
                        use base64::Engine;
                        let png = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
                        Some((png, "png"))
                    })
                } else if capture_replay {
                    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                    capture_replay_jpeg(&self.platform).await.map(|b| (b, "jpg"))
                } else {
                    None
                };

                let args_serialized = serde_json::to_string(&args).unwrap_or_default();
                let tokens_in = crate::audit::estimate_text_tokens(name)
                    + crate::audit::estimate_text_tokens(&args_serialized);

                let (status, summary, err_opt, tokens_out) = match &result {
                    Ok(val) => {
                        if name == "computer_screenshot" {
                            let img_tokens = after_frame_owned
                                .as_ref()
                                .map(|(b, _)| crate::audit::estimate_image_tokens(b))
                                .unwrap_or(85);
                            (
                                "ok",
                                format!("{{\"type\":\"image\",\"mimeType\":\"image/png\",\"est_tokens\":{}}}", img_tokens),
                                None,
                                img_tokens,
                            )
                        } else {
                            let serialized = serde_json::to_string(val).unwrap_or_default();
                            let out_toks = val
                                .get("tokens_used")
                                .and_then(|v| v.as_u64())
                                .unwrap_or_else(|| crate::audit::estimate_text_tokens(&serialized));
                            ("ok", serialized, None, out_toks)
                        }
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        let out_toks = crate::audit::estimate_text_tokens(&msg);
                        ("error", String::new(), Some(msg), out_toks)
                    }
                };

                store.record(
                    session_id,
                    &self.client_name,
                    name,
                    &audit_args,
                    &summary,
                    &replay_meta,
                    status,
                    err_opt.as_deref(),
                    duration_ms,
                    llm_turn_ms,
                    tokens_in,
                    tokens_out,
                    &active_app,
                    "",
                    before_jpeg.as_deref().map(|b| (b, "jpg")),
                    after_frame_owned.as_ref().map(|(b, ext)| (b.as_slice(), *ext)),
                );
            }
        }

        result
    }

    async fn check_sandbox(&self, name: &str, args: &Value, active_app: &str) -> anyhow::Result<()> {
        // 1. Tool/action allowlist & blocklist (always allow read-only safety inspection)
        if !matches!(name, "health_get" | "safety_policy" | "safety_kill_switch" | "system_permissions") {
            self.sandbox
                .check_tool(name)
                .map_err(|e| anyhow::anyhow!("Policy: {}", e))?;
        }

        // 2. Resource-specific checks
        match name {
            "system_command" => {
                if let Some(cmd) = args["command"].as_str() {
                    self.sandbox
                        .check_command(cmd)
                        .map_err(|e| anyhow::anyhow!("Policy: {}", e))?;
                }
            }
            "browser_open" => {
                if let Some(url) = args["url"].as_str() {
                    self.sandbox
                        .check_url(url)
                        .map_err(|e| anyhow::anyhow!("Policy: {}", e))?;
                }
            }
            "system_windows" => {
                if args["action"].as_str() == Some("focus") {
                    if let Some(target) = args["window_id"].as_str() {
                        self.sandbox
                            .check_app(target)
                            .map_err(|e| anyhow::anyhow!("Policy: {}", e))?;
                    }
                }
            }
            "computer_click"
            | "computer_drag"
            | "computer_type"
            | "computer_key"
            | "computer_scroll"
            | "computer_batch"
            | "a11y_click"
            | "a11y_type" => {
                if self.sandbox.has_app_rules() {
                    self.sandbox
                        .check_app(active_app)
                        .map_err(|e| anyhow::anyhow!("Policy: {}", e))?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn fallback_vision(&self, _name: &str, _args: &Value) -> anyhow::Result<Value> {
        let vision = self.vision.as_ref().unwrap();
        let png = self.platform.capture_screen(None).await?;
        let result = vision.analyse(&png, None).await?;
        Ok(serde_json::to_value(&result)?)
    }

    /// List all registered tools
    pub fn list(&self) -> &[Tool] {
        self.tools.as_slice()
    }

    fn register_all(&mut self) {
        // ── Computer Tools ──────────────────────────────────────

        self.register(Tool {
            name: "computer_screenshot",
            description: "Capture the current screen as a base64-encoded PNG image. Supports multi-display (`display`), region, `max_width` downscaling, and Set-of-Marks accessibility overlays (`annotate: true`).",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "region": {
                        "type": "object",
                        "properties": {
                            "x": {"type": "integer"},
                            "y": {"type": "integer"},
                            "width": {"type": "integer"},
                            "height": {"type": "integer"}
                        }
                    },
                    "display": {"type": "integer", "description": "1-based display index for multi-monitor capture (omit for main display)"},
                    "scale": {"type": "number", "description": "Scale factor for region coordinates (default: 1.0, logical points)"},
                    "max_width": {"type": "integer", "description": "Optional max pixel width to downscale PNG (preserves aspect ratio; reduces VLM token cost on Retina/4K displays)"},
                    "annotate": {"type": "boolean", "description": "Draw Set-of-Marks numbered a11y bounding boxes (e1, e2, ...) onto the screenshot for deterministic clicking"},
                    "max_marks": {"type": "integer", "description": "Max interactive elements to annotate when annotate=true (default: 40)"}
                }
            }),
            handler: Box::new(ComputerScreenshot),
        });

        self.register(Tool {
            name: "computer_click",
            description: "Click the mouse at the specified screen coordinates",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["x", "y"],
                "properties": {
                    "x": {"type": "integer", "description": "X coordinate"},
                    "y": {"type": "integer", "description": "Y coordinate"},
                    "button": {"type": "string", "enum": ["left", "right", "middle"]},
                    "clicks": {"type": "integer", "default": 1}
                }
            }),
            handler: Box::new(ComputerClick),
        });

        self.register(Tool {
            name: "computer_mouse_move",
            description: "Move the mouse cursor to the specified coordinates",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["x", "y"],
                "properties": {
                    "x": {"type": "integer"},
                    "y": {"type": "integer"}
                }
            }),
            handler: Box::new(ComputerMouseMove),
        });

        self.register(Tool {
            name: "computer_type",
            description: "Type a string of text at the current focus",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["text"],
                "properties": {
                    "text": {"type": "string"}
                }
            }),
            handler: Box::new(ComputerType),
        });

        self.register(Tool {
            name: "computer_key",
            description: "Press a key or key combination",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["keys"],
                "properties": {
                    "keys": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "e.g. ['Cmd','S'], ['Ctrl','C']"
                    },
                    "duration_ms": {"type": "integer"}
                }
            }),
            handler: Box::new(ComputerKey),
        });

        self.register(Tool {
            name: "computer_scroll",
            description: "Scroll at the specified position",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["x", "y", "delta_x", "delta_y"],
                "properties": {
                    "x": {"type": "integer"},
                    "y": {"type": "integer"},
                    "delta_x": {"type": "integer"},
                    "delta_y": {"type": "integer"}
                }
            }),
            handler: Box::new(ComputerScroll),
        });

        self.register(Tool {
            name: "computer_drag",
            description: "Click and drag from one coordinate to another",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["start_x", "start_y", "end_x", "end_y"],
                "properties": {
                    "start_x": {"type": "integer"},
                    "start_y": {"type": "integer"},
                    "end_x": {"type": "integer"},
                    "end_y": {"type": "integer"}
                }
            }),
            handler: Box::new(ComputerDrag),
        });

        self.register(Tool {
            name: "computer_wait",
            description: "Wait for a specified duration in milliseconds",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["ms"],
                "properties": {
                    "ms": {"type": "integer"}
                }
            }),
            handler: Box::new(ComputerWait),
        });

        self.register(Tool {
            name: "computer_batch",
            description: "Execute a sequence of desktop actions (click, mouse_move, type, key, scroll, drag, wait, a11y_click, a11y_type) in a single turn. Checks kill switch before every step.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["actions"],
                "properties": {
                    "actions": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["action"],
                            "properties": {
                                "action": {"type": "string", "enum": ["click", "mouse_move", "type", "key", "scroll", "drag", "wait", "a11y_click", "a11y_type"]},
                                "x": {"type": "integer"},
                                "y": {"type": "integer"},
                                "button": {"type": "string", "enum": ["left", "right", "middle"]},
                                "clicks": {"type": "integer"},
                                "text": {"type": "string"},
                                "keys": {"type": "array", "items": {"type": "string"}},
                                "delta_x": {"type": "integer"},
                                "delta_y": {"type": "integer"},
                                "start_x": {"type": "integer"},
                                "start_y": {"type": "integer"},
                                "end_x": {"type": "integer"},
                                "end_y": {"type": "integer"},
                                "ref_id": {"type": "string"},
                                "ms": {"type": "integer"}
                            }
                        }
                    },
                    "delay_ms": {"type": "integer", "description": "Optional delay in ms between actions (default: 40)"}
                }
            }),
            handler: Box::new(ComputerBatch),
        });

        self.register(Tool {
            name: "computer_wait_change",
            description: "Wait for the screen to visually change (or settle) using lightweight frame diffing. Returns elapsed_ms and diff_percent.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "enum": ["change", "settle"], "default": "change"},
                    "threshold_percent": {"type": "number", "description": "Pixel diff % threshold (default: 1.0)"},
                    "timeout_ms": {"type": "integer", "description": "Max wait time in ms (default: 5000)"},
                    "interval_ms": {"type": "integer", "description": "Poll interval in ms (default: 250)"},
                    "region": {"type": "object"}
                }
            }),
            handler: Box::new(ComputerWaitChange),
        });

        // ── Accessibility Tools ─────────────────────────────────

        self.register(Tool {
            name: "a11y_tree",
            description: "Get the full accessibility tree as structured JSON",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "depth": {"type": "integer"}
                }
            }),
            handler: Box::new(A11yTree),
        });

        self.register(Tool {
            name: "a11y_find",
            description: "Find UI elements by role, label, or text content",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "role": {"type": "string"},
                    "label": {"type": "string"},
                    "text": {"type": "string"}
                }
            }),
            handler: Box::new(A11yFind),
        });

        self.register(Tool {
            name: "a11y_click",
            description: "Click a UI element by its accessibility reference ID",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["ref_id"],
                "properties": {
                    "ref_id": {"type": "string"}
                }
            }),
            handler: Box::new(A11yClick),
        });

        self.register(Tool {
            name: "a11y_type",
            description: "Type text into a UI element by its accessibility reference ID",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["ref_id", "text"],
                "properties": {
                    "ref_id": {"type": "string"},
                    "text": {"type": "string"}
                }
            }),
            handler: Box::new(A11yType),
        });

        self.register(Tool {
            name: "a11y_info",
            description: "Get detailed information about a specific accessibility element",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["ref_id"],
                "properties": {
                    "ref_id": {"type": "string"}
                }
            }),
            handler: Box::new(A11yInfo),
        });

        self.register(Tool {
            name: "a11y_wait",
            description: "Wait for a UI element to appear, updating, or matching criteria. Polls accessibility tree until timeout.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "role": {"type": "string"},
                    "label": {"type": "string"},
                    "text": {"type": "string"},
                    "ref_id": {"type": "string"},
                    "timeout": {"type": "integer", "description": "Max wait time in seconds (default: 10)"},
                    "interval": {"type": "integer", "description": "Poll interval in ms (default: 500)"}
                }
            }),
            handler: Box::new(A11yWait),
        });

        // ── LLM Tools ──────────────────────────────────────────

        self.register(Tool {
            name: "llm_think",
            description: "Run text inference through the local LLM (useful for planning, reasoning, summarization)",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["prompt"],
                "properties": {
                    "prompt": {"type": "string", "description": "The prompt to send to the LLM"},
                    "model": {"type": "string", "description": "Override model name (default: llama3.2:3b)"}
                }
            }),
            handler: Box::new(LlmThink),
        });

        self.register(Tool {
            name: "llm_describe",
            description: "Capture a screenshot and analyse it with a local vision-language model",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "prompt": {"type": "string", "description": "Optional prompt override (default: describe UI elements)"},
                    "model": {"type": "string", "description": "Vision model name (default: llama3.2-vision:11b)"}
                }
            }),
            handler: Box::new(LlmDescribe),
        });

        // ── System Tools ──────────────────────────────────────────

        self.register(Tool {
            name: "system_command",
            description: "Execute a shell command and capture stdout, stderr, and exit code",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": {"type": "string", "description": "Shell command to execute"},
                    "timeout": {"type": "integer", "description": "Timeout in seconds (default: 30)"}
                }
            }),
            handler: Box::new(SystemCommand),
        });

        self.register(Tool {
            name: "system_clipboard",
            description: "Read or write the system clipboard",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["read", "write"]},
                    "text": {"type": "string", "description": "Text to write (required for write action)"}
                }
            }),
            handler: Box::new(SystemClipboard),
        });

        self.register(Tool {
            name: "system_windows",
            description: "List, focus, or manage application windows",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["list", "focus"]},
                    "window_id": {"type": "string", "description": "Window ID (required for focus action)"}
                }
            }),
            handler: Box::new(SystemWindows),
        });

        // ── Browser Tools ─────────────────────────────────────────

        self.register(Tool {
            name: "browser_open",
            description: "Navigate to a URL in the browser via Chrome DevTools Protocol",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": {"type": "string", "description": "URL to navigate to"},
                }
            }),
            handler: Box::new(BrowserOpen),
        });

        self.register(Tool {
            name: "browser_dom",
            description: "Get the full DOM document tree via Chrome DevTools Protocol",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "depth": {"type": "integer", "description": "DOM tree depth (-1 for full, default: -1)"}
                }
            }),
            handler: Box::new(BrowserDom),
        });

        self.register(Tool {
            name: "browser_js",
            description: "Execute JavaScript in the browser page and return the result",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["code"],
                "properties": {
                    "code": {"type": "string", "description": "JavaScript code to execute"},
                }
            }),
            handler: Box::new(BrowserJs),
        });

        self.register(Tool {
            name: "browser_tabs",
            description: "List all open browser tabs/windows",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["list", "activate"], "description": "list tabs or activate a tab"},
                    "target_id": {"type": "string", "description": "Target ID to activate (required for activate action)"}
                }
            }),
            handler: Box::new(BrowserTabs),
        });

        // ── Vision Tools ──────────────────────────────────────────

        self.register(Tool {
            name: "vision_query",
            description: "Analyse a screenshot using a vision-language model. Returns detected UI elements with bounding boxes.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "prompt": {"type": "string", "description": "Optional custom prompt for the VLM"},
                    "region": {"type": "object", "description": "Optional screen region to analyse {x, y, width, height}"}
                }
            }),
            handler: Box::new(VisionQuery),
        });

        // ── Skydive-Style Voice Control Tools ─────────────────────

        self.register(Tool {
            name: "computer_voice_listen",
            description: "Record spoken audio from the local microphone and transcribe 100% locally via Whisper (zero cloud upload). Saying 'stop' or 'halt' automatically trips the shared emergency Kill Switch.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "duration_secs": {"type": "integer", "default": 5, "description": "Seconds to listen (1-30, default 5)"},
                    "device": {"type": "string", "description": "Optional audio input device index/name"},
                    "auto_kill_switch": {"type": "boolean", "default": true, "description": "Trip shared kill switch if user says stop/halt (default true)"}
                }
            }),
            handler: Box::new(ComputerVoiceListen),
        });

        self.register(Tool {
            name: "computer_voice_speak",
            description: "Speak a concise status update or confirmation aloud using the native OS speech synthesizer",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "text": {"type": "string", "description": "Short message to speak aloud"},
                    "voice": {"type": "string", "description": "Optional OS voice name (macOS)"},
                    "rate": {"type": "integer", "description": "Optional words-per-minute speaking rate (90-360)"}
                },
                "required": ["text"]
            }),
            handler: Box::new(ComputerVoiceSpeak),
        });

        // ── Health / Meta Tools ───────────────────────────────────

        self.register(Tool {
            name: "computer_display_info",
            description: "Get logical and physical display dimensions, Retina/HiDPI scale factor, and multi-display geometry",
            input_schema: serde_json::json!({ "type": "object", "properties": {} }),
            handler: Box::new(ComputerDisplayInfo),
        });

        self.register(Tool {
            name: "system_permissions",
            description: "Check OS-level permissions required for computer use (e.g. macOS Accessibility & Screen Recording TCC status)",
            input_schema: serde_json::json!({ "type": "object", "properties": {} }),
            handler: Box::new(SystemPermissions),
        });

        self.register(Tool {
            name: "safety_kill_switch",
            description: "Inspect, trip, or reset the emergency kill switch (also triggered by double-pressing Escape)",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["status", "trip", "reset"], "default": "status"},
                    "reason": {"type": "string", "description": "Optional reason when tripping"}
                }
            }),
            handler: Box::new(SafetyKillSwitch),
        });

        self.register(Tool {
            name: "safety_policy",
            description: "Inspect active allowlists (whitelists), blocklists (blacklists) for tools, apps, domains, commands, and dry-run status",
            input_schema: serde_json::json!({ "type": "object", "properties": {} }),
            handler: Box::new(SafetyPolicy),
        });

        self.register(Tool {
            name: "health_get",
            description: "Get server health status, including uptime, OS, permissions, kill switch, and audit stats",
            input_schema: serde_json::json!({ "type": "object", "properties": {} }),
            handler: Box::new(HealthGet),
        });

        self.register(Tool {
            name: "audit_recent",
            description: "Get recent audit log entries",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "count": {"type": "integer", "description": "Number of recent entries (default: 10)"}
                }
            }),
            handler: Box::new(AuditRecent),
        });

        self.register(Tool {
            name: "audit_summary",
            description: "Get persistent SQLite audit statistics, recent replayable sessions, and the Audit & Replay Dashboard URL",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "sessions_limit": {"type": "integer", "description": "Max recent sessions to return (default: 10)"}
                }
            }),
            handler: Box::new(AuditSummary),
        });
    }
}

// ─── Computer Tool Handlers ─────────────────────────────────

struct ComputerScreenshot;
#[async_trait]
impl ToolHandler for ComputerScreenshot {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let scale = ctx.args.get("scale").and_then(|v| v.as_f64()).unwrap_or(1.0);
        let max_width = ctx.args.get("max_width").and_then(|v| v.as_u64()).map(|w| w as u32);
        let display = ctx.args.get("display").and_then(|v| v.as_u64()).map(|d| d as u32);
        let annotate = ctx.args.get("annotate").and_then(|v| v.as_bool()).unwrap_or(false);
        let max_marks = ctx.args.get("max_marks").and_then(|v| v.as_u64()).unwrap_or(40) as usize;
        let region = ctx.args.get("region").map(|r| platform::Rect {
            x: (r["x"].as_f64().unwrap_or(0.0) * scale) as i32,
            y: (r["y"].as_f64().unwrap_or(0.0) * scale) as i32,
            width: (r["width"].as_f64().unwrap_or(0.0) * scale) as u32,
            height: (r["height"].as_f64().unwrap_or(0.0) * scale) as u32,
        });

        let mut png = ctx.platform.capture_display(display, region).await?;

        if annotate || max_width.is_some() {
            if let Ok(mut dyn_img) = image::load_from_memory(&png) {
                if let Some(mw) = max_width.filter(|&w| w > 0) {
                    if dyn_img.width() > mw {
                        let ratio = mw as f64 / dyn_img.width() as f64;
                        let new_h = ((dyn_img.height() as f64 * ratio).round() as u32).max(1);
                        dyn_img = dyn_img.resize(mw, new_h, image::imageops::FilterType::Triangle);
                    }
                }
                if annotate {
                    if let Ok(tree) = ctx.platform.get_tree(Some(6)).await {
                        let di = ctx.platform.display_info().await.ok();
                        let lw = di.as_ref().map(|d| d.logical_width).unwrap_or(dyn_img.width());
                        let lh = di.as_ref().map(|d| d.logical_height).unwrap_or(dyn_img.height());
                        let mut rgba = dyn_img.to_rgba8();
                        let _marks = crate::vision::som::annotate_image(&mut rgba, &tree, lw, lh, max_marks);
                        dyn_img = image::DynamicImage::ImageRgba8(rgba);
                    }
                }
                let mut out = std::io::Cursor::new(Vec::new());
                if dyn_img.write_to(&mut out, image::ImageFormat::Png).is_ok() {
                    png = out.into_inner();
                }
            }
        }

        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&png);

        Ok(serde_json::json!({
            "type": "image",
            "data": b64,
            "mimeType": "image/png"
        }))
    }
}

struct ComputerClick;
#[async_trait]
impl ToolHandler for ComputerClick {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let rel = ctx.args.get("relative_to_app").and_then(|v| v.as_str());
        let (x, y) = resolve_coords(
            ctx.platform,
            ctx.args["x"].as_i64().unwrap_or(0) as i32,
            ctx.args["y"].as_i64().unwrap_or(0) as i32,
            rel,
        )
        .await?;
        let button = match ctx.args["button"].as_str() {
            Some("right") => platform::MouseButton::Right,
            Some("middle") => platform::MouseButton::Middle,
            _ => platform::MouseButton::Left,
        };
        let clicks = ctx.args["clicks"].as_i64().unwrap_or(1) as u32;

        ctx.platform.mouse_click(x, y, button, clicks).await?;
        Ok(serde_json::json!({"success": true, "action": "click", "x": x, "y": y}))
    }
}

struct ComputerMouseMove;
#[async_trait]
impl ToolHandler for ComputerMouseMove {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let rel = ctx.args.get("relative_to_app").and_then(|v| v.as_str());
        let (x, y) = resolve_coords(
            ctx.platform,
            ctx.args["x"].as_i64().unwrap_or(0) as i32,
            ctx.args["y"].as_i64().unwrap_or(0) as i32,
            rel,
        )
        .await?;
        ctx.platform.mouse_move(x, y).await?;
        Ok(serde_json::json!({"success": true, "action": "mouse_move", "x": x, "y": y}))
    }
}

struct ComputerType;
#[async_trait]
impl ToolHandler for ComputerType {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let text = ctx.args["text"].as_str().unwrap_or("");
        ctx.platform.type_text(text).await?;
        Ok(serde_json::json!({"success": true, "action": "type", "chars": text.len()}))
    }
}

struct ComputerKey;
#[async_trait]
impl ToolHandler for ComputerKey {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let keys: Vec<platform::Key> = ctx.args["keys"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|k| k.as_str())
                    .map(|k| {
                        if k.len() == 1 {
                            platform::Key::Char(k.chars().next().unwrap())
                        } else {
                            platform::Key::Named(k.to_string())
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        let duration_ms = ctx.args["duration_ms"].as_i64().map(|d| d as u64);
        ctx.platform.key_press(&keys, duration_ms).await?;
        Ok(serde_json::json!({"success": true, "action": "key_press"}))
    }
}

struct ComputerScroll;
#[async_trait]
impl ToolHandler for ComputerScroll {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let x = ctx.args["x"].as_i64().unwrap_or(0) as i32;
        let y = ctx.args["y"].as_i64().unwrap_or(0) as i32;
        let dx = ctx.args["delta_x"].as_i64().unwrap_or(0) as i32;
        let dy = ctx.args["delta_y"].as_i64().unwrap_or(0) as i32;
        ctx.platform.mouse_scroll(x, y, dx, dy).await?;
        Ok(serde_json::json!({"success": true, "action": "scroll"}))
    }
}

struct ComputerDrag;
#[async_trait]
impl ToolHandler for ComputerDrag {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let sx = ctx.args["start_x"].as_i64().unwrap_or(0) as i32;
        let sy = ctx.args["start_y"].as_i64().unwrap_or(0) as i32;
        let ex = ctx.args["end_x"].as_i64().unwrap_or(0) as i32;
        let ey = ctx.args["end_y"].as_i64().unwrap_or(0) as i32;
        ctx.platform.mouse_drag((sx, sy), (ex, ey)).await?;
        Ok(serde_json::json!({"success": true, "action": "drag"}))
    }
}

struct ComputerWait;
#[async_trait]
impl ToolHandler for ComputerWait {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let ms = ctx.args["ms"].as_i64().unwrap_or(1000) as u64;
        tokio::time::sleep(tokio::time::Duration::from_millis(ms)).await;
        Ok(serde_json::json!({"success": true, "action": "wait", "ms": ms}))
    }
}

/// Resolve `(x, y)` relative to a target application's live top-left window corner when
/// `relative_to_app` is specified, aborting cleanly if the window is no longer visible.
async fn resolve_coords(
    platform: &Platform,
    x: i32,
    y: i32,
    relative_to_app: Option<&str>,
) -> anyhow::Result<(i32, i32)> {
    let Some(app) = relative_to_app.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((x, y));
    };
    let app_lower = app.to_lowercase();
    let windows = platform.list_windows().await?;
    let win = windows
        .into_iter()
        .find(|w| !w.minimized && w.app_name.to_lowercase().contains(&app_lower))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Window for app '{}' is not open or visible; aborting relative click ({}, {}) to prevent misclicks.",
                app,
                x,
                y
            )
        })?;
    Ok((win.bounds.x + x, win.bounds.y + y))
}

struct ComputerBatch;
#[async_trait]
impl ToolHandler for ComputerBatch {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let actions = ctx.args["actions"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("'actions' array is required"))?;
        let delay_ms = ctx.args.get("delay_ms").and_then(|v| v.as_u64()).unwrap_or(40);
        let dry_run = ctx.sandbox.map_or(false, |s| s.is_dry_run());
        let expected_app = ctx
            .args
            .get("expected_app")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let stop_on_app_change = ctx
            .args
            .get("stop_on_app_change")
            .and_then(|v| v.as_bool())
            .unwrap_or(expected_app.is_some());
        let yield_on_human_move = ctx
            .args
            .get("yield_on_human_move")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let relative_to_app_default = ctx
            .args
            .get("relative_to_app")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let initial_app = if let Some(ref exp) = expected_app {
            Some(exp.clone())
        } else if stop_on_app_change {
            ctx.platform.active_app_name().await.ok().filter(|s| !s.is_empty())
        } else {
            None
        };

        let mut last_agent_pos: Option<(i32, i32)> = None;
        let mut completed = Vec::with_capacity(actions.len());

        for (idx, step) in actions.iter().enumerate() {
            // 1. Check kill switch before every single step in the batch
            ctx.kill_switch.check().map_err(|e| anyhow::anyhow!("{}", e))?;

            // 2. Human mouse takeover detection: if the user moved the cursor >45px from our last position, yield!
            if yield_on_human_move {
                if let (Some((lx, ly)), Some((cx, cy))) = (last_agent_pos, ctx.platform.cursor_position()) {
                    let dist = (((cx - lx) as f64).powi(2) + ((cy - ly) as f64).powi(2)).sqrt();
                    if dist > 45.0 {
                        ctx.platform.set_overlay_status(Some("Yielded to user (mouse moved)"));
                        anyhow::bail!(
                            "Human mouse movement detected ({:.0}px away from last agent target) before batch step {}; yielding control to user.",
                            dist,
                            idx
                        );
                    }
                }
            }

            // 3. Per-step focus lock: abort immediately if frontmost app changed unexpectedly
            if let Some(ref want_app) = initial_app {
                let actual = ctx.platform.active_app_name().await.unwrap_or_default();
                if !actual.is_empty() && !actual.to_lowercase().contains(&want_app.to_lowercase()) {
                    ctx.platform.set_overlay_status(Some(&format!("Aborted: focus left {}", want_app)));
                    anyhow::bail!(
                        "Active app changed from '{}' to '{}' before batch step {}; aborting batch to prevent misclicks.",
                        want_app,
                        actual,
                        idx
                    );
                }
            }

            let act = step["action"].as_str().unwrap_or("");
            let step_rel = step
                .get("relative_to_app")
                .and_then(|v| v.as_str())
                .or(relative_to_app_default.as_deref());

            if dry_run {
                if let (Some(x), Some(y)) = (step.get("x").and_then(|v| v.as_i64()), step.get("y").and_then(|v| v.as_i64())) {
                    let (rx, ry) = resolve_coords(ctx.platform, x as i32, y as i32, step_rel).await?;
                    ctx.platform.preview_overlay_action(rx, ry, act == "click");
                }
                completed.push(serde_json::json!({"step": idx, "action": act, "dry_run": true}));
                continue;
            }

            match act {
                "click" => {
                    let (x, y) = resolve_coords(
                        ctx.platform,
                        step["x"].as_i64().unwrap_or(0) as i32,
                        step["y"].as_i64().unwrap_or(0) as i32,
                        step_rel,
                    )
                    .await?;
                    let btn = match step["button"].as_str() {
                        Some("right") => platform::MouseButton::Right,
                        Some("middle") => platform::MouseButton::Middle,
                        _ => platform::MouseButton::Left,
                    };
                    let clicks = step["clicks"].as_u64().unwrap_or(1) as u32;
                    ctx.platform.mouse_click(x, y, btn, clicks).await?;
                    last_agent_pos = Some((x, y));
                }
                "mouse_move" => {
                    let (x, y) = resolve_coords(
                        ctx.platform,
                        step["x"].as_i64().unwrap_or(0) as i32,
                        step["y"].as_i64().unwrap_or(0) as i32,
                        step_rel,
                    )
                    .await?;
                    ctx.platform.mouse_move(x, y).await?;
                    last_agent_pos = Some((x, y));
                }
                "type" => {
                    let text = step["text"].as_str().unwrap_or("");
                    ctx.platform.type_text(text).await?;
                }
                "key" => {
                    let keys: Vec<platform::Key> = step["keys"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|k| k.as_str())
                                .map(|k| {
                                    if k.len() == 1 {
                                        platform::Key::Char(k.chars().next().unwrap())
                                    } else {
                                        platform::Key::Named(k.to_string())
                                    }
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    ctx.platform.key_press(&keys, None).await?;
                }
                "scroll" => {
                    let (x, y) = resolve_coords(
                        ctx.platform,
                        step["x"].as_i64().unwrap_or(0) as i32,
                        step["y"].as_i64().unwrap_or(0) as i32,
                        step_rel,
                    )
                    .await?;
                    let dx = step["delta_x"].as_i64().unwrap_or(0) as i32;
                    let dy = step["delta_y"].as_i64().unwrap_or(0) as i32;
                    ctx.platform.mouse_scroll(x, y, dx, dy).await?;
                    last_agent_pos = Some((x, y));
                }
                "drag" => {
                    let (sx, sy) = resolve_coords(
                        ctx.platform,
                        step["start_x"].as_i64().unwrap_or(0) as i32,
                        step["start_y"].as_i64().unwrap_or(0) as i32,
                        step_rel,
                    )
                    .await?;
                    let (ex, ey) = resolve_coords(
                        ctx.platform,
                        step["end_x"].as_i64().unwrap_or(0) as i32,
                        step["end_y"].as_i64().unwrap_or(0) as i32,
                        step_rel,
                    )
                    .await?;
                    ctx.platform.mouse_drag((sx, sy), (ex, ey)).await?;
                    last_agent_pos = Some((ex, ey));
                }
                "wait" => {
                    let ms = step["ms"].as_u64().unwrap_or(200);
                    tokio::time::sleep(tokio::time::Duration::from_millis(ms)).await;
                }
                "a11y_click" => {
                    let ref_id = step["ref_id"].as_str().unwrap_or("");
                    ctx.platform.click_element(ref_id).await?;
                    last_agent_pos = ctx.platform.cursor_position();
                }
                "a11y_type" => {
                    let ref_id = step["ref_id"].as_str().unwrap_or("");
                    let text = step["text"].as_str().unwrap_or("");
                    ctx.platform.type_into_element(ref_id, text).await?;
                }
                other => anyhow::bail!("Unsupported batch action at step {}: '{}'", idx, other),
            }

            completed.push(serde_json::json!({"step": idx, "action": act, "ok": true}));
            if delay_ms > 0 && idx + 1 < actions.len() && act != "wait" {
                tokio::time::sleep(tokio::time::Duration::from_millis(delay_ms)).await;
            }
        }

        Ok(serde_json::json!({
            "success": true,
            "steps_executed": completed.len(),
            "results": completed,
        }))
    }
}

struct ComputerWaitChange;
#[async_trait]
impl ToolHandler for ComputerWaitChange {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let mode = ctx.args.get("mode").and_then(|v| v.as_str()).unwrap_or("change");
        let threshold = ctx.args.get("threshold_percent").and_then(|v| v.as_f64()).unwrap_or(1.0);
        let timeout_ms = ctx.args.get("timeout_ms").and_then(|v| v.as_u64()).unwrap_or(5000);
        let interval_ms = ctx.args.get("interval_ms").and_then(|v| v.as_u64()).unwrap_or(250).max(50);
        let region = ctx.args.get("region").map(|r| platform::Rect {
            x: r["x"].as_i64().unwrap_or(0) as i32,
            y: r["y"].as_i64().unwrap_or(0) as i32,
            width: r["width"].as_i64().unwrap_or(0) as u32,
            height: r["height"].as_i64().unwrap_or(0) as u32,
        });

        let start = std::time::Instant::now();
        let mut prev = ctx.platform.capture_screen(region).await?;
        let mut last_diff = 0.0;

        while start.elapsed().as_millis() < timeout_ms as u128 {
            tokio::time::sleep(tokio::time::Duration::from_millis(interval_ms)).await;
            let cur = ctx.platform.capture_screen(region).await?;
            let diff = crate::vision::som::frame_diff_percent(&prev, &cur).unwrap_or(0.0);
            last_diff = diff;

            if mode == "change" && diff >= threshold {
                return Ok(serde_json::json!({
                    "changed": true,
                    "mode": mode,
                    "diff_percent": diff,
                    "elapsed_ms": start.elapsed().as_millis() as u64,
                }));
            }
            if mode == "settle" && diff < threshold {
                return Ok(serde_json::json!({
                    "settled": true,
                    "mode": mode,
                    "diff_percent": diff,
                    "elapsed_ms": start.elapsed().as_millis() as u64,
                }));
            }
            if mode == "settle" {
                prev = cur;
            }
        }

        Ok(serde_json::json!({
            "changed": false,
            "settled": false,
            "timed_out": true,
            "mode": mode,
            "diff_percent": last_diff,
            "elapsed_ms": start.elapsed().as_millis() as u64,
        }))
    }
}

// ─── Accessibility Tool Handlers ────────────────────────────

struct A11yTree;
#[async_trait]
impl ToolHandler for A11yTree {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let depth = ctx.args.get("depth").and_then(|d| d.as_i64()).map(|d| d as u32);
        let tree = ctx.platform.get_tree(depth).await?;
        Ok(serde_json::to_value(tree)?)
    }
}

struct A11yFind;
#[async_trait]
impl ToolHandler for A11yFind {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let criteria = platform::FindCriteria {
            role: ctx.args.get("role").and_then(|v| v.as_str().map(String::from)),
            label: ctx.args.get("label").and_then(|v| v.as_str().map(String::from)),
            text: ctx.args.get("text").and_then(|v| v.as_str().map(String::from)),
        };
        let results = ctx.platform.find_element(&criteria).await?;
        Ok(serde_json::to_value(results)?)
    }
}

struct A11yClick;
#[async_trait]
impl ToolHandler for A11yClick {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let ref_id = ctx.args["ref_id"].as_str().unwrap_or("");
        ctx.platform.click_element(ref_id).await?;
        Ok(serde_json::json!({"success": true, "action": "a11y_click", "ref": ref_id}))
    }
}

struct A11yType;
#[async_trait]
impl ToolHandler for A11yType {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let ref_id = ctx.args["ref_id"].as_str().unwrap_or("");
        let text = ctx.args["text"].as_str().unwrap_or("");
        ctx.platform.type_into_element(ref_id, text).await?;
        Ok(serde_json::json!({"success": true, "action": "a11y_type", "ref": ref_id}))
    }
}

struct A11yInfo;
#[async_trait]
impl ToolHandler for A11yInfo {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let ref_id = ctx.args["ref_id"].as_str().ok_or_else(|| anyhow::anyhow!("'ref_id' is required"))?;
        let info = ctx.platform.get_element_info(ref_id).await?;
        Ok(serde_json::to_value(info)?)
    }
}

struct A11yWait;
#[async_trait]
impl ToolHandler for A11yWait {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let timeout_s = ctx.args.get("timeout").and_then(|v| v.as_i64()).unwrap_or(10);
        let interval_ms = ctx.args.get("interval").and_then(|v| v.as_i64()).unwrap_or(500);
        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(timeout_s as u64);
        let criteria = platform::FindCriteria {
            role: ctx.args.get("role").and_then(|v| v.as_str().map(String::from)),
            label: ctx.args.get("label").and_then(|v| v.as_str().map(String::from)),
            text: ctx.args.get("text").and_then(|v| v.as_str().map(String::from)),
        };
        let ref_id = ctx.args.get("ref_id").and_then(|v| v.as_str().map(String::from));

        while tokio::time::Instant::now() < deadline {
            if let Some(ref rid) = ref_id {
                if ctx.platform.get_element_info(rid).await.is_ok() {
                    return Ok(serde_json::json!({ "found": true, "ref_id": rid, "method": "by_ref" }));
                }
            } else {
                let results = ctx.platform.find_element(&criteria).await?;
                if !results.is_empty() {
                    return Ok(serde_json::json!({ "found": true, "elements": results }));
                }
            }
            tokio::time::sleep(tokio::time::Duration::from_millis(interval_ms as u64)).await;
        }

        Err(anyhow::anyhow!("Timeout after {}s waiting for element", timeout_s))
    }
}

// ─── LLM Tool Handlers ─────────────────────────────────────

struct LlmThink;
#[async_trait]
impl ToolHandler for LlmThink {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let prompt = ctx.args["prompt"].as_str().ok_or_else(|| anyhow::anyhow!("'prompt' is required"))?;
        let model = ctx.args.get("model").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("llama3.2:3b");
        let llm = ctx.llm.ok_or_else(|| anyhow::anyhow!("Local LLM not enabled. Set llm.enabled = true in config"))?;

        let cfg = crate::llm::LlmConfig { text_model: model.into(), ..Default::default() };
        let result = llm.generate(model, prompt, &cfg).await?;
        Ok(serde_json::json!({ "response": result.text, "tokens_used": result.tokens_used, "provider": result.provider }))
    }
}

struct LlmDescribe;
#[async_trait]
impl ToolHandler for LlmDescribe {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let prompt = ctx.args.get("prompt").and_then(|v| v.as_str()).filter(|s| !s.is_empty())
            .unwrap_or("Describe what you see in this screenshot. List all UI elements, their positions, and possible functions.");
        let model = ctx.args.get("model").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or("llama3.2-vision:11b");
        let llm = ctx.llm.ok_or_else(|| anyhow::anyhow!("Local LLM not enabled. Set llm.enabled = true in config"))?;

        let png = ctx.platform.capture_screen(None).await?;
        let cfg = crate::llm::LlmConfig { vision_model: model.into(), ..Default::default() };
        let result = llm.analyze_image(model, prompt, &png, &cfg).await?;
        Ok(serde_json::json!({ "response": result.text, "tokens_used": result.tokens_used, "provider": result.provider }))
    }
}

// ─── System Tool Handlers ──────────────────────────────────

struct SystemCommand;
#[async_trait]
impl ToolHandler for SystemCommand {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let command = ctx.args["command"].as_str().ok_or_else(|| anyhow::anyhow!("'command' is required"))?;
        let timeout = ctx.args.get("timeout").and_then(|v| v.as_i64()).unwrap_or(30) as u64;

        let result = ctx.platform.run_command(command, timeout).await?;
        Ok(serde_json::json!({
            "stdout": result.stdout,
            "stderr": result.stderr,
            "exit_code": result.exit_code,
        }))
    }
}

// ─── Browser Tool Handlers ──────────────────────────────────

struct BrowserOpen;
#[async_trait]
impl ToolHandler for BrowserOpen {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let url = ctx.args["url"].as_str().ok_or_else(|| anyhow::anyhow!("'url' is required"))?;
        let cdp = ctx.browser.ok_or_else(|| anyhow::anyhow!("Browser CDP not enabled. Set browser.enabled = true and launch Chrome with --remote-debugging-port=9222"))?;
        let result = cdp.navigate(url).await?;
        Ok(serde_json::json!({ "success": true, "url": url, "result": result }))
    }
}

struct BrowserDom;
#[async_trait]
impl ToolHandler for BrowserDom {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let cdp = ctx.browser.ok_or_else(|| anyhow::anyhow!("Browser CDP not enabled"))?;
        let depth = ctx.args.get("depth").and_then(|v| v.as_i64()).unwrap_or(-1);
        let result = cdp.send("DOM.getDocument", serde_json::json!({ "depth": depth })).await?;
        Ok(result)
    }
}

struct BrowserJs;
#[async_trait]
impl ToolHandler for BrowserJs {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let code = ctx.args["code"].as_str().ok_or_else(|| anyhow::anyhow!("'code' is required"))?;
        let cdp = ctx.browser.ok_or_else(|| anyhow::anyhow!("Browser CDP not enabled"))?;
        let result = cdp.evaluate(code).await?;
        Ok(serde_json::json!({ "result": result }))
    }
}

struct BrowserTabs;
#[async_trait]
impl ToolHandler for BrowserTabs {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let cdp = ctx.browser.ok_or_else(|| anyhow::anyhow!("Browser CDP not enabled"))?;
        let action = ctx.args.get("action").and_then(|v| v.as_str()).unwrap_or("list");

        match action {
            "list" => {
                let targets = cdp.list_targets().await?;
                Ok(serde_json::json!({ "targets": targets }))
            }
            "activate" => {
                let target_id = ctx.args["target_id"].as_str().ok_or_else(|| anyhow::anyhow!("'target_id' is required for activate"))?;
                cdp.activate_target(target_id).await?;
                Ok(serde_json::json!({ "success": true, "action": "activate", "target_id": target_id }))
            }
            _ => Err(anyhow::anyhow!("Unknown tabs action: {}", action)),
        }
    }
}

struct SystemClipboard;
#[async_trait]
impl ToolHandler for SystemClipboard {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let action = ctx.args["action"].as_str().ok_or_else(|| anyhow::anyhow!("'action' is required (read/write)"))?;

        match action {
            "read" => {
                let text = ctx.platform.clipboard_get().await?;
                Ok(serde_json::json!({ "text": text }))
            }
            "write" => {
                let text = ctx.args["text"].as_str().ok_or_else(|| anyhow::anyhow!("'text' is required for write action"))?;
                ctx.platform.clipboard_set(text).await?;
                Ok(serde_json::json!({ "success": true, "action": "clipboard_write" }))
            }
            _ => Err(anyhow::anyhow!("Unknown clipboard action: {}", action)),
        }
    }
}

struct SystemWindows;
#[async_trait]
impl ToolHandler for SystemWindows {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let action = ctx.args["action"].as_str().ok_or_else(|| anyhow::anyhow!("'action' is required (list/focus)"))?;

        match action {
            "list" => {
                let windows = ctx.platform.list_windows().await?;
                Ok(serde_json::json!({ "windows": windows }))
            }
            "focus" => {
                let window_id = ctx.args["window_id"].as_str().ok_or_else(|| anyhow::anyhow!("'window_id' is required for focus action"))?;
                ctx.platform.focus_window(window_id).await?;
                Ok(serde_json::json!({ "success": true, "action": "focus_window", "window_id": window_id }))
            }
            _ => Err(anyhow::anyhow!("Unknown window action: {}", action)),
        }
    }
}

// ─── Vision Tool Handlers ────────────────────────────────────

struct VisionQuery;
#[async_trait]
impl ToolHandler for VisionQuery {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let vision = ctx.vision.ok_or_else(|| anyhow::anyhow!("Vision fallback not enabled. Set vision.enabled = true in config"))?;
        let region = ctx.args.get("region").map(|r| crate::platform::Rect {
            x: r["x"].as_i64().unwrap_or(0) as i32,
            y: r["y"].as_i64().unwrap_or(0) as i32,
            width: r["width"].as_i64().unwrap_or(0) as u32,
            height: r["height"].as_i64().unwrap_or(0) as u32,
        });
        let png = ctx.platform.capture_screen(region).await?;
        let prompt = ctx.args.get("prompt").and_then(|v| v.as_str());
        let result = vision.analyse(&png, prompt).await?;
        Ok(serde_json::to_value(&result)?)
    }
}

// ─── Health / Meta Tool Handlers ─────────────────────────────

struct ComputerDisplayInfo;
#[async_trait]
impl ToolHandler for ComputerDisplayInfo {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let info = ctx.platform.display_info().await?;
        Ok(serde_json::to_value(info)?)
    }
}

struct SystemPermissions;
#[async_trait]
impl ToolHandler for SystemPermissions {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let perms = ctx.platform.check_permissions().await?;
        Ok(serde_json::to_value(perms)?)
    }
}

struct SafetyKillSwitch;
#[async_trait]
impl ToolHandler for SafetyKillSwitch {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let action = ctx.args.get("action").and_then(|v| v.as_str()).unwrap_or("status");
        match action {
            "status" => Ok(serde_json::json!({
                "tripped": ctx.kill_switch.is_tripped(),
                "reason": ctx.kill_switch.reason(),
            })),
            "trip" => {
                let reason = ctx.args.get("reason").and_then(|v| v.as_str()).unwrap_or("Manual trip via MCP");
                ctx.kill_switch.trip(reason);
                Ok(serde_json::json!({
                    "tripped": true,
                    "reason": ctx.kill_switch.reason(),
                }))
            }
            "reset" => {
                ctx.kill_switch.reset();
                Ok(serde_json::json!({
                    "tripped": false,
                    "reason": null,
                }))
            }
            _ => Err(anyhow::anyhow!("Unknown kill_switch action: {}", action)),
        }
    }
}

struct SafetyPolicy;
#[async_trait]
impl ToolHandler for SafetyPolicy {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        if let Some(sb) = ctx.sandbox {
            Ok(serde_json::to_value(sb)?)
        } else {
            Ok(serde_json::json!({ "enabled": false }))
        }
    }
}

struct HealthGet;
#[async_trait]
impl ToolHandler for HealthGet {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let permissions = ctx.platform.check_permissions().await.ok();
        Ok(serde_json::json!({
            "status": "ok",
            "os": std::env::consts::OS,
            "client": ctx.client_name,
            "session_id": ctx.session_id,
            "version": env!("CARGO_PKG_VERSION"),
            "dashboard_url": ctx.dashboard_url,
            "llm_enabled": ctx.llm.is_some(),
            "browser_enabled": ctx.browser.is_some(),
            "vision_enabled": ctx.vision.is_some(),
            "kill_switch_tripped": ctx.kill_switch.is_tripped(),
            "permissions": permissions,
        }))
    }
}

struct ComputerVoiceListen;
#[async_trait]
impl ToolHandler for ComputerVoiceListen {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let dur = ctx.args.get("duration_secs").and_then(|v| v.as_u64()).unwrap_or(5);
        let device = ctx.args.get("device").and_then(|v| v.as_str());
        let auto_ks = ctx.args.get("auto_kill_switch").and_then(|v| v.as_bool()).unwrap_or(true);

        ctx.platform.set_overlay_status(Some(&format!("🎙 Listening ({}s)…", dur)));
        let res = crate::voice::listen_and_transcribe(dur, device).await;
        ctx.platform.set_overlay_status(None);

        let r = res?;
        if auto_ks && r.kill_switch_triggered {
            ctx.kill_switch.trip(format!("Voice emergency stop: '{}'", r.transcript));
            let _ = crate::voice::speak("Halted.", None, None).await;
        } else if !r.transcript.is_empty() {
            let preview: String = r.transcript.chars().take(48).collect();
            ctx.platform.set_overlay_status(Some(&format!("🎙 \"{}\"", preview)));
        }
        Ok(serde_json::to_value(r)?)
    }
}

struct ComputerVoiceSpeak;
#[async_trait]
impl ToolHandler for ComputerVoiceSpeak {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let text = ctx.args["text"].as_str().unwrap_or("").trim();
        if text.is_empty() {
            anyhow::bail!("'text' is required");
        }
        let voice = ctx.args.get("voice").and_then(|v| v.as_str());
        let rate = ctx.args.get("rate").and_then(|v| v.as_u64()).map(|r| r as u32);
        let preview: String = text.chars().take(48).collect();
        ctx.platform.set_overlay_status(Some(&format!("🔊 {}", preview)));
        crate::voice::speak(text, voice, rate).await?;
        ctx.platform.set_overlay_status(None);
        Ok(serde_json::json!({ "success": true, "spoken": text }))
    }
}

struct AuditRecent;
#[async_trait]
impl ToolHandler for AuditRecent {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let count = ctx.args.get("count").and_then(|v| v.as_u64()).unwrap_or(10) as usize;
        let entries = ctx.audit_log
            .ok_or_else(|| anyhow::anyhow!("Audit log not available"))?
            .recent(count).await;
        Ok(serde_json::json!({ "entries": entries }))
    }
}

struct AuditSummary;
#[async_trait]
impl ToolHandler for AuditSummary {
    async fn call(&self, ctx: McpContext<'_>) -> anyhow::Result<Value> {
        let limit = ctx.args.get("sessions_limit").and_then(|v| v.as_u64()).unwrap_or(10) as usize;
        if let Some(store) = ctx.audit_store {
            let stats = store.stats();
            let sessions = store.list_sessions(limit);
            Ok(serde_json::json!({
                "stats": stats,
                "sessions": sessions,
                "dashboard_url": ctx.dashboard_url,
                "data_dir": store.data_dir,
            }))
        } else {
            Ok(serde_json::json!({
                "stats": { "total": 0, "sessions": 0, "frames": 0, "errors": 0, "avg_ms": 0.0 },
                "sessions": [],
                "dashboard_url": ctx.dashboard_url,
            }))
        }
    }
}

/// Capture a lightweight downscaled JPEG (max width 1280px) for visual replay frames.
async fn capture_replay_jpeg(platform: &Platform) -> Option<Vec<u8>> {
    let png = platform.capture_screen(None).await.ok()?;
    let img = image::load_from_memory(&png).ok()?;
    let resized = if img.width() > 1280 {
        let ratio = 1280.0 / img.width() as f64;
        let new_h = ((img.height() as f64 * ratio).round() as u32).max(1);
        img.resize(1280, new_h, image::imageops::FilterType::Triangle)
    } else {
        img
    };
    let mut out = std::io::Cursor::new(Vec::new());
    resized.to_rgb8().write_to(&mut out, image::ImageFormat::Jpeg).ok()?;
    Some(out.into_inner())
}

/// Classify the severity of a tool action for confirmation gating.
fn classify_severity(name: &str, _args: &Value) -> Severity {
    match name {
        "system_command" => Severity::Dangerous,
        "system_clipboard" => Severity::Dangerous,
        "browser_js" => Severity::Normal,
        "browser_open" => Severity::Normal,
        "computer_click" | "computer_drag" | "computer_type" | "computer_key" => Severity::Normal,
        "a11y_click" | "a11y_type" => Severity::Normal,
        _ => Severity::Info,
    }
}
