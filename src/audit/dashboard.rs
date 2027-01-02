use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use futures_util::StreamExt;
use rand::RngCore;
use serde::Deserialize;
use tokio_stream::wrappers::BroadcastStream;
use tracing::{info, warn};

use crate::audit::AuditStore;
use crate::platform::{Platform, SystemTools};
use crate::safety::{KillSwitch, PolicyRules, Sandbox};

const DASHBOARD_HTML: &str = include_str!("dashboard.html");
const COOKIE_NAME: &str = "ja_cu_session";

const LOGIN_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>JA Agent Computer Control — Sign In</title>
  <style>
    body { margin:0; min-height:100vh; display:grid; place-items:center; background:#0b0b12; color:#f3f0ff; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
    .card { width:min(420px, 92vw); background:#141421; border:1px solid rgba(139,92,246,0.28); border-radius:14px; padding:26px; box-shadow:0 20px 60px rgba(0,0,0,0.55); }
    h1 { font-size:18px; margin:0 0 6px; }
    p { font-size:13px; color:#94a3b8; margin:0 0 18px; }
    code { color:#c4b5fd; background:#0b0b12; padding:2px 6px; border-radius:6px; font-size:12px; }
    input { width:100%; box-sizing:border-box; padding:10px 12px; border-radius:8px; border:1px solid rgba(139,92,246,0.3); background:#0b0b12; color:#f3f0ff; font-size:13px; margin-bottom:12px; }
    button { width:100%; padding:10px 14px; border:0; border-radius:8px; background:linear-gradient(135deg,#7c3aed,#4f46e5); color:#fff; font-weight:700; font-size:13px; cursor:pointer; }
    .err { color:#fca5a5; font-size:12px; margin-top:10px; min-height:16px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>JA Agent Computer Control</h1>
    <p>Enter your local bearer token from <code>~/.ja-agent-computer-use/auth.token</code> (or run <code>./scripts/init-token.sh --copy</code>).</p>
    <form id="f">
      <input id="tok" type="password" placeholder="Paste auth token..." autocomplete="current-password" required />
      <button type="submit">Sign In</button>
      <div id="err" class="err"></div>
    </form>
  </div>
  <script>
    document.getElementById("f").addEventListener("submit", async (e) => {
      e.preventDefault();
      const err = document.getElementById("err");
      err.textContent = "";
      const token = document.getElementById("tok").value.trim();
      const res = await fetch("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
      });
      if (res.ok) {
        location.reload();
      } else {
        const j = await res.json().catch(() => ({}));
        err.textContent = j.error || "Invalid token";
      }
    });
  </script>
</body>
</html>"#;

struct DashboardState {
    audit: Arc<AuditStore>,
    kill_switch: Arc<KillSwitch>,
    sandbox: Arc<Sandbox>,
    platform: Arc<Platform>,
    port: u16,
    auth_token: String,
    token_fp: String,
    sessions: Mutex<HashSet<String>>,
    failed_logins: Mutex<Vec<Instant>>,
}

/// Deterministic non-secret fingerprint of the active auth token (used to bind persisted
/// SQLite session cookies so rotating `auth.token` immediately revokes old cookies).
fn token_fingerprint(token: &str) -> String {
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x84222325cbf29ce4;
    for &b in token.as_bytes() {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 = h2.wrapping_mul(0x100000001b3) ^ (b as u64);
    }
    format!("{:016x}{:016x}", h1, h2)
}

impl DashboardState {
    /// Guard against DNS rebinding: Host must be loopback on this port.
    fn is_valid_host(&self, headers: &HeaderMap) -> bool {
        let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        let allowed_1 = format!("127.0.0.1:{}", self.port);
        let allowed_2 = format!("localhost:{}", self.port);
        let allowed_3 = format!("[::1]:{}", self.port);
        host.eq_ignore_ascii_case(&allowed_1)
            || host.eq_ignore_ascii_case(&allowed_2)
            || host.eq_ignore_ascii_case(&allowed_3)
    }

    /// Guard against cross-site POST (CSRF): if Origin header is present, it must match loopback.
    fn is_valid_origin(&self, headers: &HeaderMap) -> bool {
        let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
            return true; // Non-browser clients (curl) omit Origin
        };
        let allowed_1 = format!("http://127.0.0.1:{}", self.port);
        let allowed_2 = format!("http://localhost:{}", self.port);
        let allowed_3 = format!("http://[::1]:{}", self.port);
        origin.eq_ignore_ascii_case(&allowed_1)
            || origin.eq_ignore_ascii_case(&allowed_2)
            || origin.eq_ignore_ascii_case(&allowed_3)
    }

    fn is_authorized(&self, headers: &HeaderMap) -> bool {
        if !self.is_valid_host(headers) {
            return false;
        }
        // 1. Check Authorization: Bearer <token>
        if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
            if let Some(tok) = auth.strip_prefix("Bearer ") {
                if ct_eq(tok.trim().as_bytes(), self.auth_token.as_bytes()) {
                    return true;
                }
            }
        }
        // 2. Check HttpOnly session cookie (in-memory or persisted in SQLite across restarts)
        if let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
            for part in cookie_hdr.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    if k.trim() == COOKIE_NAME {
                        let sid = v.trim();
                        if let Ok(guard) = self.sessions.lock() {
                            if guard.contains(sid) {
                                return true;
                            }
                        }
                        if self.audit.has_dashboard_session(sid, &self.token_fp) {
                            if let Ok(mut guard) = self.sessions.lock() {
                                guard.insert(sid.to_string());
                            }
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn is_login_rate_limited(&self) -> bool {
        let Ok(mut guard) = self.failed_logins.lock() else {
            return false;
        };
        let now = Instant::now();
        guard.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
        guard.len() >= 10
    }

    fn record_failed_login(&self) {
        if let Ok(mut guard) = self.failed_logins.lock() {
            guard.push(Instant::now());
        }
    }

    fn create_session_cookie(&self) -> String {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let sid = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        if let Ok(mut guard) = self.sessions.lock() {
            guard.insert(sid.clone());
        }
        self.audit.add_dashboard_session(&sid, &self.token_fp);
        sid
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn with_security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(
        header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    h.insert(
        header::HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'",
        ),
    );
    resp
}

fn unauthorized() -> Response {
    with_security_headers(
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Unauthorized" })),
        )
            .into_response(),
    )
}

async fn index_handler(State(state): State<Arc<DashboardState>>, headers: HeaderMap) -> Response {
    if !state.is_valid_host(&headers) {
        return with_security_headers((StatusCode::FORBIDDEN, "Forbidden host").into_response());
    }
    if state.is_authorized(&headers) {
        with_security_headers(Html(DASHBOARD_HTML).into_response())
    } else {
        with_security_headers(Html(LOGIN_HTML).into_response())
    }
}

#[derive(Deserialize)]
struct LoginReq {
    token: String,
}

async fn login_handler(
    State(state): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Json(body): Json<LoginReq>,
) -> Response {
    if !state.is_valid_host(&headers) || !state.is_valid_origin(&headers) {
        return with_security_headers((StatusCode::FORBIDDEN, "Forbidden host or origin").into_response());
    }
    // Check rate limit BEFORE evaluating the token
    if state.is_login_rate_limited() {
        return with_security_headers(
            (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({ "error": "Too many failed login attempts. Wait 60s." })),
            )
                .into_response(),
        );
    }
    if ct_eq(body.token.trim().as_bytes(), state.auth_token.as_bytes()) {
        let sid = state.create_session_cookie();
        let mut resp = Json(serde_json::json!({ "ok": true })).into_response();
        let cookie = format!(
            "{}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800",
            COOKIE_NAME, sid
        );
        if let Ok(val) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().insert(header::SET_COOKIE, val);
        }
        return with_security_headers(resp);
    }
    state.record_failed_login();
    with_security_headers(
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Invalid auth token" })),
        )
            .into_response(),
    )
}

async fn status_handler(State(state): State<Arc<DashboardState>>, headers: HeaderMap) -> Response {
    if !state.is_authorized(&headers) {
        return unauthorized();
    }
    let perms = state.platform.check_permissions().await.ok();
    with_security_headers(
        Json(serde_json::json!({
            "os": std::env::consts::OS,
            "version": env!("CARGO_PKG_VERSION"),
            "kill_switch_tripped": state.kill_switch.is_tripped(),
            "kill_switch_reason": state.kill_switch.reason(),
            "permissions": perms,
            "save_screenshots": state.audit.save_screenshots,
            "policy": &*state.sandbox,
        }))
        .into_response(),
    )
}

#[derive(Deserialize)]
struct KillSwitchReq {
    tripped: bool,
    reason: Option<String>,
}

#[derive(Deserialize)]
struct PolicyUpdateReq {
    #[serde(default)]
    reset: bool,
    #[serde(flatten)]
    rules: Option<PolicyRules>,
}

async fn get_policy_handler(State(state): State<Arc<DashboardState>>, headers: HeaderMap) -> Response {
    if !state.is_authorized(&headers) {
        return unauthorized();
    }
    with_security_headers(
        Json(serde_json::json!({
            "policy": state.sandbox.snapshot(),
            "defaults": PolicyRules::defaults(),
        }))
        .into_response(),
    )
}

async fn update_policy_handler(
    State(state): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Json(body): Json<PolicyUpdateReq>,
) -> Response {
    if !state.is_authorized(&headers) || !state.is_valid_origin(&headers) {
        return unauthorized();
    }
    let res = if body.reset {
        state.sandbox.reset_defaults()
    } else if let Some(rules) = body.rules {
        state.sandbox.update_rules(rules)
    } else {
        Err("Missing policy rules payload".into())
    };
    match res {
        Ok(updated) => with_security_headers(
            Json(serde_json::json!({ "ok": true, "policy": updated })).into_response(),
        ),
        Err(e) => with_security_headers(
            (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": e })))
                .into_response(),
        ),
    }
}

#[derive(Deserialize)]
struct VoiceListenReq {
    duration_secs: Option<u64>,
    device: Option<String>,
    auto_send: Option<bool>,
}

async fn voice_listen_handler(
    State(state): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Json(body): Json<VoiceListenReq>,
) -> Response {
    if !state.is_authorized(&headers) || !state.is_valid_origin(&headers) {
        return unauthorized();
    }
    let dur = body.duration_secs.unwrap_or(5).clamp(1, 20);
    state.platform.set_overlay_status(Some(&format!("🎙 Listening ({}s)…", dur)));
    let res = crate::voice::listen_and_transcribe(dur, body.device.as_deref()).await;
    state.platform.set_overlay_status(None);

    match res {
        Ok(r) => {
            if r.kill_switch_triggered {
                state.kill_switch.trip(format!("Voice emergency stop: '{}'", r.transcript));
                let _ = crate::voice::speak("Halted.", None, None).await;
                return with_security_headers(
                    Json(serde_json::json!({
                        "ok": true,
                        "transcript": r.transcript,
                        "backend": r.backend,
                        "kill_switch_triggered": true,
                    }))
                    .into_response(),
                );
            }
            if body.auto_send.unwrap_or(false) && !r.transcript.is_empty() {
                if let Err(e) = state.kill_switch.check() {
                    return with_security_headers(
                        (StatusCode::CONFLICT, Json(serde_json::json!({ "ok": false, "error": e, "transcript": r.transcript })))
                            .into_response(),
                    );
                }
                let _ = crate::voice::speak("On it.", None, None).await;
                let chat = crate::voice::run_agent_prompt(&r.transcript).await;
                return with_security_headers(
                    Json(serde_json::json!({
                        "ok": chat.is_ok(),
                        "transcript": r.transcript,
                        "backend": r.backend,
                        "kill_switch_triggered": false,
                        "chat": chat.ok(),
                    }))
                    .into_response(),
                );
            }
            with_security_headers(
                Json(serde_json::json!({
                    "ok": true,
                    "transcript": r.transcript,
                    "backend": r.backend,
                    "kill_switch_triggered": false,
                }))
                .into_response(),
            )
        }
        Err(e) => with_security_headers(
            (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": e.to_string() })))
                .into_response(),
        ),
    }
}

#[derive(Deserialize)]
struct ChatReq {
    prompt: String,
    speak_reply: Option<bool>,
}

async fn chat_handler(
    State(state): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Json(body): Json<ChatReq>,
) -> Response {
    if !state.is_authorized(&headers) || !state.is_valid_origin(&headers) {
        return unauthorized();
    }
    if let Err(e) = state.kill_switch.check() {
        return with_security_headers(
            (StatusCode::CONFLICT, Json(serde_json::json!({ "ok": false, "error": e })))
                .into_response(),
        );
    }
    let prompt = body.prompt.trim();
    if prompt.is_empty() {
        return with_security_headers(
            (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": "Prompt cannot be empty" })))
                .into_response(),
        );
    }
    if crate::voice::is_halt_transcript(prompt) {
        state.kill_switch.trip(format!("Chat emergency halt: '{}'", prompt));
        return with_security_headers(
            Json(serde_json::json!({ "ok": true, "kill_switch_triggered": true, "stdout": "Emergency kill switch tripped." }))
                .into_response(),
        );
    }
    state.platform.set_overlay_status(Some("🤖 Agent running chat command…"));
    let res = crate::voice::run_agent_prompt(prompt).await;
    state.platform.set_overlay_status(None);

    match res {
        Ok(r) => {
            if body.speak_reply.unwrap_or(false) {
                let spoken = if r.exit_code == 0 { "Done." } else { "Finished with an error." };
                let _ = crate::voice::speak(spoken, None, None).await;
            }
            with_security_headers(
                Json(serde_json::json!({
                    "ok": r.exit_code == 0,
                    "prompt": r.prompt,
                    "stdout": r.stdout,
                    "stderr": r.stderr,
                    "exit_code": r.exit_code,
                }))
                .into_response(),
            )
        }
        Err(e) => with_security_headers(
            (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": e.to_string() })))
                .into_response(),
        ),
    }
}

async fn kill_switch_handler(
    State(state): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Json(body): Json<KillSwitchReq>,
) -> Response {
    if !state.is_authorized(&headers) || !state.is_valid_origin(&headers) {
        return unauthorized();
    }
    if body.tripped {
        state.kill_switch.trip(
            body.reason
                .as_deref()
                .unwrap_or("Paused via Audit & Replay Dashboard"),
        );
    } else {
        state.kill_switch.reset();
    }
    with_security_headers(
        Json(serde_json::json!({
            "kill_switch_tripped": state.kill_switch.is_tripped(),
            "kill_switch_reason": state.kill_switch.reason(),
        }))
        .into_response(),
    )
}

async fn audit_handler(
    State(state): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if !state.is_authorized(&headers) {
        return unauthorized();
    }
    let limit = params
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(150);
    let tool = params.get("tool").map(|s| s.as_str());
    let status = params.get("status").map(|s| s.as_str());
    let client = params.get("client").map(|s| s.as_str());
    let q = params.get("q").map(|s| s.as_str());

    let events = state.audit.list_events(limit, tool, status, client, q);
    let stats = state.audit.stats();
    with_security_headers(
        Json(serde_json::json!({ "events": events, "stats": stats })).into_response(),
    )
}

async fn sessions_handler(
    State(state): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if !state.is_authorized(&headers) {
        return unauthorized();
    }
    let limit = params
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(50);
    let sessions = state.audit.list_sessions(limit);
    with_security_headers(Json(serde_json::json!({ "sessions": sessions })).into_response())
}

async fn session_events_handler(
    State(state): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Response {
    if !state.is_authorized(&headers) {
        return unauthorized();
    }
    let events = state.audit.get_session_events(&session_id);
    with_security_headers(Json(serde_json::json!({ "events": events })).into_response())
}

async fn export_handler(State(state): State<Arc<DashboardState>>, headers: HeaderMap) -> Response {
    if !state.is_authorized(&headers) {
        return unauthorized();
    }
    let events = state.audit.list_events(500, None, None, None, None);
    let stats = state.audit.stats();
    let payload = serde_json::json!({ "stats": stats, "events": events });
    let mut resp = Json(payload).into_response();
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"ja-computer-use-audit.json\""),
    );
    with_security_headers(resp)
}

async fn clear_handler(State(state): State<Arc<DashboardState>>, headers: HeaderMap) -> Response {
    if !state.is_authorized(&headers) || !state.is_valid_origin(&headers) {
        return unauthorized();
    }
    state.audit.clear();
    with_security_headers(Json(serde_json::json!({ "ok": true })).into_response())
}

async fn screenshot_handler(
    State(state): State<Arc<DashboardState>>,
    headers: HeaderMap,
    Path(filename): Path<String>,
) -> Response {
    if !state.is_authorized(&headers) {
        return unauthorized();
    }
    // Strict filename validation (prevent path traversal)
    if filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
        || !filename
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return with_security_headers(StatusCode::BAD_REQUEST.into_response());
    }
    let path = state.audit.screenshot_dir.join(&filename);
    let Ok(bytes) = tokio::fs::read(&path).await else {
        return with_security_headers(StatusCode::NOT_FOUND.into_response());
    };
    let mime = if filename.ends_with(".jpg") || filename.ends_with(".jpeg") {
        "image/jpeg"
    } else {
        "image/png"
    };
    let mut resp = bytes.into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    with_security_headers(resp)
}

async fn sse_events_handler(
    State(state): State<Arc<DashboardState>>,
    headers: HeaderMap,
) -> Response {
    if !state.is_authorized(&headers) {
        return unauthorized();
    }
    let rx = state.audit.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| async move {
        match msg {
            Ok(data) => Some(Ok::<_, Infallible>(Event::default().data(data))),
            Err(_) => None,
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default()).into_response()
}

/// Spawn the local authenticated Audit & Replay Dashboard HTTP server on `127.0.0.1:<port>`.
/// If the port is already bound by another agent instance, logs and returns cleanly so both
/// instances share the same SQLite `audit.db`.
pub fn spawn_dashboard_server(
    port: u16,
    audit: Arc<AuditStore>,
    kill_switch: Arc<KillSwitch>,
    sandbox: Arc<Sandbox>,
    platform: Arc<Platform>,
    auth_token: String,
) {
    let token_fp = token_fingerprint(&auth_token);
    let state = Arc::new(DashboardState {
        audit,
        kill_switch,
        sandbox,
        platform,
        port,
        auth_token,
        token_fp,
        sessions: Mutex::new(HashSet::new()),
        failed_logins: Mutex::new(Vec::new()),
    });

    let app = Router::new()
        .route("/", get(index_handler))
        .route("/api/login", post(login_handler))
        .route("/api/status", get(status_handler))
        .route("/api/policy", get(get_policy_handler).post(update_policy_handler))
        .route("/api/voice/listen", post(voice_listen_handler))
        .route("/api/chat", post(chat_handler))
        .route("/api/kill_switch", post(kill_switch_handler))
        .route("/api/audit", get(audit_handler))
        .route("/api/sessions", get(sessions_handler))
        .route("/api/sessions/{session_id}", get(session_events_handler))
        .route("/api/events", get(sse_events_handler))
        .route("/api/export", get(export_handler))
        .route("/api/clear", post(clear_handler))
        .route("/screenshots/{filename}", get(screenshot_handler))
        .with_state(state);

    tokio::spawn(async move {
        let addr = format!("127.0.0.1:{}", port);
        match tokio::net::TcpListener::bind(&addr).await {
            Ok(listener) => {
                info!("Audit & Replay Dashboard listening on http://{}", addr);
                if let Err(e) = axum::serve(listener, app).await {
                    warn!("Audit dashboard server stopped: {}", e);
                }
            }
            Err(_) => {
                info!(
                    "Audit & Replay Dashboard port {} already active (sharing SQLite audit.db with existing instance)",
                    port
                );
            }
        }
    });
}
