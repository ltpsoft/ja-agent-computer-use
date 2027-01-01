use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tracing::{debug, warn};

use crate::platform::{
    A11yNode, AccessibilityTree, Bounds, CommandResult, DisplayInfo, DisplayMetrics, FindCriteria,
    InputSimulation, Key, MouseButton, PermissionStatus, Rect, ScreenCapture, SystemTools,
    WindowInfo,
};
use crate::safety::KillSwitch;

fn is_wayland() -> bool {
    std::env::var("WAYLAND_DISPLAY").map_or(false, |v| !v.is_empty())
        || std::env::var("XDG_SESSION_TYPE")
            .map(|v| v.eq_ignore_ascii_case("wayland"))
            .unwrap_or(false)
}

fn has_cmd(cmd: &str) -> bool {
    std::process::Command::new("which")
        .arg(cmd)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Try clipboard via wl-clipboard (Wayland), xclip, or xsel (X11).
fn clipboard_tool() -> Option<&'static str> {
    let order: &[&str] = if is_wayland() {
        &["wl-copy", "xclip", "xsel"]
    } else {
        &["xclip", "xsel", "wl-copy"]
    };
    order.iter().copied().find(|t| has_cmd(t))
}

fn tool_to_clipboard_cmd(tool: &str, write: bool) -> Result<(&'static str, &'static [&'static str])> {
    match (tool, write) {
        ("xclip", false) => Ok(("xclip", &["-o", "-selection", "clipboard"])),
        ("xclip", true) => Ok(("xclip", &["-i", "-selection", "clipboard"])),
        ("xsel", false) => Ok(("xsel", &["-o", "-b"])),
        ("xsel", true) => Ok(("xsel", &["-i", "-b"])),
        ("wl-copy", false) => Ok(("wl-paste", &["--no-newline"])),
        ("wl-copy", true) => Ok(("wl-copy", &["--"])),
        _ => Err(anyhow::anyhow!("Unknown clipboard tool: {}", tool)),
    }
}

#[derive(Clone)]
struct CachedLinuxElement {
    bus_name: String,
    object_path: String,
    node: A11yNode,
}

pub struct LinuxBackend {
    ref_cache: Arc<Mutex<HashMap<String, CachedLinuxElement>>>,
    next_ref: Arc<AtomicU64>,
}

impl LinuxBackend {
    pub fn new() -> Result<Self> {
        Ok(Self {
            ref_cache: Arc::new(Mutex::new(HashMap::new())),
            next_ref: Arc::new(AtomicU64::new(1)),
        })
    }

    fn alloc_ref(&self) -> String {
        let id = self.next_ref.fetch_add(1, Ordering::Relaxed);
        format!("e{}", id)
    }

    /// Hardware kill switch listener on X11 using native `x11rb` keymap polling
    /// (double-Escape within `window_ms`; X11 Escape keycode is 9).
    pub fn start_kill_switch_listener(&self, kill_switch: Arc<KillSwitch>, window_ms: u64) {
        if is_wayland() {
            debug!("Wayland session detected; X11 keymap kill-switch listener skipped (use safety/kill_switch tool)");
            return;
        }
        std::thread::Builder::new()
            .name("ocu-linux-killswitch".into())
            .spawn(move || {
                use x11rb::protocol::xproto::ConnectionExt;
                let Ok((conn, _)) = x11rb::connect(None) else {
                    debug!("Could not connect to X11 for kill-switch listener");
                    return;
                };

                let mut was_down = false;
                let mut last_press: Option<Instant> = None;
                let window = Duration::from_millis(window_ms);

                loop {
                    let is_down = conn
                        .query_keymap()
                        .ok()
                        .and_then(|cookie| cookie.reply().ok())
                        .map(|reply| {
                            // X11 keycode 9 = Escape -> byte 9/8 = 1, bit 9%8 = 1
                            (reply.keys[1] & (1 << 1)) != 0
                        })
                        .unwrap_or(false);

                    if is_down && !was_down {
                        let now = Instant::now();
                        if let Some(prev) = last_press {
                            if now.duration_since(prev) <= window {
                                kill_switch.trip("Double-Escape pressed on Linux/X11");
                                last_press = None;
                            } else {
                                last_press = Some(now);
                            }
                        } else {
                            last_press = Some(now);
                        }
                    }

                    was_down = is_down;
                    std::thread::sleep(Duration::from_millis(25));
                }
            })
            .ok();
    }

    /// Connect to the AT-SPI2 accessibility D-Bus.
    async fn connect_atspi() -> Result<zbus::Connection> {
        if let Ok(addr) = std::env::var("AT_SPI_BUS_ADDRESS") {
            if !addr.is_empty() {
                return Ok(zbus::connection::Builder::address(addr.as_str())?
                    .build()
                    .await?);
            }
        }
        let session = zbus::Connection::session().await?;
        let proxy = zbus::Proxy::new(
            &session,
            "org.a11y.Bus",
            "/org/a11y/bus",
            "org.a11y.Bus",
        )
        .await?;
        let addr: String = proxy.call("GetAddress", &()).await?;
        Ok(zbus::connection::Builder::address(addr.as_str())?
            .build()
            .await?)
    }

    /// Recursively walk an AT-SPI2 accessible node via D-Bus.
    fn walk_atspi<'a>(
        &'a self,
        conn: &'a zbus::Connection,
        bus_name: String,
        object_path: String,
        depth: u32,
        max_depth: u32,
        budget: &'a mut usize,
        cache: &'a mut HashMap<String, CachedLinuxElement>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<A11yNode>> + Send + 'a>> {
        Box::pin(async move {
            let acc = zbus::Proxy::new(
                conn,
                bus_name.as_str(),
                object_path.as_str(),
                "org.a11y.atspi.Accessible",
            )
            .await?;

            let label: String = acc.get_property("Name").await.unwrap_or_default();
            let role: String = acc
                .call("GetRoleName", &())
                .await
                .unwrap_or_else(|_| "unknown".into());

            // Query Component extents (screen coords = 0)
            let bounds = if let Ok(comp) = zbus::Proxy::new(
                conn,
                bus_name.as_str(),
                object_path.as_str(),
                "org.a11y.atspi.Component",
            )
            .await
            {
                match comp.call::<_, _, (i32, i32, i32, i32)>("GetExtents", &(0u32,)).await {
                    Ok((x, y, w, h)) => Bounds {
                        x,
                        y,
                        w: w.max(0) as u32,
                        h: h.max(0) as u32,
                    },
                    Err(_) => Bounds { x: 0, y: 0, w: 0, h: 0 },
                }
            } else {
                Bounds { x: 0, y: 0, w: 0, h: 0 }
            };

            let ref_id = self.alloc_ref();
            let mut children = Vec::new();

            if depth < max_depth && *budget > 0 {
                let child_count: i32 = acc.get_property("ChildCount").await.unwrap_or(0);
                for idx in 0..child_count.min(64) {
                    if *budget == 0 {
                        break;
                    }
                    if let Ok((child_bus, child_path)) = acc
                        .call::<_, _, (String, zbus::zvariant::OwnedObjectPath)>(
                            "GetChildAtIndex",
                            &(idx,),
                        )
                        .await
                    {
                        *budget -= 1;
                        let target_bus = if child_bus.is_empty() {
                            bus_name.clone()
                        } else {
                            child_bus
                        };
                        if let Ok(child_node) = self
                            .walk_atspi(
                                conn,
                                target_bus,
                                child_path.to_string(),
                                depth + 1,
                                max_depth,
                                budget,
                                cache,
                            )
                            .await
                        {
                            children.push(child_node);
                        }
                    }
                }
            }

            let node = A11yNode {
                ref_id: ref_id.clone(),
                role,
                label,
                value: None,
                bounds,
                enabled: true,
                focused: false,
                children,
                actions: vec![],
            };

            let mut shallow = node.clone();
            shallow.children = vec![];
            cache.insert(
                ref_id,
                CachedLinuxElement {
                    bus_name,
                    object_path,
                    node: shallow,
                },
            );

            Ok(node)
        })
    }

    /// Capture screen via grim (Wayland), import (ImageMagick), scrot, or gnome-screenshot.
    async fn capture_via_tool(region: Option<Rect>) -> Result<Vec<u8>> {
        if is_wayland() && has_cmd("grim") {
            return Self::capture_via_grim(region).await;
        }
        if has_cmd("import") {
            return Self::capture_via_import(region).await;
        }
        if has_cmd("scrot") {
            return Self::capture_via_scrot(region).await;
        }
        if has_cmd("grim") {
            return Self::capture_via_grim(region).await;
        }
        if has_cmd("gnome-screenshot") {
            return Self::capture_via_gnome(region).await;
        }
        Err(anyhow::anyhow!(
            "No screen capture tool found. Install: grim (Wayland), imagemagick/import (X11), scrot, or gnome-screenshot"
        ))
    }

    async fn capture_via_import(region: Option<Rect>) -> Result<Vec<u8>> {
        let mut cmd = tokio::process::Command::new("import");
        cmd.args(["-window", "root", "-quiet", "-quality", "95"]);
        if let Some(r) = region {
            cmd.arg("-crop")
                .arg(format!("{}x{}+{}+{}", r.width, r.height, r.x, r.y));
        }
        cmd.arg("png:-");
        let output = cmd.output().await?;
        if !output.status.success() {
            anyhow::bail!("import failed: {}", String::from_utf8_lossy(&output.stderr));
        }
        Ok(output.stdout)
    }

    async fn capture_via_scrot(region: Option<Rect>) -> Result<Vec<u8>> {
        let mut cmd = tokio::process::Command::new("scrot");
        cmd.args(["-q", "95", "-", "--silent"]);
        if let Some(r) = region {
            cmd.arg("-a")
                .arg(format!("{},{},{},{}", r.x, r.y, r.width, r.height));
        }
        let output = cmd.output().await?;
        if !output.status.success() {
            anyhow::bail!("scrot failed: {}", String::from_utf8_lossy(&output.stderr));
        }
        Ok(output.stdout)
    }

    async fn capture_via_grim(region: Option<Rect>) -> Result<Vec<u8>> {
        let mut cmd = tokio::process::Command::new("grim");
        cmd.args(["-t", "png"]);
        if let Some(r) = region {
            cmd.arg("-g")
                .arg(format!("{},{} {}x{}", r.x, r.y, r.width, r.height));
        }
        cmd.arg("-");
        let output = cmd.output().await?;
        if !output.status.success() {
            anyhow::bail!("grim failed: {}", String::from_utf8_lossy(&output.stderr));
        }
        Ok(output.stdout)
    }

    async fn capture_via_gnome(region: Option<Rect>) -> Result<Vec<u8>> {
        let file = std::env::temp_dir().join(format!("ocu-cap-{}.png", uuid::Uuid::new_v4()));
        let file_str = file.to_string_lossy().to_string();
        let mut cmd = tokio::process::Command::new("gnome-screenshot");
        cmd.args(["-f", &file_str]);
        if region.is_some() {
            cmd.arg("-a");
        } else {
            cmd.args(["-d", "0"]);
        }
        let output = cmd.output().await?;
        if !output.status.success() {
            anyhow::bail!(
                "gnome-screenshot failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let png = tokio::fs::read(&file).await?;
        let _ = tokio::fs::remove_file(&file).await;
        Ok(png)
    }
}

// ─── Screen Capture ──────────────────────────────────────────

#[async_trait::async_trait]
impl ScreenCapture for LinuxBackend {
    async fn capture_screen(&self, region: Option<Rect>) -> Result<Vec<u8>> {
        Self::capture_via_tool(region).await
    }

    async fn display_size(&self) -> Result<(u32, u32)> {
        // 1. Native X11 query via x11rb (fast, no subprocess)
        if !is_wayland() {
            if let Ok((conn, screen_num)) = x11rb::connect(None) {
                if let Some(screen) = conn.setup().roots.get(screen_num) {
                    return Ok((
                        screen.width_in_pixels as u32,
                        screen.height_in_pixels as u32,
                    ));
                }
            }
        }

        // 2. Fallback: xdpyinfo
        if let Ok(output) = tokio::process::Command::new("xdpyinfo").output().await {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                if let Some(dims) = line.trim().strip_prefix("dimensions:") {
                    let parts: Vec<&str> = dims.trim().splitn(2, 'x').collect();
                    if parts.len() >= 2 {
                        let w: u32 = parts[0].trim().parse().unwrap_or(1920);
                        let h: u32 = parts[1]
                            .trim()
                            .split_whitespace()
                            .next()
                            .unwrap_or("1080")
                            .parse()
                            .unwrap_or(1080);
                        return Ok((w, h));
                    }
                }
            }
        }

        // 3. Fallback: xdotool
        if let Ok(output) = tokio::process::Command::new("xdotool")
            .args(["getdisplaygeometry"])
            .output()
            .await
        {
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            let parts: Vec<&str> = stdout.trim().split_whitespace().collect();
            if parts.len() >= 2 {
                return Ok((parts[0].parse()?, parts[1].parse()?));
            }
        }

        Ok((1920, 1080))
    }

    async fn display_info(&self) -> Result<DisplayInfo> {
        let (w, h) = self.display_size().await?;
        Ok(DisplayInfo {
            logical_width: w,
            logical_height: h,
            pixel_width: w,
            pixel_height: h,
            scale_factor: 1.0,
            displays: vec![DisplayMetrics {
                id: 0,
                is_main: true,
                logical_width: w,
                logical_height: h,
                pixel_width: w,
                pixel_height: h,
                scale_factor: 1.0,
                origin_x: 0,
                origin_y: 0,
            }],
        })
    }
}

// ─── Input Simulation (X11 xdotool + Wayland ydotool/wtype) ──

async fn run_tool(bin: &str, args: &[&str]) -> Result<String> {
    let output = tokio::process::Command::new(bin)
        .args(args)
        .output()
        .await
        .map_err(|e| anyhow::anyhow!("{} not available: {}", bin, e))?;
    if !output.status.success() {
        anyhow::bail!(
            "{} {:?} failed: {}",
            bin,
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

async fn xdotool(args: &[&str]) -> Result<String> {
    run_tool("xdotool", args).await
}

fn xdotool_button(b: MouseButton) -> &'static str {
    match b {
        MouseButton::Left => "1",
        MouseButton::Middle => "2",
        MouseButton::Right => "3",
    }
}

fn ydotool_button(b: MouseButton) -> &'static str {
    match b {
        MouseButton::Left => "0xC0",
        MouseButton::Right => "0xC1",
        MouseButton::Middle => "0xC2",
    }
}

fn xdotool_key(key: &Key) -> String {
    match key {
        Key::Char(c) => c.to_string(),
        Key::Named(n) => {
            let s = match n.to_lowercase().as_str() {
                "enter" | "return" => "Return",
                "tab" => "Tab",
                "escape" | "esc" => "Escape",
                "space" => "space",
                "backspace" => "BackSpace",
                "delete" => "Delete",
                "shift" => "Shift_L",
                "control" | "ctrl" => "Control_L",
                "alt" | "option" => "Alt_L",
                "meta" | "cmd" | "command" | "super" | "win" => "Super_L",
                "capslock" | "caps_lock" => "Caps_Lock",
                "up" => "Up",
                "down" => "Down",
                "left" => "Left",
                "right" => "Right",
                "home" => "Home",
                "end" => "End",
                "pageup" | "page_up" => "Page_Up",
                "pagedown" | "page_down" => "Page_Down",
                "f1" => "F1", "f2" => "F2", "f3" => "F3", "f4" => "F4",
                "f5" => "F5", "f6" => "F6", "f7" => "F7", "f8" => "F8",
                "f9" => "F9", "f10" => "F10", "f11" => "F11", "f12" => "F12",
                _ => n,
            };
            s.to_string()
        }
    }
}

#[async_trait::async_trait]
impl InputSimulation for LinuxBackend {
    async fn mouse_move(&self, x: i32, y: i32) -> Result<()> {
        if is_wayland() && has_cmd("ydotool") {
            run_tool("ydotool", &["mousemove", "--absolute", "-x", &x.to_string(), "-y", &y.to_string()]).await?;
            return Ok(());
        }
        xdotool(&["mousemove", &x.to_string(), &y.to_string()]).await?;
        Ok(())
    }

    async fn mouse_click(&self, x: i32, y: i32, button: MouseButton, clicks: u32) -> Result<()> {
        self.mouse_move(x, y).await?;
        let total = clicks.max(1);
        if is_wayland() && has_cmd("ydotool") {
            let code = ydotool_button(button);
            for _ in 0..total {
                run_tool("ydotool", &["click", code]).await?;
            }
            return Ok(());
        }
        let btn = xdotool_button(button);
        xdotool(&["click", "--repeat", &total.to_string(), "--delay", "45", btn]).await?;
        Ok(())
    }

    async fn mouse_drag(&self, from: (i32, i32), to: (i32, i32)) -> Result<()> {
        self.mouse_move(from.0, from.1).await?;
        xdotool(&["mousedown", "1"]).await?;
        let steps = 10;
        for i in 1..=steps {
            let t = i as f64 / steps as f64;
            let cx = (from.0 as f64 + (to.0 - from.0) as f64 * t).round() as i32;
            let cy = (from.1 as f64 + (to.1 - from.1) as f64 * t).round() as i32;
            xdotool(&["mousemove", &cx.to_string(), &cy.to_string()]).await?;
            tokio::time::sleep(Duration::from_millis(8)).await;
        }
        xdotool(&["mouseup", "1"]).await?;
        Ok(())
    }

    async fn mouse_scroll(&self, x: i32, y: i32, dx: i32, dy: i32) -> Result<()> {
        self.mouse_move(x, y).await?;
        if dy != 0 {
            let dir = if dy > 0 { "4" } else { "5" };
            let count = dy.unsigned_abs().to_string();
            xdotool(&["click", "--repeat", &count, dir]).await?;
        }
        if dx != 0 {
            let dir = if dx > 0 { "7" } else { "6" };
            let count = dx.unsigned_abs().to_string();
            xdotool(&["click", "--repeat", &count, dir]).await?;
        }
        Ok(())
    }

    async fn type_text(&self, text: &str) -> Result<()> {
        if is_wayland() {
            if has_cmd("wtype") {
                run_tool("wtype", &["--", text]).await?;
                return Ok(());
            }
            if has_cmd("ydotool") {
                run_tool("ydotool", &["type", "--", text]).await?;
                return Ok(());
            }
        }
        xdotool(&["type", "--clearmodifiers", "--delay", "0", "--", text]).await?;
        Ok(())
    }

    async fn key_press(&self, keys: &[Key], duration_ms: Option<u64>) -> Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let xd_keys: Vec<String> = keys.iter().map(xdotool_key).collect();

        if let Some(ms) = duration_ms {
            for k in &xd_keys {
                xdotool(&["keydown", k]).await?;
            }
            tokio::time::sleep(Duration::from_millis(ms)).await;
            for k in xd_keys.iter().rev() {
                xdotool(&["keyup", k]).await?;
            }
        } else {
            // xdotool expects combos joined with '+' (e.g. Control_L+Shift_L+a)
            let combo = xd_keys.join("+");
            xdotool(&["key", "--clearmodifiers", &combo]).await?;
        }
        Ok(())
    }
}

// ─── Accessibility Tree (AT-SPI2 via zbus + xdotool fallback) ─

fn collect_matching_nodes(node: &A11yNode, criteria: &FindCriteria, out: &mut Vec<A11yNode>) {
    let role_ok = criteria.role.as_ref().map_or(true, |r| {
        node.role.to_lowercase().contains(&r.to_lowercase())
    });
    let label_ok = criteria.label.as_ref().map_or(true, |l| {
        node.label.to_lowercase().contains(&l.to_lowercase())
    });
    let text_ok = criteria.text.as_ref().map_or(true, |t| {
        let needle = t.to_lowercase();
        node.label.to_lowercase().contains(&needle)
            || node
                .value
                .as_ref()
                .map_or(false, |v| v.to_lowercase().contains(&needle))
    });

    if role_ok
        && label_ok
        && text_ok
        && (criteria.role.is_some() || criteria.label.is_some() || criteria.text.is_some())
    {
        let mut flat = node.clone();
        flat.children = vec![];
        out.push(flat);
    }

    for child in &node.children {
        collect_matching_nodes(child, criteria, out);
    }
}

#[async_trait::async_trait]
impl AccessibilityTree for LinuxBackend {
    async fn get_tree(&self, depth: Option<u32>) -> Result<A11yNode> {
        let max_depth = depth.unwrap_or(5).min(12);

        // 1. Try real AT-SPI2 accessibility tree over D-Bus
        if let Ok(conn) = Self::connect_atspi().await {
            let mut new_cache = HashMap::new();
            let mut budget = 400usize;
            match self
                .walk_atspi(
                    &conn,
                    "org.a11y.atspi.Registry".into(),
                    "/org/a11y/atspi/accessible/root".into(),
                    0,
                    max_depth,
                    &mut budget,
                    &mut new_cache,
                )
                .await
            {
                Ok(tree) => {
                    if let Ok(mut guard) = self.ref_cache.lock() {
                        *guard = new_cache;
                    }
                    return Ok(tree);
                }
                Err(e) => {
                    warn!("AT-SPI2 traversal failed ({}), falling back to active window", e);
                }
            }
        }

        // 2. Fallback: active window via xdotool
        let output = tokio::process::Command::new("xdotool")
            .args(["getactivewindow"])
            .output()
            .await;
        let win_id = match output {
            Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
            _ => "root".into(),
        };

        let title = if win_id != "root" {
            tokio::process::Command::new("xdotool")
                .args(["getwindowname", &win_id])
                .output()
                .await
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default()
        } else {
            "Linux Desktop".into()
        };

        let (w, h) = self.display_size().await.unwrap_or((1920, 1080));

        Ok(A11yNode {
            ref_id: win_id,
            role: "window".into(),
            label: title,
            value: None,
            bounds: Bounds { x: 0, y: 0, w, h },
            enabled: true,
            focused: true,
            children: vec![],
            actions: vec!["screenshot".into(), "click".into(), "type".into()],
        })
    }

    async fn find_element(&self, criteria: &FindCriteria) -> Result<Vec<A11yNode>> {
        let tree = self.get_tree(Some(6)).await?;
        let mut matches = Vec::new();
        collect_matching_nodes(&tree, criteria, &mut matches);
        Ok(matches)
    }

    async fn get_element_info(&self, ref_id: &str) -> Result<A11yNode> {
        if let Ok(guard) = self.ref_cache.lock() {
            if let Some(cached) = guard.get(ref_id) {
                return Ok(cached.node.clone());
            }
        }
        anyhow::bail!(
            "Accessibility element '{}' not found in cache. Call a11y/tree or a11y/find first.",
            ref_id
        )
    }

    async fn click_element(&self, ref_id: &str) -> Result<()> {
        let cached = {
            let guard = self
                .ref_cache
                .lock()
                .map_err(|_| anyhow::anyhow!("AT-SPI cache lock poisoned"))?;
            guard.get(ref_id).cloned()
        };

        if let Some(el) = cached {
            // 1. Try AT-SPI2 Action::DoAction(0)
            if let Ok(conn) = Self::connect_atspi().await {
                if let Ok(action) = zbus::Proxy::new(
                    &conn,
                    el.bus_name.as_str(),
                    el.object_path.as_str(),
                    "org.a11y.atspi.Action",
                )
                .await
                {
                    if action.call::<_, _, bool>("DoAction", &(0i32,)).await.unwrap_or(false) {
                        return Ok(());
                    }
                }
            }
            // 2. Fallback: click center of element bounds
            if el.node.bounds.w > 0 && el.node.bounds.h > 0 {
                let cx = el.node.bounds.x + (el.node.bounds.w / 2) as i32;
                let cy = el.node.bounds.y + (el.node.bounds.h / 2) as i32;
                return self.mouse_click(cx, cy, MouseButton::Left, 1).await;
            }
        }

        // Legacy window-id fallback via xdotool
        xdotool(&["windowactivate", "--sync", ref_id]).await?;
        xdotool(&["click", "--window", ref_id, "1"]).await?;
        Ok(())
    }

    async fn type_into_element(&self, ref_id: &str, text: &str) -> Result<()> {
        self.click_element(ref_id).await?;
        tokio::time::sleep(Duration::from_millis(30)).await;
        self.type_text(text).await
    }
}

// ─── System Tools ────────────────────────────────────────────

#[async_trait::async_trait]
impl SystemTools for LinuxBackend {
    async fn run_command(&self, command: &str, timeout_secs: u64) -> Result<CommandResult> {
        let output = tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            tokio::process::Command::new("sh")
                .args(["-c", command])
                .output(),
        )
        .await
        .map_err(|_| anyhow::anyhow!("Command timed out after {}s", timeout_secs))??;

        Ok(CommandResult {
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            exit_code: output.status.code().unwrap_or(-1),
        })
    }

    async fn clipboard_get(&self) -> Result<String> {
        let tool = clipboard_tool().context("Install xclip, xsel, or wl-clipboard")?;
        let (cmd, args) = tool_to_clipboard_cmd(tool, false)?;
        let output = tokio::process::Command::new(cmd).args(args).output().await?;
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    async fn clipboard_set(&self, text: &str) -> Result<()> {
        let tool = clipboard_tool().context("Install xclip, xsel, or wl-clipboard")?;
        let (cmd, args) = tool_to_clipboard_cmd(tool, true)?;
        let mut child = tokio::process::Command::new(cmd)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            stdin.write_all(text.as_bytes()).await?;
        }
        child.wait().await?;
        Ok(())
    }

    async fn list_windows(&self) -> Result<Vec<WindowInfo>> {
        let output = tokio::process::Command::new("wmctrl")
            .args(["-lG"])
            .output()
            .await
            .map_err(|e| anyhow::anyhow!("wmctrl not available: {}", e))?;

        let mut windows = Vec::new();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            // Format: <win_id> <desktop> <x> <y> <w> <h> <host> <title...>
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 8 {
                let id = parts[0].to_string();
                let x = parts[2].parse().unwrap_or(0);
                let y = parts[3].parse().unwrap_or(0);
                let w = parts[4].parse().unwrap_or(0);
                let h = parts[5].parse().unwrap_or(0);
                let title = parts[7..].join(" ");
                windows.push(WindowInfo {
                    id,
                    title,
                    app_name: parts[6].to_string(),
                    bounds: Bounds { x, y, w, h },
                    minimized: false,
                    focused: false,
                });
            }
        }
        Ok(windows)
    }

    async fn focus_window(&self, window_id: &str) -> Result<()> {
        tokio::process::Command::new("wmctrl")
            .args(["-i", "-a", window_id])
            .output()
            .await
            .map_err(|e| anyhow::anyhow!("wmctrl focus: {}", e))?;
        Ok(())
    }

    async fn check_permissions(&self) -> Result<PermissionStatus> {
        let wayland = is_wayland();
        let has_capture = if wayland {
            has_cmd("grim") || has_cmd("gnome-screenshot")
        } else {
            has_cmd("import") || has_cmd("scrot") || has_cmd("gnome-screenshot")
        };
        let has_input = if wayland {
            has_cmd("ydotool") || has_cmd("wtype") || has_cmd("xdotool")
        } else {
            has_cmd("xdotool")
        };
        let has_atspi = Self::connect_atspi().await.is_ok();

        let mut details = vec![format!(
            "Display server: {}",
            if wayland { "Wayland" } else { "X11" }
        )];
        if !has_capture {
            details.push(if wayland {
                "Install 'grim' for Wayland screen capture".into()
            } else {
                "Install 'scrot' or 'imagemagick' (import) for X11 screen capture".into()
            });
        }
        if !has_input {
            details.push(if wayland {
                "Install 'ydotool' and 'wtype' for Wayland input simulation".into()
            } else {
                "Install 'xdotool' for X11 input simulation".into()
            });
        }
        if !has_atspi {
            details.push("AT-SPI2 D-Bus not reachable; falling back to window-level a11y".into());
        }

        Ok(PermissionStatus {
            os: "linux".into(),
            accessibility: has_atspi,
            screen_recording: has_capture,
            input_control: has_input,
            details,
        })
    }
}
