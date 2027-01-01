use std::collections::HashMap;
use std::io::Cursor;
use std::mem::size_of;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use windows::Win32::Foundation::{BOOL, HWND, LPARAM, RECT};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits,
    ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, SRCCOPY,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationElement, IUIAutomationTreeWalker,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
    KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_RIGHTDOWN,
    MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_WHEEL, MOUSEINPUT, VIRTUAL_KEY, VK_BACK, VK_CAPITAL,
    VK_CONTROL, VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE, VK_F1, VK_F10, VK_F11, VK_F12, VK_F2,
    VK_F3, VK_F4, VK_F5, VK_F6, VK_F7, VK_F8, VK_F9, VK_HOME, VK_LEFT, VK_LWIN, VK_MENU, VK_NEXT,
    VK_PRIOR, VK_RETURN, VK_RIGHT, VK_SHIFT, VK_SPACE, VK_TAB, VK_UP,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetForegroundWindow, GetSystemMetrics, GetWindowRect, GetWindowTextLengthW,
    GetWindowTextW, IsIconic, IsWindowVisible, SetCursorPos, SetForegroundWindow, ShowWindow,
    SM_CXSCREEN, SM_CYSCREEN, SW_RESTORE, WHEEL_DELTA,
};

use crate::platform::{
    A11yNode, AccessibilityTree, Bounds, CommandResult, DisplayInfo, DisplayMetrics, FindCriteria,
    InputSimulation, Key, MouseButton, PermissionStatus, Rect, ScreenCapture, SystemTools,
    WindowInfo,
};
use crate::safety::KillSwitch;

#[derive(Clone)]
struct CachedWinElement {
    node: A11yNode,
}

pub struct WindowsBackend {
    ref_cache: Arc<Mutex<HashMap<String, CachedWinElement>>>,
    next_ref: Arc<AtomicU64>,
}

impl WindowsBackend {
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

    /// Native Windows hardware kill switch listener (double-Escape within `window_ms`)
    /// using `GetAsyncKeyState(VK_ESCAPE)`.
    pub fn start_kill_switch_listener(&self, kill_switch: Arc<KillSwitch>, window_ms: u64) {
        std::thread::Builder::new()
            .name("ocu-windows-killswitch".into())
            .spawn(move || {
                let mut was_down = false;
                let mut last_press: Option<Instant> = None;
                let window = Duration::from_millis(window_ms);

                loop {
                    let state = unsafe { GetAsyncKeyState(VK_ESCAPE.0 as i32) };
                    let is_down = (state as u16 & 0x8000) != 0;

                    if is_down && !was_down {
                        let now = Instant::now();
                        if let Some(prev) = last_press {
                            if now.duration_since(prev) <= window {
                                kill_switch.trip("Double-Escape pressed on Windows");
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

    /// Helper: run a PowerShell command (used only for clipboard).
    async fn ps(script: &str) -> Result<String> {
        let output = tokio::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .output()
            .await
            .with_context(|| format!("Failed to run PowerShell: {}", script))?;
        if !output.status.success() {
            anyhow::bail!(
                "PowerShell failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    fn walk_uia(
        &self,
        walker: &IUIAutomationTreeWalker,
        el: &IUIAutomationElement,
        depth: u32,
        max_depth: u32,
        budget: &mut usize,
        cache: &mut HashMap<String, CachedWinElement>,
    ) -> A11yNode {
        unsafe {
            let label = el.CurrentName().map(|b| b.to_string()).unwrap_or_default();
            let role = el
                .CurrentLocalizedControlType()
                .map(|b| b.to_string())
                .unwrap_or_else(|_| "control".into());
            let rect = el.CurrentBoundingRectangle().unwrap_or_default();
            let enabled = el.CurrentIsEnabled().map(|b| b.as_bool()).unwrap_or(true);
            let focused = el
                .CurrentHasKeyboardFocus()
                .map(|b| b.as_bool())
                .unwrap_or(false);

            let bounds = Bounds {
                x: rect.left,
                y: rect.top,
                w: (rect.right - rect.left).max(0) as u32,
                h: (rect.bottom - rect.top).max(0) as u32,
            };

            let ref_id = self.alloc_ref();
            let mut children = Vec::new();

            if depth < max_depth && *budget > 0 {
                if let Ok(mut child) = walker.GetFirstChildElement(el) {
                    loop {
                        if *budget == 0 {
                            break;
                        }
                        *budget -= 1;
                        let child_node =
                            self.walk_uia(walker, &child, depth + 1, max_depth, budget, cache);
                        children.push(child_node);

                        match walker.GetNextSiblingElement(&child) {
                            Ok(next) => child = next,
                            Err(_) => break,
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
                enabled,
                focused,
                children,
                actions: vec!["click".into()],
            };

            let mut shallow = node.clone();
            shallow.children = vec![];
            cache.insert(ref_id, CachedWinElement { node: shallow });

            node
        }
    }
}

// ─── Native GDI Screen Capture ───────────────────────────────

#[async_trait::async_trait]
impl ScreenCapture for WindowsBackend {
    async fn capture_screen(&self, region: Option<Rect>) -> Result<Vec<u8>> {
        let (screen_w, screen_h) = self.display_size().await?;
        let (x, y, w, h) = match region {
            Some(r) => (r.x, r.y, r.width as i32, r.height as i32),
            None => (0, 0, screen_w as i32, screen_h as i32),
        };
        if w <= 0 || h <= 0 {
            anyhow::bail!("Invalid capture region dimensions: {}x{}", w, h);
        }

        let rgba = unsafe {
            let hdc_screen = GetDC(HWND::default());
            if hdc_screen.is_invalid() {
                anyhow::bail!("GetDC failed");
            }
            let hdc_mem = CreateCompatibleDC(hdc_screen);
            let hbmp = CreateCompatibleBitmap(hdc_screen, w, h);
            let old = SelectObject(hdc_mem, hbmp);

            let blt_ok = BitBlt(hdc_mem, 0, 0, w, h, hdc_screen, x, y, SRCCOPY);

            let mut bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w,
                    biHeight: -h, // top-down DIB
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };

            let mut buf = vec![0u8; (w * h * 4) as usize];
            if blt_ok.is_ok() {
                GetDIBits(
                    hdc_mem,
                    hbmp,
                    0,
                    h as u32,
                    Some(buf.as_mut_ptr() as *mut _),
                    &mut bmi,
                    DIB_RGB_COLORS,
                );
            }

            SelectObject(hdc_mem, old);
            let _ = DeleteObject(hbmp);
            let _ = DeleteDC(hdc_mem);
            ReleaseDC(HWND::default(), hdc_screen);

            blt_ok.context("BitBlt screen capture failed")?;

            // Swizzle BGRA -> RGBA
            for px in buf.chunks_exact_mut(4) {
                px.swap(0, 2);
                px[3] = 255;
            }
            buf
        };

        let img = image::RgbaImage::from_raw(w as u32, h as u32, rgba)
            .context("Failed to build RGBA image from GDI buffer")?;
        let mut out = Cursor::new(Vec::new());
        img.write_to(&mut out, image::ImageFormat::Png)?;
        Ok(out.into_inner())
    }

    async fn display_size(&self) -> Result<(u32, u32)> {
        unsafe {
            let w = GetSystemMetrics(SM_CXSCREEN).max(1) as u32;
            let h = GetSystemMetrics(SM_CYSCREEN).max(1) as u32;
            Ok((w, h))
        }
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

// ─── Native Win32 SendInput Simulation ───────────────────────

fn send_inputs(inputs: &[INPUT]) -> Result<()> {
    unsafe {
        let sent = SendInput(inputs, size_of::<INPUT>() as i32);
        if sent == 0 {
            anyhow::bail!("Win32 SendInput failed");
        }
    }
    Ok(())
}

fn mouse_input(flags: windows::Win32::UI::Input::KeyboardAndMouse::MOUSE_EVENT_FLAGS, data: u32) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouseData: data,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn key_input(vk: VIRTUAL_KEY, up: bool) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: if up { KEYEVENTF_KEYUP } else { Default::default() },
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn key_to_vk(key: &Key) -> Option<VIRTUAL_KEY> {
    match key {
        Key::Char(c) => {
            let u = c.to_ascii_uppercase();
            match u {
                'A'..='Z' | '0'..='9' => Some(VIRTUAL_KEY(u as u16)),
                ' ' => Some(VK_SPACE),
                '\n' | '\r' => Some(VK_RETURN),
                '\t' => Some(VK_TAB),
                _ => None,
            }
        }
        Key::Named(n) => match n.to_lowercase().as_str() {
            "enter" | "return" => Some(VK_RETURN),
            "tab" => Some(VK_TAB),
            "escape" | "esc" => Some(VK_ESCAPE),
            "space" => Some(VK_SPACE),
            "backspace" => Some(VK_BACK),
            "delete" => Some(VK_DELETE),
            "shift" => Some(VK_SHIFT),
            "control" | "ctrl" => Some(VK_CONTROL),
            "alt" | "option" => Some(VK_MENU),
            "meta" | "cmd" | "command" | "win" | "super" => Some(VK_LWIN),
            "capslock" | "caps_lock" => Some(VK_CAPITAL),
            "up" | "arrowup" => Some(VK_UP),
            "down" | "arrowdown" => Some(VK_DOWN),
            "left" | "arrowleft" => Some(VK_LEFT),
            "right" | "arrowright" => Some(VK_RIGHT),
            "home" => Some(VK_HOME),
            "end" => Some(VK_END),
            "pageup" | "page_up" => Some(VK_PRIOR),
            "pagedown" | "page_down" => Some(VK_NEXT),
            "f1" => Some(VK_F1), "f2" => Some(VK_F2), "f3" => Some(VK_F3), "f4" => Some(VK_F4),
            "f5" => Some(VK_F5), "f6" => Some(VK_F6), "f7" => Some(VK_F7), "f8" => Some(VK_F8),
            "f9" => Some(VK_F9), "f10" => Some(VK_F10), "f11" => Some(VK_F11), "f12" => Some(VK_F12),
            _ => None,
        },
    }
}

#[async_trait::async_trait]
impl InputSimulation for WindowsBackend {
    async fn mouse_move(&self, x: i32, y: i32) -> Result<()> {
        unsafe { SetCursorPos(x, y) }.context("SetCursorPos failed")?;
        Ok(())
    }

    async fn mouse_click(&self, x: i32, y: i32, button: MouseButton, clicks: u32) -> Result<()> {
        self.mouse_move(x, y).await?;
        let (down, up) = match button {
            MouseButton::Left => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
            MouseButton::Right => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
            MouseButton::Middle => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
        };
        let total = clicks.max(1);
        for c in 0..total {
            send_inputs(&[mouse_input(down, 0), mouse_input(up, 0)])?;
            if c + 1 < total {
                tokio::time::sleep(Duration::from_millis(45)).await;
            }
        }
        Ok(())
    }

    async fn mouse_drag(&self, from: (i32, i32), to: (i32, i32)) -> Result<()> {
        self.mouse_move(from.0, from.1).await?;
        send_inputs(&[mouse_input(MOUSEEVENTF_LEFTDOWN, 0)])?;
        let steps = 16;
        for i in 1..=steps {
            let t = i as f64 / steps as f64;
            let cx = (from.0 as f64 + (to.0 - from.0) as f64 * t).round() as i32;
            let cy = (from.1 as f64 + (to.1 - from.1) as f64 * t).round() as i32;
            self.mouse_move(cx, cy).await?;
            tokio::time::sleep(Duration::from_millis(8)).await;
        }
        send_inputs(&[mouse_input(MOUSEEVENTF_LEFTUP, 0)])?;
        Ok(())
    }

    async fn mouse_scroll(&self, x: i32, y: i32, delta_x: i32, delta_y: i32) -> Result<()> {
        self.mouse_move(x, y).await?;
        if delta_y != 0 {
            let amount = (delta_y * WHEEL_DELTA as i32) as u32;
            send_inputs(&[mouse_input(MOUSEEVENTF_WHEEL, amount)])?;
        }
        if delta_x != 0 {
            let amount = (delta_x * WHEEL_DELTA as i32) as u32;
            send_inputs(&[mouse_input(MOUSEEVENTF_HWHEEL, amount)])?;
        }
        Ok(())
    }

    async fn type_text(&self, text: &str) -> Result<()> {
        let mut inputs = Vec::with_capacity(text.len() * 2);
        for unit in text.encode_utf16() {
            if unit == b'\n' as u16 {
                inputs.push(key_input(VK_RETURN, false));
                inputs.push(key_input(VK_RETURN, true));
            } else if unit == b'\t' as u16 {
                inputs.push(key_input(VK_TAB, false));
                inputs.push(key_input(VK_TAB, true));
            } else {
                inputs.push(INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: VIRTUAL_KEY(0),
                            wScan: unit,
                            dwFlags: KEYEVENTF_UNICODE,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                });
                inputs.push(INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: VIRTUAL_KEY(0),
                            wScan: unit,
                            dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                });
            }
        }
        if !inputs.is_empty() {
            send_inputs(&inputs)?;
        }
        Ok(())
    }

    async fn key_press(&self, keys: &[Key], duration_ms: Option<u64>) -> Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let vks: Vec<VIRTUAL_KEY> = keys
            .iter()
            .filter_map(key_to_vk)
            .collect();
        if vks.is_empty() {
            anyhow::bail!("No supported Windows virtual keys in {:?}", keys);
        }

        let downs: Vec<INPUT> = vks.iter().map(|&vk| key_input(vk, false)).collect();
        send_inputs(&downs)?;

        tokio::time::sleep(Duration::from_millis(duration_ms.unwrap_or(20))).await;

        let ups: Vec<INPUT> = vks.iter().rev().map(|&vk| key_input(vk, true)).collect();
        send_inputs(&ups)?;
        Ok(())
    }
}

// ─── Native Windows UI Automation (UIA) ──────────────────────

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
impl AccessibilityTree for WindowsBackend {
    async fn get_tree(&self, depth: Option<u32>) -> Result<A11yNode> {
        let max_depth = depth.unwrap_or(5).min(12);
        let mut new_cache = HashMap::new();
        let mut budget = 400usize;

        let tree = unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            let automation: IUIAutomation =
                CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)
                    .context("Failed to initialize Windows UI Automation")?;
            let walker = automation
                .ControlViewWalker()
                .context("ControlViewWalker failed")?;

            // Prefer foreground window element so tree is focused and compact
            let fg = GetForegroundWindow();
            let root = if !fg.0.is_null() {
                automation
                    .ElementFromHandle(fg)
                    .or_else(|_| automation.GetRootElement())?
            } else {
                automation.GetRootElement()?
            };

            self.walk_uia(&walker, &root, 0, max_depth, &mut budget, &mut new_cache)
        };

        if let Ok(mut guard) = self.ref_cache.lock() {
            *guard = new_cache;
        }
        Ok(tree)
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
        let bounds = {
            let guard = self
                .ref_cache
                .lock()
                .map_err(|_| anyhow::anyhow!("UIA cache lock poisoned"))?;
            guard
                .get(ref_id)
                .with_context(|| format!("Element '{}' not found in UIA cache", ref_id))?
                .node
                .bounds
                .clone()
        };
        if bounds.w == 0 || bounds.h == 0 {
            anyhow::bail!("Element '{}' has empty bounds", ref_id);
        }
        let cx = bounds.x + (bounds.w / 2) as i32;
        let cy = bounds.y + (bounds.h / 2) as i32;
        self.mouse_click(cx, cy, MouseButton::Left, 1).await
    }

    async fn type_into_element(&self, ref_id: &str, text: &str) -> Result<()> {
        self.click_element(ref_id).await?;
        tokio::time::sleep(Duration::from_millis(30)).await;
        self.type_text(text).await
    }
}

// ─── Native System Tools ─────────────────────────────────────

struct EnumWindowsState {
    fg: HWND,
    windows: Vec<(HWND, WindowInfo)>,
}

unsafe extern "system" fn enum_windows_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let state = &mut *(lparam.0 as *mut EnumWindowsState);
    if !IsWindowVisible(hwnd).as_bool() {
        return BOOL(1);
    }
    let len = GetWindowTextLengthW(hwnd);
    if len <= 0 {
        return BOOL(1);
    }
    let mut buf = vec![0u16; (len + 1) as usize];
    let read = GetWindowTextW(hwnd, &mut buf);
    if read <= 0 {
        return BOOL(1);
    }
    let title = String::from_utf16_lossy(&buf[..read as usize]);
    let mut rect = RECT::default();
    let _ = GetWindowRect(hwnd, &mut rect);

    state.windows.push((
        hwnd,
        WindowInfo {
            id: (hwnd.0 as isize).to_string(),
            title,
            app_name: String::new(),
            bounds: Bounds {
                x: rect.left,
                y: rect.top,
                w: (rect.right - rect.left).max(0) as u32,
                h: (rect.bottom - rect.top).max(0) as u32,
            },
            minimized: IsIconic(hwnd).as_bool(),
            focused: hwnd == state.fg,
        },
    ));
    BOOL(1)
}

fn enumerate_native_windows() -> Vec<(HWND, WindowInfo)> {
    unsafe {
        let mut state = EnumWindowsState {
            fg: GetForegroundWindow(),
            windows: Vec::new(),
        };
        let _ = EnumWindows(
            Some(enum_windows_proc),
            LPARAM(&mut state as *mut EnumWindowsState as isize),
        );
        state.windows
    }
}

#[async_trait::async_trait]
impl SystemTools for WindowsBackend {
    async fn run_command(&self, command: &str, timeout_secs: u64) -> Result<CommandResult> {
        let output = tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            tokio::process::Command::new("cmd.exe")
                .args(["/C", command])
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
        Self::ps("Get-Clipboard").await
    }

    async fn clipboard_set(&self, text: &str) -> Result<()> {
        let mut child = tokio::process::Command::new("clip.exe")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .context("Failed to spawn clip.exe")?;
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            stdin.write_all(text.as_bytes()).await?;
        }
        child.wait().await?;
        Ok(())
    }

    async fn list_windows(&self) -> Result<Vec<WindowInfo>> {
        Ok(enumerate_native_windows()
            .into_iter()
            .map(|(_, info)| info)
            .collect())
    }

    async fn focus_window(&self, window_id: &str) -> Result<()> {
        let needle = window_id.to_lowercase();
        let target = enumerate_native_windows()
            .into_iter()
            .find(|(_, w)| w.id == window_id || w.title.to_lowercase().contains(&needle))
            .with_context(|| format!("Window '{}' not found", window_id))?;

        unsafe {
            let _ = ShowWindow(target.0, SW_RESTORE);
            let _ = SetForegroundWindow(target.0);
        }
        Ok(())
    }

    async fn check_permissions(&self) -> Result<PermissionStatus> {
        Ok(PermissionStatus {
            os: "windows".into(),
            accessibility: true,
            screen_recording: true,
            input_control: true,
            details: vec![
                "Using native Win32 SendInput, GDI BitBlt, EnumWindows, and UI Automation (UIA)."
                    .into(),
            ],
        })
    }
}
