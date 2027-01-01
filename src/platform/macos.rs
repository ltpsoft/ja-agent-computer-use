use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr;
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

// ═══════════════════════════════════════════════════════════════════════════
//  Native macOS Framework FFI (CoreFoundation, CoreGraphics, ApplicationServices)
// ═══════════════════════════════════════════════════════════════════════════

type CFTypeRef = *const c_void;
type CFStringRef = *const c_void;
type CFArrayRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFNumberRef = *const c_void;
type CFBooleanRef = *const c_void;
type CFTypeID = usize;
type CFIndex = isize;

type CGDirectDisplayID = u32;
type CGDisplayModeRef = *const c_void;
type CGEventSourceRef = *const c_void;
type CGEventRef = *const c_void;
type AXUIElementRef = *const c_void;
type AXValueRef = *const c_void;
type AXError = i32;

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const K_CF_NUMBER_SINT32_TYPE: i32 = 3;
const K_CF_NUMBER_SINT64_TYPE: i32 = 4;
const K_CF_NUMBER_FLOAT64_TYPE: i32 = 6;

const K_CG_EVENT_SOURCE_STATE_COMBINED_SESSION: i32 = 0;
const K_CG_EVENT_SOURCE_STATE_HID_SYSTEM: i32 = 1;
const K_CG_HID_EVENT_TAP: u32 = 0;

// CGEventType
const K_CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
const K_CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
const K_CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
const K_CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
const K_CG_EVENT_MOUSE_MOVED: u32 = 5;
const K_CG_EVENT_LEFT_MOUSE_DRAGGED: u32 = 6;
const K_CG_EVENT_OTHER_MOUSE_DOWN: u32 = 25;
const K_CG_EVENT_OTHER_MOUSE_UP: u32 = 26;

// CGMouseButton
const K_CG_MOUSE_BUTTON_LEFT: u32 = 0;
const K_CG_MOUSE_BUTTON_RIGHT: u32 = 1;
const K_CG_MOUSE_BUTTON_CENTER: u32 = 2;

// CGEventField
const K_CG_MOUSE_EVENT_CLICK_STATE: u32 = 1;

// CGScrollEventUnit
const K_CG_SCROLL_EVENT_UNIT_LINE: u32 = 1;

// CGEventFlags
const K_CG_EVENT_FLAG_MASK_SHIFT: u64 = 0x0002_0000;
const K_CG_EVENT_FLAG_MASK_CONTROL: u64 = 0x0004_0000;
const K_CG_EVENT_FLAG_MASK_ALTERNATE: u64 = 0x0008_0000;
const K_CG_EVENT_FLAG_MASK_COMMAND: u64 = 0x0010_0000;

// CGWindowListOption
const K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY: u32 = 1 << 0;
const K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS: u32 = 1 << 4;

// AXError & AXValueType
const K_AX_ERROR_SUCCESS: AXError = 0;
const K_AX_VALUE_TYPE_CGPOINT: u32 = 1;
const K_AX_VALUE_TYPE_CGSIZE: u32 = 2;

// macOS Virtual Keycodes
const K_VK_ESCAPE: u16 = 0x35;
const K_VK_RETURN: u16 = 0x24;
const K_VK_TAB: u16 = 0x30;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct CGPoint {
    x: f64,
    y: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct CGSize {
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct CGRect {
    origin: CGPoint,
    size: CGSize,
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFBooleanTrue: CFBooleanRef;
    fn CFRetain(cf: CFTypeRef) -> CFTypeRef;
    fn CFRelease(cf: CFTypeRef);
    fn CFGetTypeID(cf: CFTypeRef) -> CFTypeID;

    fn CFStringGetTypeID() -> CFTypeID;
    fn CFStringCreateWithBytes(
        alloc: CFTypeRef,
        bytes: *const u8,
        num_bytes: CFIndex,
        encoding: u32,
        is_external_representation: u8,
    ) -> CFStringRef;
    fn CFStringGetLength(the_string: CFStringRef) -> CFIndex;
    fn CFStringGetMaximumSizeForEncoding(length: CFIndex, encoding: u32) -> CFIndex;
    fn CFStringGetCString(
        the_string: CFStringRef,
        buffer: *mut u8,
        buffer_size: CFIndex,
        encoding: u32,
    ) -> u8;

    fn CFArrayGetTypeID() -> CFTypeID;
    fn CFArrayGetCount(the_array: CFArrayRef) -> CFIndex;
    fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: CFIndex) -> CFTypeRef;

    fn CFDictionaryGetTypeID() -> CFTypeID;
    fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;

    fn CFNumberGetTypeID() -> CFTypeID;
    fn CFNumberGetValue(number: CFNumberRef, the_type: i32, value_ptr: *mut c_void) -> u8;

    fn CFBooleanGetTypeID() -> CFTypeID;
    fn CFBooleanGetValue(boolean: CFBooleanRef) -> u8;
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGMainDisplayID() -> CGDirectDisplayID;
    fn CGGetActiveDisplayList(
        max_displays: u32,
        active_displays: *mut CGDirectDisplayID,
        display_count: *mut u32,
    ) -> i32;
    fn CGDisplayBounds(display: CGDirectDisplayID) -> CGRect;
    fn CGDisplayPixelsWide(display: CGDirectDisplayID) -> usize;
    fn CGDisplayPixelsHigh(display: CGDirectDisplayID) -> usize;
    fn CGDisplayCopyDisplayMode(display: CGDirectDisplayID) -> CGDisplayModeRef;
    fn CGDisplayModeGetPixelWidth(mode: CGDisplayModeRef) -> usize;
    fn CGDisplayModeGetPixelHeight(mode: CGDisplayModeRef) -> usize;
    fn CGDisplayModeRelease(mode: CGDisplayModeRef);

    fn CGPreflightScreenCaptureAccess() -> bool;
    fn CGEventSourceKeyState(state_id: i32, key: u16) -> bool;

    fn CGEventSourceCreate(state_id: i32) -> CGEventSourceRef;
    fn CGEventCreateMouseEvent(
        source: CGEventSourceRef,
        mouse_type: u32,
        mouse_cursor_position: CGPoint,
        mouse_button: u32,
    ) -> CGEventRef;
    fn CGEventSetIntegerValueField(event: CGEventRef, field: u32, value: i64);
    fn CGEventCreateScrollWheelEvent(
        source: CGEventSourceRef,
        units: u32,
        wheel_count: u32,
        wheel1: i32,
        wheel2: i32,
    ) -> CGEventRef;
    fn CGEventCreateKeyboardEvent(
        source: CGEventSourceRef,
        virtual_key: u16,
        key_down: bool,
    ) -> CGEventRef;
    fn CGEventKeyboardSetUnicodeString(
        event: CGEventRef,
        string_length: usize,
        unicode_string: *const u16,
    );
    fn CGEventSetFlags(event: CGEventRef, flags: u64);
    fn CGEventPost(tap: u32, event: CGEventRef);
    fn CGEventCreate(source: CGEventSourceRef) -> CGEventRef;
    fn CGEventGetLocation(event: CGEventRef) -> CGPoint;

    fn CGWindowListCopyWindowInfo(option: u32, relative_to_window: u32) -> CFArrayRef;
    fn CGRectMakeWithDictionaryRepresentation(dict: CFDictionaryRef, rect: *mut CGRect) -> bool;
}

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXIsProcessTrusted() -> bool;
    fn AXUIElementCreateSystemWide() -> AXUIElementRef;
    fn AXUIElementCreateApplication(pid: i32) -> AXUIElementRef;
    fn AXUIElementCopyAttributeValue(
        element: AXUIElementRef,
        attribute: CFStringRef,
        value: *mut CFTypeRef,
    ) -> AXError;
    fn AXUIElementSetAttributeValue(
        element: AXUIElementRef,
        attribute: CFStringRef,
        value: CFTypeRef,
    ) -> AXError;
    fn AXUIElementCopyActionNames(element: AXUIElementRef, names: *mut CFArrayRef) -> AXError;
    fn AXUIElementPerformAction(element: AXUIElementRef, action: CFStringRef) -> AXError;
    fn AXValueGetTypeID() -> CFTypeID;
    fn AXValueGetValue(value: AXValueRef, value_type: u32, value_ptr: *mut c_void) -> bool;
}

// ─── Safe RAII CF / AX Wrappers ──────────────────────────────

/// Owned CoreFoundation reference that releases on Drop.
struct CfOwned(CFTypeRef);

// CoreFoundation objects used here (AXUIElementRef, CFStringRef, etc.) are thread-safe to
// retain/release and query across threads.
unsafe impl Send for CfOwned {}
unsafe impl Sync for CfOwned {}

impl CfOwned {
    unsafe fn from_create(ptr: CFTypeRef) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self(ptr))
        }
    }

    unsafe fn from_retained(ptr: CFTypeRef) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            CFRetain(ptr);
            Some(Self(ptr))
        }
    }

    fn as_ptr(&self) -> CFTypeRef {
        self.0
    }
}

impl Clone for CfOwned {
    fn clone(&self) -> Self {
        unsafe {
            CFRetain(self.0);
        }
        Self(self.0)
    }
}

impl Drop for CfOwned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CFRelease(self.0);
            }
        }
    }
}

fn cf_string(s: &str) -> CfOwned {
    unsafe {
        let ptr = CFStringCreateWithBytes(
            ptr::null(),
            s.as_ptr(),
            s.len() as CFIndex,
            K_CF_STRING_ENCODING_UTF8,
            0,
        );
        CfOwned::from_create(ptr).expect("CFStringCreateWithBytes failed")
    }
}

unsafe fn cf_to_string(val: CFTypeRef) -> Option<String> {
    if val.is_null() {
        return None;
    }
    if CFGetTypeID(val) == CFStringGetTypeID() {
        let len = CFStringGetLength(val);
        let max_size = CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) + 1;
        let mut buf = vec![0u8; max_size as usize];
        if CFStringGetCString(val, buf.as_mut_ptr(), max_size, K_CF_STRING_ENCODING_UTF8) != 0 {
            let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            return String::from_utf8(buf[..nul].to_vec()).ok();
        }
    } else if CFGetTypeID(val) == CFNumberGetTypeID() {
        let mut n: i64 = 0;
        if CFNumberGetValue(val, K_CF_NUMBER_SINT64_TYPE, &mut n as *mut i64 as *mut c_void) != 0 {
            return Some(n.to_string());
        }
        let mut f: f64 = 0.0;
        if CFNumberGetValue(val, K_CF_NUMBER_FLOAT64_TYPE, &mut f as *mut f64 as *mut c_void) != 0 {
            return Some(f.to_string());
        }
    } else if CFGetTypeID(val) == CFBooleanGetTypeID() {
        return Some((CFBooleanGetValue(val) != 0).to_string());
    }
    None
}

unsafe fn cf_to_bool(val: CFTypeRef) -> Option<bool> {
    if val.is_null() {
        return None;
    }
    if CFGetTypeID(val) == CFBooleanGetTypeID() {
        return Some(CFBooleanGetValue(val) != 0);
    }
    None
}

unsafe fn cf_to_i32(val: CFTypeRef) -> Option<i32> {
    if val.is_null() || CFGetTypeID(val) != CFNumberGetTypeID() {
        return None;
    }
    let mut n: i32 = 0;
    if CFNumberGetValue(val, K_CF_NUMBER_SINT32_TYPE, &mut n as *mut i32 as *mut c_void) != 0 {
        Some(n)
    } else {
        None
    }
}

unsafe fn ax_copy_attr(el: AXUIElementRef, attr: &str) -> Option<CfOwned> {
    let key = cf_string(attr);
    let mut val: CFTypeRef = ptr::null();
    let err = AXUIElementCopyAttributeValue(el, key.as_ptr(), &mut val);
    if err == K_AX_ERROR_SUCCESS {
        CfOwned::from_create(val)
    } else {
        None
    }
}

unsafe fn ax_attr_string(el: AXUIElementRef, attr: &str) -> Option<String> {
    let val = ax_copy_attr(el, attr)?;
    cf_to_string(val.as_ptr())
}

unsafe fn ax_attr_bool(el: AXUIElementRef, attr: &str) -> Option<bool> {
    let val = ax_copy_attr(el, attr)?;
    cf_to_bool(val.as_ptr())
}

unsafe fn ax_bounds(el: AXUIElementRef) -> Bounds {
    let mut pos = CGPoint::default();
    let mut size = CGSize::default();

    if let Some(p_val) = ax_copy_attr(el, "AXPosition") {
        if CFGetTypeID(p_val.as_ptr()) == AXValueGetTypeID() {
            AXValueGetValue(
                p_val.as_ptr(),
                K_AX_VALUE_TYPE_CGPOINT,
                &mut pos as *mut CGPoint as *mut c_void,
            );
        }
    }
    if let Some(s_val) = ax_copy_attr(el, "AXSize") {
        if CFGetTypeID(s_val.as_ptr()) == AXValueGetTypeID() {
            AXValueGetValue(
                s_val.as_ptr(),
                K_AX_VALUE_TYPE_CGSIZE,
                &mut size as *mut CGSize as *mut c_void,
            );
        }
    }

    Bounds {
        x: pos.x.round() as i32,
        y: pos.y.round() as i32,
        w: size.width.max(0.0).round() as u32,
        h: size.height.max(0.0).round() as u32,
    }
}

unsafe fn ax_actions(el: AXUIElementRef) -> Vec<String> {
    let mut arr: CFArrayRef = ptr::null();
    if AXUIElementCopyActionNames(el, &mut arr) != K_AX_ERROR_SUCCESS || arr.is_null() {
        return vec![];
    }
    let Some(owned) = CfOwned::from_create(arr) else {
        return vec![];
    };
    let count = CFArrayGetCount(owned.as_ptr());
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count {
        let item = CFArrayGetValueAtIndex(owned.as_ptr(), i);
        if let Some(s) = cf_to_string(item) {
            out.push(s);
        }
    }
    out
}

// ═══════════════════════════════════════════════════════════════════════════
//  MacOSBackend
// ═══════════════════════════════════════════════════════════════════════════

struct CachedAxElement {
    element: CfOwned,
    node: A11yNode,
}

/// Manages the optional native macOS transparent cursor & ripple overlay (`ja-computer-overlay`).
struct OverlayBridge {
    enabled: bool,
    client: String,
    child: Mutex<Option<std::process::Child>>,
}

impl OverlayBridge {
    fn new() -> Self {
        let enabled = std::env::var("JA_COMPUTER_CURSOR_OVERLAY")
            .map(|v| !matches!(v.to_lowercase().as_str(), "0" | "false" | "no"))
            .unwrap_or(true);
        let client = std::env::var("JA_COMPUTER_CLIENT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "antigravity".into());
        Self {
            enabled,
            client,
            child: Mutex::new(None),
        }
    }

    fn find_overlay_binary() -> Option<std::path::PathBuf> {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let sibling = dir.join("ja-computer-overlay");
                if sibling.exists() {
                    return Some(sibling);
                }
            }
        }
        None
    }

    fn send(&self, payload: serde_json::Value) {
        if !self.enabled {
            return;
        }
        let Ok(mut guard) = self.child.lock() else {
            return;
        };

        // Ensure child is spawned and alive
        let needs_spawn = match guard.as_mut() {
            Some(c) => c.try_wait().ok().flatten().is_some(),
            None => true,
        };
        if needs_spawn {
            let Some(bin) = Self::find_overlay_binary() else {
                return;
            };
            match std::process::Command::new(bin)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                Ok(c) => *guard = Some(c),
                Err(_) => return,
            }
        }

        if let Some(ref mut c) = *guard {
            if let Some(ref mut stdin) = c.stdin {
                use std::io::Write;
                if let Ok(line) = serde_json::to_string(&payload) {
                    let _ = writeln!(stdin, "{}", line);
                    let _ = stdin.flush();
                }
            }
        }
    }

    fn move_to(&self, x: i32, y: i32, label: Option<&str>) {
        self.send(serde_json::json!({
            "cmd": "move",
            "x": x,
            "y": y,
            "client": self.client,
            "label": label,
        }));
    }

    fn click_at(&self, x: i32, y: i32, label: Option<&str>) {
        self.send(serde_json::json!({
            "cmd": "click",
            "x": x,
            "y": y,
            "client": self.client,
            "label": label,
        }));
    }

    fn highlight_box(&self, bounds: &Bounds) {
        if bounds.w == 0 || bounds.h == 0 {
            return;
        }
        self.send(serde_json::json!({
            "cmd": "highlight",
            "x": bounds.x,
            "y": bounds.y,
            "w": bounds.w,
            "h": bounds.h,
            "client": self.client,
        }));
    }

    fn set_status(&self, text: Option<&str>) {
        self.send(serde_json::json!({
            "cmd": "status",
            "text": text.unwrap_or(""),
            "client": self.client,
        }));
    }
}

pub struct MacOSBackend {
    ref_cache: Arc<Mutex<HashMap<String, CachedAxElement>>>,
    next_ref: Arc<AtomicU64>,
    overlay: Arc<OverlayBridge>,
}

impl MacOSBackend {
    pub fn new() -> Result<Self> {
        Ok(Self {
            ref_cache: Arc::new(Mutex::new(HashMap::new())),
            next_ref: Arc::new(AtomicU64::new(1)),
            overlay: Arc::new(OverlayBridge::new()),
        })
    }

    fn current_cursor_pos() -> Option<(f64, f64)> {
        unsafe {
            let ev = CfOwned::from_create(CGEventCreate(ptr::null()))?;
            let pt = CGEventGetLocation(ev.as_ptr());
            Some((pt.x, pt.y))
        }
    }

    /// Smoothly glide the real macOS cursor from its current position to `(tx, ty)`
    /// while animating the transparent agent cursor overlay.
    async fn glide_cursor(&self, tx: i32, ty: i32, label: Option<&str>) -> Result<()> {
        self.overlay.move_to(tx, ty, label);
        let (ex, ey) = (tx as f64, ty as f64);
        if let Some((sx, sy)) = Self::current_cursor_pos() {
            let dist = ((ex - sx).powi(2) + (ey - sy).powi(2)).sqrt();
            if dist > 12.0 {
                let steps = 10;
                for i in 1..=steps {
                    let t = i as f64 / steps as f64;
                    // Ease-out quadratic
                    let ease = 1.0 - (1.0 - t) * (1.0 - t);
                    let cx = sx + (ex - sx) * ease;
                    let cy = sy + (ey - sy) * ease;
                    post_mouse_event(K_CG_EVENT_MOUSE_MOVED, cx, cy, K_CG_MOUSE_BUTTON_LEFT, None)?;
                    tokio::time::sleep(Duration::from_millis(8)).await;
                }
                return Ok(());
            }
        }
        post_mouse_event(K_CG_EVENT_MOUSE_MOVED, ex, ey, K_CG_MOUSE_BUTTON_LEFT, None)
    }

    /// Hardware kill switch listener (OpenAI Skydive style):
    /// Polls `CGEventSourceKeyState` for double-pressing Escape within `window_ms`.
    /// Requires no extra Input Monitoring permission.
    pub fn start_kill_switch_listener(&self, kill_switch: Arc<KillSwitch>, window_ms: u64) {
        std::thread::Builder::new()
            .name("ocu-macos-killswitch".into())
            .spawn(move || {
                let mut was_down = false;
                let mut last_press: Option<Instant> = None;
                let window = Duration::from_millis(window_ms);

                loop {
                    let is_down = unsafe {
                        CGEventSourceKeyState(K_CG_EVENT_SOURCE_STATE_COMBINED_SESSION, K_VK_ESCAPE)
                    };

                    if is_down && !was_down {
                        let now = Instant::now();
                        if let Some(prev) = last_press {
                            if now.duration_since(prev) <= window {
                                kill_switch.trip("Double-Escape pressed on macOS");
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

    /// Query native CoreGraphics display metrics (logical points, physical pixels, Retina scale).
    fn query_display_info() -> DisplayInfo {
        unsafe {
            let main_id = CGMainDisplayID();
            let mut ids = [0u32; 16];
            let mut count: u32 = 0;
            let err = CGGetActiveDisplayList(ids.len() as u32, ids.as_mut_ptr(), &mut count);

            let display_ids: Vec<CGDirectDisplayID> = if err == 0 && count > 0 {
                ids[..count as usize].to_vec()
            } else {
                vec![main_id]
            };

            let mut displays = Vec::with_capacity(display_ids.len());
            for id in display_ids {
                let bounds = CGDisplayBounds(id);
                let logical_w = bounds.size.width.max(1.0).round() as u32;
                let logical_h = bounds.size.height.max(1.0).round() as u32;

                let (pixel_w, pixel_h) = {
                    let mode = CGDisplayCopyDisplayMode(id);
                    if !mode.is_null() {
                        let pw = CGDisplayModeGetPixelWidth(mode) as u32;
                        let ph = CGDisplayModeGetPixelHeight(mode) as u32;
                        CGDisplayModeRelease(mode);
                        (pw.max(logical_w), ph.max(logical_h))
                    } else {
                        (
                            CGDisplayPixelsWide(id) as u32,
                            CGDisplayPixelsHigh(id) as u32,
                        )
                    }
                };

                let scale = if logical_w > 0 {
                    (pixel_w as f64 / logical_w as f64).max(1.0)
                } else {
                    1.0
                };

                displays.push(DisplayMetrics {
                    id,
                    is_main: id == main_id,
                    logical_width: logical_w,
                    logical_height: logical_h,
                    pixel_width: pixel_w,
                    pixel_height: pixel_h,
                    scale_factor: (scale * 100.0).round() / 100.0,
                    origin_x: bounds.origin.x.round() as i32,
                    origin_y: bounds.origin.y.round() as i32,
                });
            }

            let main = displays
                .iter()
                .find(|d| d.is_main)
                .or_else(|| displays.first())
                .cloned()
                .unwrap_or(DisplayMetrics {
                    id: main_id,
                    is_main: true,
                    logical_width: 1920,
                    logical_height: 1080,
                    pixel_width: 1920,
                    pixel_height: 1080,
                    scale_factor: 1.0,
                    origin_x: 0,
                    origin_y: 0,
                });

            DisplayInfo {
                logical_width: main.logical_width,
                logical_height: main.logical_height,
                pixel_width: main.pixel_width,
                pixel_height: main.pixel_height,
                scale_factor: main.scale_factor,
                displays,
            }
        }
    }

    fn alloc_ref(&self) -> String {
        let id = self.next_ref.fetch_add(1, Ordering::Relaxed);
        format!("e{}", id)
    }

    /// Walk an AXUIElement tree up to `max_depth` and `max_nodes` to keep token cost bounded.
    fn walk_ax_tree(
        &self,
        el: &CfOwned,
        depth: u32,
        max_depth: u32,
        node_budget: &mut usize,
        cache: &mut HashMap<String, CachedAxElement>,
    ) -> A11yNode {
        unsafe {
            let role = ax_attr_string(el.as_ptr(), "AXRole").unwrap_or_else(|| "AXUnknown".into());
            let title = ax_attr_string(el.as_ptr(), "AXTitle").unwrap_or_default();
            let desc = ax_attr_string(el.as_ptr(), "AXDescription").unwrap_or_default();
            let placeholder = ax_attr_string(el.as_ptr(), "AXPlaceholderValue").unwrap_or_default();
            let value = ax_attr_string(el.as_ptr(), "AXValue").filter(|v| !v.is_empty());

            let label = if !title.is_empty() {
                title
            } else if !desc.is_empty() {
                desc
            } else if !placeholder.is_empty() {
                placeholder
            } else if role == "AXStaticText" {
                value.clone().unwrap_or_default()
            } else {
                String::new()
            };

            let bounds = ax_bounds(el.as_ptr());
            let enabled = ax_attr_bool(el.as_ptr(), "AXEnabled").unwrap_or(true);
            let focused = ax_attr_bool(el.as_ptr(), "AXFocused").unwrap_or(false);
            let actions = ax_actions(el.as_ptr());
            let ref_id = self.alloc_ref();

            let mut children = Vec::new();
            if depth < max_depth && *node_budget > 0 {
                if let Some(kids_cf) = ax_copy_attr(el.as_ptr(), "AXChildren") {
                    if CFGetTypeID(kids_cf.as_ptr()) == CFArrayGetTypeID() {
                        let count = CFArrayGetCount(kids_cf.as_ptr());
                        for i in 0..count {
                            if *node_budget == 0 {
                                break;
                            }
                            let child_ptr = CFArrayGetValueAtIndex(kids_cf.as_ptr(), i);
                            if let Some(child_owned) = CfOwned::from_retained(child_ptr) {
                                *node_budget -= 1;
                                let child_node = self.walk_ax_tree(
                                    &child_owned,
                                    depth + 1,
                                    max_depth,
                                    node_budget,
                                    cache,
                                );
                                children.push(child_node);
                            }
                        }
                    }
                }
            }

            let node = A11yNode {
                ref_id: ref_id.clone(),
                role,
                label,
                value,
                bounds,
                enabled,
                focused,
                children,
                actions,
            };

            // Cache shallow copy (without children subtree) + retained AXUIElementRef
            let mut cached_node = node.clone();
            cached_node.children = vec![];
            cache.insert(
                ref_id,
                CachedAxElement {
                    element: el.clone(),
                    node: cached_node,
                },
            );

            node
        }
    }

    fn get_focused_app_element() -> Result<CfOwned> {
        unsafe {
            if !AXIsProcessTrusted() {
                anyhow::bail!(
                    "macOS Accessibility permission not granted. Enable your terminal/app in \
                     System Settings > Privacy & Security > Accessibility."
                );
            }
            let sys = CfOwned::from_create(AXUIElementCreateSystemWide())
                .context("AXUIElementCreateSystemWide failed")?;
            ax_copy_attr(sys.as_ptr(), "AXFocusedApplication")
                .context("No focused application found via AXFocusedApplication")
        }
    }
}

// ─── Screen Capture ──────────────────────────────────────────

#[async_trait::async_trait]
impl ScreenCapture for MacOSBackend {
    async fn capture_screen(&self, region: Option<Rect>) -> Result<Vec<u8>> {
        self.capture_display(None, region).await
    }

    async fn capture_display(&self, display: Option<u32>, region: Option<Rect>) -> Result<Vec<u8>> {
        // On macOS 14/15/26, `screencapture` internally uses ScreenCaptureKit (unlike deprecated
        // CGDisplayCreateImage which fails on macOS 15+ Sequoia/Tahoe) and respects logical point
        // coordinates for `-R` and 1-based monitor index for `-D`.
        let file = std::env::temp_dir().join(format!("ocu-cap-{}.png", uuid::Uuid::new_v4()));
        let file_str = file.to_string_lossy().to_string();

        let mut cmd = tokio::process::Command::new("screencapture");
        cmd.arg("-x").arg("-t").arg("png");
        if let Some(d) = display.filter(|&d| d > 0) {
            cmd.arg("-D").arg(d.to_string());
        }
        if let Some(r) = region {
            cmd.arg("-R")
                .arg(format!("{},{},{},{}", r.x, r.y, r.width, r.height));
        }
        cmd.arg(&file_str);

        let output = cmd
            .output()
            .await
            .context("Failed to execute screencapture")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            anyhow::bail!(
                "screencapture failed (check Screen Recording permission in System Settings): {}",
                stderr.trim()
            );
        }

        let png = tokio::fs::read(&file)
            .await
            .context("Failed to read captured PNG")?;
        let _ = tokio::fs::remove_file(&file).await;
        Ok(png)
    }

    async fn display_size(&self) -> Result<(u32, u32)> {
        let info = Self::query_display_info();
        Ok((info.logical_width, info.logical_height))
    }

    async fn display_info(&self) -> Result<DisplayInfo> {
        Ok(Self::query_display_info())
    }
}

// ─── Native CoreGraphics Input Simulation ────────────────────

fn post_mouse_event(
    event_type: u32,
    x: f64,
    y: f64,
    button: u32,
    click_state: Option<i64>,
) -> Result<()> {
    unsafe {
        let source = CfOwned::from_create(CGEventSourceCreate(K_CG_EVENT_SOURCE_STATE_HID_SYSTEM))
            .context("CGEventSourceCreate failed")?;
        let event = CfOwned::from_create(CGEventCreateMouseEvent(
            source.as_ptr(),
            event_type,
            CGPoint { x, y },
            button,
        ))
        .context("CGEventCreateMouseEvent failed")?;
        if let Some(clicks) = click_state {
            CGEventSetIntegerValueField(event.as_ptr(), K_CG_MOUSE_EVENT_CLICK_STATE, clicks);
        }
        CGEventPost(K_CG_HID_EVENT_TAP, event.as_ptr());
        Ok(())
    }
}

fn post_key_event(keycode: u16, key_down: bool, flags: u64) -> Result<()> {
    unsafe {
        let source = CfOwned::from_create(CGEventSourceCreate(K_CG_EVENT_SOURCE_STATE_HID_SYSTEM))
            .context("CGEventSourceCreate failed")?;
        let event = CfOwned::from_create(CGEventCreateKeyboardEvent(
            source.as_ptr(),
            keycode,
            key_down,
        ))
        .context("CGEventCreateKeyboardEvent failed")?;
        if flags != 0 {
            CGEventSetFlags(event.as_ptr(), flags);
        }
        CGEventPost(K_CG_HID_EVENT_TAP, event.as_ptr());
        Ok(())
    }
}

fn post_unicode_chunk(utf16: &[u16]) -> Result<()> {
    unsafe {
        let source = CfOwned::from_create(CGEventSourceCreate(K_CG_EVENT_SOURCE_STATE_HID_SYSTEM))
            .context("CGEventSourceCreate failed")?;
        let down = CfOwned::from_create(CGEventCreateKeyboardEvent(source.as_ptr(), 0, true))
            .context("CGEventCreateKeyboardEvent(down) failed")?;
        CGEventKeyboardSetUnicodeString(down.as_ptr(), utf16.len(), utf16.as_ptr());
        CGEventPost(K_CG_HID_EVENT_TAP, down.as_ptr());

        let up = CfOwned::from_create(CGEventCreateKeyboardEvent(source.as_ptr(), 0, false))
            .context("CGEventCreateKeyboardEvent(up) failed")?;
        CGEventKeyboardSetUnicodeString(up.as_ptr(), utf16.len(), utf16.as_ptr());
        CGEventPost(K_CG_HID_EVENT_TAP, up.as_ptr());
        Ok(())
    }
}

fn modifier_flag_for_key(key: &Key) -> Option<u64> {
    match key {
        Key::Named(n) => match n.to_lowercase().as_str() {
            "cmd" | "command" | "meta" | "super" => Some(K_CG_EVENT_FLAG_MASK_COMMAND),
            "shift" => Some(K_CG_EVENT_FLAG_MASK_SHIFT),
            "ctrl" | "control" => Some(K_CG_EVENT_FLAG_MASK_CONTROL),
            "alt" | "opt" | "option" => Some(K_CG_EVENT_FLAG_MASK_ALTERNATE),
            _ => None,
        },
        _ => None,
    }
}

/// Map a `Key` to its macOS virtual keycode (US ANSI layout).
pub fn macos_keycode(key: &Key) -> Option<u16> {
    match key {
        Key::Char(c) => match c.to_ascii_lowercase() {
            'a' => Some(0x00), 's' => Some(0x01), 'd' => Some(0x02), 'f' => Some(0x03),
            'h' => Some(0x04), 'g' => Some(0x05), 'z' => Some(0x06), 'x' => Some(0x07),
            'c' => Some(0x08), 'v' => Some(0x09), 'b' => Some(0x0B), 'q' => Some(0x0C),
            'w' => Some(0x0D), 'e' => Some(0x0E), 'r' => Some(0x0F), 'y' => Some(0x10),
            't' => Some(0x11), '1' => Some(0x12), '2' => Some(0x13), '3' => Some(0x14),
            '4' => Some(0x15), '6' => Some(0x16), '5' => Some(0x17), '=' => Some(0x18),
            '9' => Some(0x19), '7' => Some(0x1A), '-' => Some(0x1B), '8' => Some(0x1C),
            '0' => Some(0x1D), ']' => Some(0x1E), 'o' => Some(0x1F), 'u' => Some(0x20),
            '[' => Some(0x21), 'i' => Some(0x22), 'p' => Some(0x23), 'l' => Some(0x25),
            'j' => Some(0x26), '\'' => Some(0x27), 'k' => Some(0x28), ';' => Some(0x29),
            '\\' => Some(0x2A), ',' => Some(0x2B), '/' => Some(0x2C), 'n' => Some(0x2D),
            'm' => Some(0x2E), '.' => Some(0x2F), '`' => Some(0x32), ' ' => Some(0x31),
            '\n' | '\r' => Some(K_VK_RETURN),
            '\t' => Some(K_VK_TAB),
            _ => None,
        },
        Key::Named(n) => match n.to_lowercase().as_str() {
            "enter" | "return" => Some(K_VK_RETURN),
            "tab" => Some(K_VK_TAB),
            "space" => Some(0x31),
            "backspace" => Some(0x33),
            "escape" | "esc" => Some(K_VK_ESCAPE),
            "delete" | "forwarddelete" | "forward_delete" => Some(0x75),
            "cmd" | "command" | "meta" | "super" => Some(0x37),
            "shift" => Some(0x38),
            "capslock" | "caps_lock" => Some(0x39),
            "alt" | "opt" | "option" => Some(0x3A),
            "ctrl" | "control" => Some(0x3B),
            "home" => Some(0x73),
            "pageup" | "page_up" => Some(0x74),
            "end" => Some(0x77),
            "pagedown" | "page_down" => Some(0x79),
            "left" | "arrowleft" => Some(0x7B),
            "right" | "arrowright" => Some(0x7C),
            "down" | "arrowdown" => Some(0x7D),
            "up" | "arrowup" => Some(0x7E),
            "f1" => Some(0x7A), "f2" => Some(0x78), "f3" => Some(0x63), "f4" => Some(0x76),
            "f5" => Some(0x60), "f6" => Some(0x61), "f7" => Some(0x62), "f8" => Some(0x64),
            "f9" => Some(0x65), "f10" => Some(0x6D), "f11" => Some(0x67), "f12" => Some(0x6F),
            _ => None,
        },
    }
}

#[async_trait::async_trait]
impl InputSimulation for MacOSBackend {
    async fn mouse_move(&self, x: i32, y: i32) -> Result<()> {
        self.glide_cursor(x, y, None).await
    }

    async fn mouse_click(&self, x: i32, y: i32, button: MouseButton, clicks: u32) -> Result<()> {
        let (down_ty, up_ty, cg_btn) = match button {
            MouseButton::Left => (
                K_CG_EVENT_LEFT_MOUSE_DOWN,
                K_CG_EVENT_LEFT_MOUSE_UP,
                K_CG_MOUSE_BUTTON_LEFT,
            ),
            MouseButton::Right => (
                K_CG_EVENT_RIGHT_MOUSE_DOWN,
                K_CG_EVENT_RIGHT_MOUSE_UP,
                K_CG_MOUSE_BUTTON_RIGHT,
            ),
            MouseButton::Middle => (
                K_CG_EVENT_OTHER_MOUSE_DOWN,
                K_CG_EVENT_OTHER_MOUSE_UP,
                K_CG_MOUSE_BUTTON_CENTER,
            ),
        };

        // Smoothly glide cursor to target and animate click ripple on overlay
        self.glide_cursor(x, y, None).await?;
        self.overlay.click_at(x, y, None);
        tokio::time::sleep(Duration::from_millis(12)).await;

        let total = clicks.max(1);
        for c in 1..=total {
            post_mouse_event(down_ty, x as f64, y as f64, cg_btn, Some(c as i64))?;
            tokio::time::sleep(Duration::from_millis(12)).await;
            post_mouse_event(up_ty, x as f64, y as f64, cg_btn, Some(c as i64))?;
            if c < total {
                tokio::time::sleep(Duration::from_millis(45)).await;
            }
        }
        Ok(())
    }

    async fn mouse_drag(&self, from: (i32, i32), to: (i32, i32)) -> Result<()> {
        let (sx, sy) = (from.0 as f64, from.1 as f64);
        let (ex, ey) = (to.0 as f64, to.1 as f64);

        self.glide_cursor(from.0, from.1, None).await?;
        self.overlay.click_at(from.0, from.1, None);
        tokio::time::sleep(Duration::from_millis(10)).await;
        post_mouse_event(K_CG_EVENT_LEFT_MOUSE_DOWN, sx, sy, K_CG_MOUSE_BUTTON_LEFT, Some(1))?;

        // Smoothly interpolate drag points so macOS apps recognize drag gestures
        let steps = 16;
        for i in 1..=steps {
            let t = i as f64 / steps as f64;
            let cx = sx + (ex - sx) * t;
            let cy = sy + (ey - sy) * t;
            post_mouse_event(K_CG_EVENT_LEFT_MOUSE_DRAGGED, cx, cy, K_CG_MOUSE_BUTTON_LEFT, None)?;
            self.overlay.move_to(cx.round() as i32, cy.round() as i32, None);
            tokio::time::sleep(Duration::from_millis(8)).await;
        }

        post_mouse_event(K_CG_EVENT_LEFT_MOUSE_UP, ex, ey, K_CG_MOUSE_BUTTON_LEFT, Some(1))?;
        Ok(())
    }

    async fn mouse_scroll(&self, x: i32, y: i32, delta_x: i32, delta_y: i32) -> Result<()> {
        self.glide_cursor(x, y, None).await?;
        tokio::time::sleep(Duration::from_millis(8)).await;

        unsafe {
            let source = CfOwned::from_create(CGEventSourceCreate(K_CG_EVENT_SOURCE_STATE_HID_SYSTEM))
                .context("CGEventSourceCreate failed")?;
            let event = CfOwned::from_create(CGEventCreateScrollWheelEvent(
                source.as_ptr(),
                K_CG_SCROLL_EVENT_UNIT_LINE,
                2,
                delta_y,
                delta_x,
            ))
            .context("CGEventCreateScrollWheelEvent failed")?;
            CGEventPost(K_CG_HID_EVENT_TAP, event.as_ptr());
        }
        Ok(())
    }

    async fn type_text(&self, text: &str) -> Result<()> {
        // Send newline/tab as real key events, and all other text via UTF-16 Unicode chunks
        // (macOS CGEventKeyboardSetUnicodeString supports up to 20 UTF-16 units per event).
        let mut buf: Vec<u16> = Vec::with_capacity(16);

        let flush = |b: &mut Vec<u16>| -> Result<()> {
            if !b.is_empty() {
                post_unicode_chunk(b)?;
                b.clear();
            }
            Ok(())
        };

        for ch in text.chars() {
            match ch {
                '\n' | '\r' => {
                    flush(&mut buf)?;
                    post_key_event(K_VK_RETURN, true, 0)?;
                    post_key_event(K_VK_RETURN, false, 0)?;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                '\t' => {
                    flush(&mut buf)?;
                    post_key_event(K_VK_TAB, true, 0)?;
                    post_key_event(K_VK_TAB, false, 0)?;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                _ => {
                    let mut enc = [0u16; 2];
                    let slice = ch.encode_utf16(&mut enc);
                    if buf.len() + slice.len() > 16 {
                        flush(&mut buf)?;
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    buf.extend_from_slice(slice);
                }
            }
        }
        flush(&mut buf)?;
        Ok(())
    }

    async fn key_press(&self, keys: &[Key], duration_ms: Option<u64>) -> Result<()> {
        if keys.is_empty() {
            return Ok(());
        }

        let mut flags: u64 = 0;
        let mut non_modifiers: Vec<&Key> = Vec::new();

        for k in keys {
            if let Some(f) = modifier_flag_for_key(k) {
                flags |= f;
            } else {
                non_modifiers.push(k);
            }
        }

        let hold = Duration::from_millis(duration_ms.unwrap_or(20));

        if non_modifiers.is_empty() {
            // Modifier-only press (e.g. ["Cmd"])
            for k in keys {
                if let Some(code) = macos_keycode(k) {
                    post_key_event(code, true, flags)?;
                }
            }
            tokio::time::sleep(hold).await;
            for k in keys.iter().rev() {
                if let Some(code) = macos_keycode(k) {
                    post_key_event(code, false, 0)?;
                }
            }
            return Ok(());
        }

        // Press all non-modifier keys with the combined modifier flags
        let mut codes = Vec::with_capacity(non_modifiers.len());
        for k in non_modifiers {
            if let Some(code) = macos_keycode(k) {
                codes.push(code);
            } else if let Key::Char(c) = k {
                // Fallback for non-ANSI Unicode char
                let mut enc = [0u16; 2];
                let slice = c.encode_utf16(&mut enc);
                post_unicode_chunk(slice)?;
            } else {
                anyhow::bail!("Unsupported macOS key: {:?}", k);
            }
        }

        for &code in &codes {
            post_key_event(code, true, flags)?;
        }
        tokio::time::sleep(hold).await;
        for &code in codes.iter().rev() {
            post_key_event(code, false, flags)?;
        }
        Ok(())
    }
}

// ─── Native Accessibility Tree (AXUIElement) ─────────────────

#[async_trait::async_trait]
impl AccessibilityTree for MacOSBackend {
    async fn get_tree(&self, depth: Option<u32>) -> Result<A11yNode> {
        let max_depth = depth.unwrap_or(6).min(16);
        let app = Self::get_focused_app_element()?;

        let mut new_cache = HashMap::new();
        let mut budget = 500usize;
        let tree = self.walk_ax_tree(&app, 0, max_depth, &mut budget, &mut new_cache);

        if let Ok(mut guard) = self.ref_cache.lock() {
            *guard = new_cache;
        }
        debug!("Captured macOS AX tree (root={}, depth={})", tree.label, max_depth);
        Ok(tree)
    }

    async fn find_element(&self, criteria: &FindCriteria) -> Result<Vec<A11yNode>> {
        let tree = self.get_tree(Some(8)).await?;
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
        let (element, bounds) = {
            let guard = self.ref_cache.lock().map_err(|_| anyhow::anyhow!("AX cache lock poisoned"))?;
            let cached = guard
                .get(ref_id)
                .with_context(|| format!("Element '{}' not found in AX cache", ref_id))?;
            (cached.element.clone(), cached.node.bounds.clone())
        };

        if bounds.w > 0 && bounds.h > 0 {
            let cx = bounds.x + (bounds.w / 2) as i32;
            let cy = bounds.y + (bounds.h / 2) as i32;
            self.overlay.highlight_box(&bounds);
            self.overlay.click_at(cx, cy, None);
        }

        // 1. Try native AXPress action first (deterministic, works even if slightly occluded)
        let pressed = unsafe {
            let action = cf_string("AXPress");
            AXUIElementPerformAction(element.as_ptr(), action.as_ptr()) == K_AX_ERROR_SUCCESS
        };
        if pressed {
            return Ok(());
        }

        // 2. Fallback: native CGEvent click at center of the element's AX bounds
        if bounds.w > 0 && bounds.h > 0 {
            let cx = bounds.x + (bounds.w / 2) as i32;
            let cy = bounds.y + (bounds.h / 2) as i32;
            self.mouse_click(cx, cy, MouseButton::Left, 1).await?;
            return Ok(());
        }

        anyhow::bail!(
            "Element '{}' did not support AXPress and has empty bounds",
            ref_id
        )
    }

    async fn type_into_element(&self, ref_id: &str, text: &str) -> Result<()> {
        let (element, bounds) = {
            let guard = self.ref_cache.lock().map_err(|_| anyhow::anyhow!("AX cache lock poisoned"))?;
            let cached = guard
                .get(ref_id)
                .with_context(|| format!("Element '{}' not found in AX cache", ref_id))?;
            (cached.element.clone(), cached.node.bounds.clone())
        };

        // 1. Focus the element via AXFocused = true
        let focused = unsafe {
            let attr = cf_string("AXFocused");
            AXUIElementSetAttributeValue(element.as_ptr(), attr.as_ptr(), kCFBooleanTrue)
                == K_AX_ERROR_SUCCESS
        };
        if !focused && bounds.w > 0 && bounds.h > 0 {
            let cx = bounds.x + (bounds.w / 2) as i32;
            let cy = bounds.y + (bounds.h / 2) as i32;
            self.mouse_click(cx, cy, MouseButton::Left, 1).await?;
            tokio::time::sleep(Duration::from_millis(30)).await;
        }

        // 2. Try AXValue direct set, fallback to native CGEvent typing
        let set_ok = unsafe {
            let attr = cf_string("AXValue");
            let val = cf_string(text);
            AXUIElementSetAttributeValue(element.as_ptr(), attr.as_ptr(), val.as_ptr())
                == K_AX_ERROR_SUCCESS
        };
        if !set_ok {
            self.type_text(text).await?;
        }
        Ok(())
    }
}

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

    if role_ok && label_ok && text_ok && (criteria.role.is_some() || criteria.label.is_some() || criteria.text.is_some()) {
        let mut flat = node.clone();
        flat.children = vec![];
        out.push(flat);
    }

    for child in &node.children {
        collect_matching_nodes(child, criteria, out);
    }
}

// ─── Native System Tools (CGWindowList + TCC + pbcopy/pbpaste) ─

struct NativeWindowEntry {
    info: WindowInfo,
    pid: i32,
}

fn list_native_windows() -> Vec<NativeWindowEntry> {
    unsafe {
        let options =
            K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY | K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS;
        let arr = CGWindowListCopyWindowInfo(options, 0);
        let Some(owned) = CfOwned::from_create(arr) else {
            return vec![];
        };

        let k_number = cf_string("kCGWindowNumber");
        let k_name = cf_string("kCGWindowName");
        let k_owner = cf_string("kCGWindowOwnerName");
        let k_owner_pid = cf_string("kCGWindowOwnerPID");
        let k_bounds = cf_string("kCGWindowBounds");
        let k_layer = cf_string("kCGWindowLayer");

        let count = CFArrayGetCount(owned.as_ptr());
        let mut out = Vec::new();
        let mut first_normal = true;

        for i in 0..count {
            let dict = CFArrayGetValueAtIndex(owned.as_ptr(), i);
            if dict.is_null() || CFGetTypeID(dict) != CFDictionaryGetTypeID() {
                continue;
            }

            // Skip menu bar / system overlay layers (normal app windows are layer 0)
            let layer = cf_to_i32(CFDictionaryGetValue(dict, k_layer.as_ptr())).unwrap_or(0);
            if layer != 0 {
                continue;
            }

            let win_num = cf_to_i32(CFDictionaryGetValue(dict, k_number.as_ptr())).unwrap_or(0);
            let pid = cf_to_i32(CFDictionaryGetValue(dict, k_owner_pid.as_ptr())).unwrap_or(0);
            let app_name =
                cf_to_string(CFDictionaryGetValue(dict, k_owner.as_ptr())).unwrap_or_default();
            let title =
                cf_to_string(CFDictionaryGetValue(dict, k_name.as_ptr())).unwrap_or_default();

            let mut cg_rect = CGRect::default();
            let bounds_dict = CFDictionaryGetValue(dict, k_bounds.as_ptr());
            if !bounds_dict.is_null() && CFGetTypeID(bounds_dict) == CFDictionaryGetTypeID() {
                CGRectMakeWithDictionaryRepresentation(bounds_dict, &mut cg_rect);
            }

            if app_name.is_empty() && title.is_empty() {
                continue;
            }

            let focused = first_normal;
            first_normal = false;

            out.push(NativeWindowEntry {
                pid,
                info: WindowInfo {
                    id: win_num.to_string(),
                    title: if title.is_empty() { app_name.clone() } else { title },
                    app_name,
                    bounds: Bounds {
                        x: cg_rect.origin.x.round() as i32,
                        y: cg_rect.origin.y.round() as i32,
                        w: cg_rect.size.width.max(0.0).round() as u32,
                        h: cg_rect.size.height.max(0.0).round() as u32,
                    },
                    minimized: false,
                    focused,
                },
            });
        }

        out
    }
}

#[async_trait::async_trait]
impl SystemTools for MacOSBackend {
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
        let output = tokio::process::Command::new("pbpaste").output().await?;
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    async fn clipboard_set(&self, text: &str) -> Result<()> {
        let mut child = tokio::process::Command::new("pbcopy")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()?;
        use tokio::io::AsyncWriteExt;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(text.as_bytes()).await?;
        }
        child.wait().await?;
        Ok(())
    }

    async fn list_windows(&self) -> Result<Vec<WindowInfo>> {
        Ok(list_native_windows().into_iter().map(|w| w.info).collect())
    }

    async fn focus_window(&self, window_id: &str) -> Result<()> {
        let needle = window_id.to_lowercase();
        let windows = list_native_windows();
        let target = windows
            .into_iter()
            .find(|w| {
                w.info.id == window_id
                    || w.info.title.to_lowercase().contains(&needle)
                    || w.info.app_name.to_lowercase().contains(&needle)
            })
            .with_context(|| format!("Window '{}' not found", window_id))?;

        unsafe {
            let app = CfOwned::from_create(AXUIElementCreateApplication(target.pid))
                .context("AXUIElementCreateApplication failed")?;
            let attr = cf_string("AXFrontmost");
            let err = AXUIElementSetAttributeValue(app.as_ptr(), attr.as_ptr(), kCFBooleanTrue);
            if err != K_AX_ERROR_SUCCESS {
                warn!("AXFrontmost failed for pid {} (err={})", target.pid, err);
            }

            // Raise the matching AXWindow if available
            if let Some(wins_cf) = ax_copy_attr(app.as_ptr(), "AXWindows") {
                if CFGetTypeID(wins_cf.as_ptr()) == CFArrayGetTypeID() {
                    let count = CFArrayGetCount(wins_cf.as_ptr());
                    let raise = cf_string("AXRaise");
                    for i in 0..count {
                        let win_ptr = CFArrayGetValueAtIndex(wins_cf.as_ptr(), i);
                        let win_title = ax_attr_string(win_ptr, "AXTitle").unwrap_or_default();
                        if count == 1 || win_title.to_lowercase().contains(&needle) {
                            AXUIElementPerformAction(win_ptr, raise.as_ptr());
                            break;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn check_permissions(&self) -> Result<PermissionStatus> {
        let accessibility = unsafe { AXIsProcessTrusted() };
        let screen_recording = unsafe { CGPreflightScreenCaptureAccess() };
        let mut details = Vec::new();
        if !accessibility {
            details.push(
                "Accessibility permission missing: grant access in System Settings > Privacy & Security > Accessibility".into()
            );
        }
        if !screen_recording {
            details.push(
                "Screen Recording permission missing: grant access in System Settings > Privacy & Security > Screen & System Audio Recording".into()
            );
        }
        Ok(PermissionStatus {
            os: "macos".into(),
            accessibility,
            screen_recording,
            input_control: accessibility,
            details,
        })
    }

    async fn active_app_name(&self) -> Result<String> {
        let app = Self::get_focused_app_element()?;
        let name = unsafe { ax_attr_string(app.as_ptr(), "AXTitle") }.unwrap_or_default();
        Ok(name)
    }

    async fn is_focused_element_sensitive(&self) -> bool {
        unsafe {
            if !AXIsProcessTrusted() {
                return false;
            }
            let Some(sys) = CfOwned::from_create(AXUIElementCreateSystemWide()) else {
                return false;
            };
            let Some(el) = ax_copy_attr(sys.as_ptr(), "AXFocusedUIElement") else {
                return false;
            };
            let role = ax_attr_string(el.as_ptr(), "AXRole").unwrap_or_default();
            let title = ax_attr_string(el.as_ptr(), "AXTitle").unwrap_or_default();
            let desc = ax_attr_string(el.as_ptr(), "AXDescription").unwrap_or_default();
            let label = if !title.is_empty() { title } else { desc };
            crate::audit::is_sensitive_field(&role, &label)
        }
    }

    fn cursor_position(&self) -> Option<(i32, i32)> {
        unsafe {
            let ev = CGEventCreate(std::ptr::null());
            if ev.is_null() {
                return None;
            }
            let pt = CGEventGetLocation(ev);
            CFRelease(ev);
            Some((pt.x.round() as i32, pt.y.round() as i32))
        }
    }

    fn set_overlay_status(&self, text: Option<&str>) {
        self.overlay.set_status(text);
    }

    fn preview_overlay_action(&self, x: i32, y: i32, is_click: bool) {
        if is_click {
            self.overlay.click_at(x, y, Some("DRY RUN"));
        } else {
            self.overlay.move_to(x, y, Some("DRY RUN"));
        }
    }
}
