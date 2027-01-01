---
name: computer-use
description: Control the host desktop across macOS, Linux, and Windows via native OS accessibility trees (AXUIElement / AT-SPI2 / UIA), native input simulation (CGEvent / SendInput / xdotool-ydotool), Retina-aware screenshots, and a Skydive-style double-Escape hardware kill switch.
---

# Computer Use (`ja-agent-computer-use`)

Use this skill when you need to inspect or control native desktop applications (beyond browser-only tasks handled by `browser-use`).

## Recommended Workflow

1. **Preflight permissions & display geometry first:**
   - Call `system_permissions` to verify OS permissions (on macOS, checks Accessibility and Screen Recording TCC status).
   - Call `computer_display_info` to check logical dimensions and Retina/HiDPI `scale_factor`. Note that all mouse coordinates and accessibility bounds are in **logical points**.
2. **Accessibility-first (fast, deterministic, zero vision cost):**
   - Call `a11y_tree` (with `depth: 5` or `6`) or `a11y_find` (`role`, `label`, or `text`) to locate buttons, inputs, menus, and windows.
   - Use `a11y_click` or `a11y_type` with the returned `ref_id` (`e1`, `e2`, …) whenever possible.
   - Use `system_windows` (`action: "list"` / `action: "focus"`) to switch apps or raise windows cleanly.
3. **Vision fallback (when a11y is sparse or canvas-based):**
   - Call `computer_screenshot` with `max_width: 1280` (strongly recommended on Retina/4K displays to save tokens) and optional `region`.
   - Use `computer_click`, `computer_type`, `computer_key`, `computer_scroll`, and `computer_drag` with logical coordinates.
4. **Safety & Emergency Kill Switch:**
   - The user can **double-press `Escape` within 1 second** at any time to immediately trip the hardware kill switch and halt all desktop actions.
   - If a tool reports `"Kill switch is active"`, stop immediately, check with the user, and only call `safety_kill_switch` (`action: "reset"`) once the user confirms.
   - Use `audit_summary` or `audit_recent` to inspect recent actions, session stats, and the local Audit & Replay Dashboard URL (`http://127.0.0.1:18766`).
