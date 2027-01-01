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
3. **Vision fallback, anti-misclick guards & fast multi-step workflows:**
   - Call `computer_screenshot` with `max_width: 1280` (and optionally `annotate: true` for Set-of-Marks numbered `e1`/`e2` bounding boxes, or `display` for multi-monitor capture).
   - **Prevent misclicks when windows move or focus shifts:**
     - Prefer `a11y_click` / `a11y_type` (which resolve live `AXUIElement` bounds at click time) over raw `(x, y)` coordinates.
     - Pass `expected_app: "<AppName>"` on clicks, typing, keys, and batches so the server immediately aborts if focus drifted to another app.
     - When raw coordinates are needed, pass `relative_to_app: "<AppName>"` so `(x, y)` are resolved relative to the app window's live top-left corner (aborting if the window closed).
   - Use **`computer_batch`** to chain multi-step actions (`a11y_click`, `click`, `type`, `key`, `wait`) in a single turn. By default `yield_on_human_move: true` automatically aborts the batch if the human moves the mouse (`> 45 px`) so the agent never fights the user for control.
   - Use **`computer_wait_change`** (`mode: "change"` or `"settle"`) instead of blind sleeps.
4. **Safety, Policy & Emergency Kill Switch:**
   - Call `safety_policy` to inspect active allowlists/blocklists (`blocked_apps` covers all major password managers by default; editable live in the local console at `http://127.0.0.1:18766`).
   - The user can **double-press `Escape` within 1 second** (or click **Emergency Halt** in `http://127.0.0.1:18766`) to immediately trip the shared kill switch across all agents.
   - If a tool reports `"Kill switch is active"`, stop immediately, check with the user, and only call `safety_kill_switch` (`action: "reset"`) once the user confirms.
   - Use `audit_summary` or `audit_recent` to inspect recent actions, token usage, LLM turn times, and the Audit & Replay Dashboard URL (`http://127.0.0.1:18766`).
