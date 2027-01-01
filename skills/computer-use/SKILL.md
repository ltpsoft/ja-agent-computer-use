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
3. **Vision fallback & fast multi-step workflows:**
   - Call `computer_screenshot` with `max_width: 1280` (and optionally `annotate: true` for Set-of-Marks numbered `e1`/`e2` bounding boxes, or `display` for multi-monitor capture).
   - Use **`computer_batch`** to chain multi-step actions (`click` → `type` → `key` → `wait`) in a single turn instead of multiple round-trips.
   - Use **`computer_wait_change`** (`mode: "change"` or `"settle"`) instead of blind sleeps.
4. **Safety, Policy & Emergency Kill Switch:**
   - Call `safety_policy` to inspect active allowlists/blocklists (`blocked_apps`, `blocked_tools`, `blocked_network`, `blocked_commands`, `dry_run`).
   - The user can **double-press `Escape` within 1 second** (or click **Emergency Halt** in `http://127.0.0.1:18766`) to immediately trip the shared kill switch across all agents.
   - If a tool reports `"Kill switch is active"`, stop immediately, check with the user, and only call `safety_kill_switch` (`action: "reset"`) once the user confirms.
   - Use `audit_summary` or `audit_recent` to inspect recent actions, token usage, LLM turn times, and the Audit & Replay Dashboard URL (`http://127.0.0.1:18766`).
