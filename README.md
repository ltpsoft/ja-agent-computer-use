# ja-agent-computer-use (v0.2)

**Just Another (JA) Agent Computer Control** — cross-platform, native desktop control MCP server for AI coding agents (**Antigravity**, **Claude Code**, **OpenCode**, **Cursor**, **Codex**, and any MCP client), sibling to [`ja-agent-browser-use`](https://github.com/ltpsoft/ja-agent-browser-use).

## Demo Videos & Screenshots

- **Full Walkthrough (16:9):** https://youtu.be/q3ZOuvZtxqg
- **Quick Overview Short (9:16):** https://youtu.be/5v9IVbRCfLc

| Live Audit & Visual Replay Dashboard (`127.0.0.1:18766`) | Live Policy Engine (Whitelist & Blacklist) |
| --- | --- |
| ![Audit and Replay Dashboard](docs/screenshots/dashboard.png) | ![Live Policy Engine Editor](docs/screenshots/policy_modal.png) |

| Visible OpenCode Agent Cursor & Top HUD | Set-of-Marks Vision Annotation (`annotate: true`) |
| --- | --- |
| ![Live OpenCode Cursor and HUD](docs/screenshots/live_cursor_hud.png) | ![Set of Marks Screenshot](docs/screenshots/som_desktop.png) |

## Supported Platforms

| Platform | Native Stack | Status |
| --- | --- | --- |
| **macOS 12+ (Apple Silicon & Intel)** | CoreGraphics (`CGEvent`, `CGDisplay`, `CGWindowList`), `AXUIElement`, `screencapture` (ScreenCaptureKit), TCC preflight, double-Escape kill switch, native AppKit multi-monitor cursor & live HUD overlay (`ja-computer-overlay`) | ✅ Native & Tested |
| **Linux (X11 & Wayland)** | AT-SPI2 (`zbus` D-Bus), `x11rb` display/kill-switch, `xdotool`/`ydotool`/`wtype`, `grim`/`import`/`scrot`, `wl-clipboard`/`xclip` | 🟡 Pending Testing |
| **Windows 10/11** | Win32 `SendInput`, GDI `BitBlt` PNG capture, `IUIAutomation` (UIA), `EnumWindows`, `GetAsyncKeyState` kill switch | 🟡 Pending Testing |

> **Status note:** Only **macOS** has been live-tested so far. **Linux** and **Windows** native backends are implemented and pending live platform testing.

## Supported Agents (`JA_COMPUTER_CLIENT`)

- **Antigravity (`agy`)** — native plugin via `plugin.json` + `mcp_config.json` + skills
- **Claude Code** — `.claude-plugin/plugin.json` + `~/.claude.json` + `~/.claude/skills/`
- **OpenCode** — `~/.config/opencode/opencode.json` + `~/.config/opencode/skills/`
- **Cursor** — `~/.cursor/mcp.json` + `~/.cursor/skills/`
- **OpenAI Codex CLI** — `~/.codex/config.toml` + `~/.codex/skills/`

Each client sets `JA_COMPUTER_CLIENT` (e.g. `antigravity`, `claude-code`, `opencode`, `cursor`, `codex`) so sessions, `health_get`, and audit logs track which agent performed each action.

## Quick Setup (New Device)

> **Tip:** Point any AI coding agent at [skills/computer-use-setup/SKILL.md](./skills/computer-use-setup/SKILL.md) to automate setup.

### 1. Clone & Build
```bash
git clone git@github-ltpsoft:ltpsoft/ja-agent-computer-use.git
cd ja-agent-computer-use
cargo build --release
```

*(On Linux, run `./scripts/setup.sh` first to install X11/Wayland utilities.)*

### 2. Install for Your IDEs
Run the multi-IDE installer from the repo root (non-destructive: backs up existing configs to `.bak` and aborts on JSON parse errors; add `--dry-run` to preview):
```bash
python3 ./scripts/install.py --target detected
# Or target specific IDEs:
python3 ./scripts/install.py --target agy
python3 ./scripts/install.py --target claude
python3 ./scripts/install.py --target opencode
python3 ./scripts/install.py --target cursor
python3 ./scripts/install.py --target codex
```

### 3. macOS Permissions (One-Time)
In **System Settings > Privacy & Security**, grant your terminal/IDE host app:
1. **Accessibility** (required for `CGEvent` input and `AXUIElement` trees)
2. **Screen & System Audio Recording** (required for `computer_screenshot`)

Verify at any time with the `system_permissions` MCP tool.

## Audit & Replay Dashboard (`http://127.0.0.1:18766`)

Matching [`ja-agent-browser-use`](https://github.com/ltpsoft/ja-agent-browser-use), `ja-agent-computer-use` automatically persists every tool invocation and before/after visual frame to `~/.ja-agent-computer-use/audit.db` (SQLite, `0600`) and serves an authenticated local **Audit & Replay Dashboard** on **`http://127.0.0.1:18766`** (port `18766` so it runs cleanly alongside `ja-agent-browser-use` on `18765`):

- **Per-user 256-bit bearer token** (`~/.ja-agent-computer-use/auth.token`, `0600`) — initialize or copy anytime with `./scripts/init-token.sh --copy`.
- **Separate ephemeral dashboard cookie** via `POST /api/login` (`HttpOnly; SameSite=Strict`) with failed-attempt rate limiting + strict CSP/frame headers.
- **Visual Session Replay Player** — scrub or play back any agent session at `0.5x`–`4x` speed with before/after frames, animated cursor, click ring, accessibility highlight box, and floating Action HUD.
- **Automatic secret redaction & screenshot retention pruning** (default 7 days / max 500 frames; configure with `JA_COMPUTER_SAVE_SCREENSHOTS`, `JA_COMPUTER_MAX_SCREENSHOTS`, `JA_COMPUTER_RETENTION_DAYS`).
- **Live Emergency Halt button** in the dashboard header (synced with the hardware double-Escape kill switch).

## Safety & Emergency Kill Switch

- **Hardware Kill Switch (Skydive-style):** Double-press **`Escape`** within 1 second at any time to immediately halt all desktop control actions. Reset via `safety_kill_switch` (`action: "reset"`).
- **Rate Limiting & Audit Log:** Sliding-window rate limiter + structured audit log (`audit_recent`) tagged with `JA_COMPUTER_CLIENT`.
- **Command Sandbox:** Optional command/path/network allowlists via config JSON.

## MCP Tools (33 Tools)

### Computer
| Tool | Description |
| --- | --- |
| `computer_screenshot` | Capture screen as PNG (`display`, `region`, `scale`, `max_width` downscaling, and `annotate: true` Set-of-Marks boxes) |
| `computer_display_info` | Logical/physical display dimensions, Retina/HiDPI `scale_factor`, multi-display geometry |
| `computer_click` | Mouse click at logical coordinates (`left`/`right`/`middle`, multi-click) |
| `computer_mouse_move` | Smoothly glide cursor |
| `computer_type` | Type Unicode text (auto-masks & skips screenshots in focused password fields) |
| `computer_key` | Press key or modifier combo |
| `computer_scroll` | Scroll vertically/horizontally |
| `computer_drag` | Smooth interpolated click-and-drag |
| `computer_batch` | Execute a multi-step action sequence in one MCP turn (checks kill switch per step) |
| `computer_wait_change` | Frame-diff wait until pixels change or settle (`diff_percent`, `elapsed_ms`) |
| `computer_wait` | Pause execution |

### Accessibility
| Tool | Description |
| --- | --- |
| `a11y_tree` | Native OS accessibility tree (`AXUIElement` / AT-SPI2 / UIA) |
| `a11y_find` | Find elements by role, label, or text |
| `a11y_info` | Get cached element metadata & bounds by `ref_id` |
| `a11y_click` | Click element by `ref_id` (`AXPress`/AT-SPI2 `DoAction` with coordinate fallback) |
| `a11y_type` | Focus and type into element by `ref_id` (masks password fields & skips screenshots) |
| `a11y_wait` | Poll until an element matching criteria appears |

### System, Safety, Browser & Meta
| Tool | Description |
| --- | --- |
| `system_permissions` | Check OS permissions (macOS TCC Accessibility & Screen Recording, Linux display/AT-SPI2, Windows UIA) |
| `safety_kill_switch` | Inspect, trip, or reset shared emergency kill switch (also double-press `Esc`) |
| `safety_policy` | Inspect active allowlists/blocklists (`blocked_apps`, `blocked_tools`, `blocked_network`, `blocked_commands`, `dry_run`) |
| `system_command` | Run shell command (sandboxed with allowlist/blocklist & shell-chaining guard) |
| `system_clipboard` | Read/write system clipboard |
| `system_windows` | List/focus windows |
| `browser_open`, `browser_dom`, `browser_js`, `browser_tabs` | Chrome DevTools Protocol (CDP) control |
| `llm_think`, `llm_describe`, `vision_query` | Optional local/cloud VLM fallback |
| `health_get`, `audit_recent`, `audit_summary` | Health, permissions, client identity, token/LLM-turn stats, and audit trail |

## License

MIT — see [LICENSE](./LICENSE).
