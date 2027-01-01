---
name: computer-use-setup
description: Set up ja-agent-computer-use on macOS, Linux, or Windows for Antigravity (agy), Claude Code, OpenCode, Cursor, or Codex — including Rust build, OS permission checks, multi-IDE MCP installation, and live verification.
---

# Setup Guide (`ja-agent-computer-use`)

Follow these steps to set up `ja-agent-computer-use` on a new machine:

## 1. Prerequisites
- **Rust toolchain** (`cargo` / `rustc`): install via `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y` if missing.
- **macOS (12+):** All frameworks are built-in (`CoreGraphics`, `CoreFoundation`, `ApplicationServices`, `screencapture`). Grant permissions in **System Settings > Privacy & Security**:
  - **Accessibility** (required for `CGEvent` input & `AXUIElement` tree)
  - **Screen & System Audio Recording** (required for `computer/screenshot`)
- **Linux (X11 / Wayland):** Run `./scripts/setup.sh` to install `xdotool`, `wmctrl`, `scrot`/`grim`, `xclip`/`wl-clipboard` (and optionally `ydotool`/`wtype` on Wayland). Ensure AT-SPI2 is enabled for full accessibility trees.
- **Windows (10/11):** All Win32 APIs (`SendInput`, GDI, `IUIAutomation`, `EnumWindows`) are built-in.

## 2. Build the Release Binary
```bash
cargo build --release
```
The binary is produced at `target/release/ja-computer-use` (or `.exe` on Windows).

## 3. Install for Your AI Coding Agents
Run the multi-IDE installer from the repo root (use `--dry-run` to preview; existing configs are backed up to `.bak`):
```bash
python3 ./scripts/install.py --target agy
python3 ./scripts/install.py --target claude
python3 ./scripts/install.py --target opencode
python3 ./scripts/install.py --target cursor
python3 ./scripts/install.py --target codex
# Or install for all detected IDEs at once:
python3 ./scripts/install.py --target all
```

## 4. Verify End-to-End
1. Run `cargo test` — all tests should pass.
2. Restart or reload your IDE MCP servers and call `system/permissions` and `computer/display_info`.
3. Confirm `accessibility: true` and `screen_recording: true` on macOS.
