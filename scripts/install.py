#!/usr/bin/env python3
"""Multi-IDE installer for ja-agent-computer-use (Antigravity, Claude Code, OpenCode, Cursor, Codex)."""

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_NAME = "ja-computer-use.exe" if platform.system() == "Windows" else "ja-computer-use"
BINARY_PATH = REPO_ROOT / "target" / "release" / BIN_NAME
SKILL_USE_SRC = REPO_ROOT / "skills" / "computer-use" / "SKILL.md"
SKILL_SETUP_SRC = REPO_ROOT / "skills" / "computer-use-setup" / "SKILL.md"


def _ensure_binary(build: bool, dry_run: bool) -> Path:
    if BINARY_PATH.exists():
        return BINARY_PATH
    if not build:
        raise RuntimeError(
            f"Release binary not found at {BINARY_PATH}. Run `cargo build --release` first or pass --build."
        )
    if dry_run:
        print(f"  [dry-run] Would run: cargo build --release in {REPO_ROOT}")
        return BINARY_PATH
    print(f"Building release binary in {REPO_ROOT}...")
    env = os.environ.copy()
    cargo_bin = str(Path.home() / ".cargo" / "bin")
    env["PATH"] = f"{cargo_bin}{os.pathsep}{env.get('PATH', '')}"
    res = subprocess.run(["cargo", "build", "--release"], cwd=REPO_ROOT, env=env)
    if res.returncode != 0 or not BINARY_PATH.exists():
        raise RuntimeError("cargo build --release failed.")
    return BINARY_PATH


def _install_skills(skills_root: Path, dry_run: bool) -> None:
    for name, src in [("computer-use", SKILL_USE_SRC), ("computer-use-setup", SKILL_SETUP_SRC)]:
        dest_dir = skills_root / name
        dest_file = dest_dir / "SKILL.md"
        if dry_run:
            print(f"  [dry-run] Would copy skill -> {dest_file}")
            continue
        dest_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest_file)
        print(f"  Installed skill -> {dest_file}")


def _merge_json_file(path: Path, updater, dry_run: bool) -> None:
    """Safely merge into an existing JSON config without ever wiping invalid/JSONC files."""
    data: dict = {}
    if path.exists():
        raw = path.read_text(encoding="utf-8")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"Refusing to overwrite {path}: failed to parse JSON ({exc}). "
                "If this file uses JSONC comments or trailing commas, update it manually or fix syntax first."
            ) from exc
        if not isinstance(parsed, dict):
            raise RuntimeError(f"Refusing to overwrite {path}: expected top-level JSON object.")
        data = parsed

    updated = updater(data)
    if dry_run:
        print(f"  [dry-run] Would update {path}:")
        print(json.dumps(updated, indent=2))
        return

    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        backup = path.with_suffix(path.suffix + ".bak")
        shutil.copy2(path, backup)
        print(f"  Backed up existing config -> {backup}")
    path.write_text(json.dumps(updated, indent=2) + "\n", encoding="utf-8")
    print(f"  Updated {path}")


def install_agy(binary: Path, dry_run: bool) -> None:
    print("[Antigravity / agy]")
    if not shutil.which("agy"):
        print("  Skipped: `agy` CLI not found in PATH")
        return
    cmd = ["agy", "plugin", "install", str(REPO_ROOT)]
    installed_mcp = Path.home() / ".gemini" / "config" / "plugins" / "ja-agent-computer-use" / "mcp_config.json"
    if dry_run:
        print(f"  [dry-run] Would run: {' '.join(cmd)}")
        print(f"  [dry-run] Would resolve absolute binary path in {installed_mcp} -> {binary}")
        return
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"agy plugin install failed (exit {res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
        )
    print(f"  Installed agy plugin from {REPO_ROOT}")
    if installed_mcp.exists():
        cfg = json.loads(installed_mcp.read_text(encoding="utf-8"))
        srv = cfg.get("mcpServers", {}).get("computer")
        if isinstance(srv, dict):
            srv["command"] = str(binary)
            installed_mcp.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
            print(f"  Resolved binary path in {installed_mcp} -> {binary}")


def install_claude(binary: Path, dry_run: bool) -> None:
    print("[Claude Code]")
    cfg_path = Path.home() / ".claude.json"

    def updater(data: dict) -> dict:
        servers = data.setdefault("mcpServers", {})
        servers["computer-use"] = {
            "command": str(binary),
            "args": ["--transport", "stdio"],
            "env": {"JA_COMPUTER_CLIENT": "claude-code"},
        }
        return data

    _merge_json_file(cfg_path, updater, dry_run)
    _install_skills(Path.home() / ".claude" / "skills", dry_run)


def install_opencode(binary: Path, dry_run: bool) -> None:
    print("[OpenCode]")
    cfg_path = Path.home() / ".config" / "opencode" / "opencode.json"

    def updater(data: dict) -> dict:
        mcp = data.setdefault("mcp", {})
        servers = mcp.setdefault("servers", {})
        servers["computer-use"] = {
            "type": "local",
            "command": [str(binary), "--transport", "stdio"],
            "environment": {"JA_COMPUTER_CLIENT": "opencode"},
        }
        return data

    _merge_json_file(cfg_path, updater, dry_run)
    _install_skills(Path.home() / ".config" / "opencode" / "skills", dry_run)


def install_cursor(binary: Path, dry_run: bool) -> None:
    print("[Cursor]")
    cfg_path = Path.home() / ".cursor" / "mcp.json"

    def updater(data: dict) -> dict:
        servers = data.setdefault("mcpServers", {})
        servers["computer-use"] = {
            "command": str(binary),
            "args": ["--transport", "stdio"],
            "env": {"JA_COMPUTER_CLIENT": "cursor"},
        }
        return data

    _merge_json_file(cfg_path, updater, dry_run)
    _install_skills(Path.home() / ".cursor" / "skills", dry_run)


def install_codex(binary: Path, dry_run: bool) -> None:
    print("[OpenAI Codex CLI]")
    codex_home = Path(os.environ.get("CODEX_HOME", Path.home() / ".codex"))
    snippet = (
        "\n[mcp_servers.computer-use]\n"
        f'command = "{binary}"\n'
        'args = ["--transport", "stdio"]\n'
        'env = { JA_COMPUTER_CLIENT = "codex" }\n'
    )
    print(f"  Add to {codex_home / 'config.toml'} (or run `codex mcp add`):")
    print(snippet)
    _install_skills(codex_home / "skills", dry_run)


def detect_installed_targets() -> list[str]:
    targets = []
    home = Path.home()
    if shutil.which("agy") or (home / ".gemini" / "config").exists():
        targets.append("agy")
    if shutil.which("claude") or (home / ".claude.json").exists() or (home / ".claude").exists():
        targets.append("claude")
    if shutil.which("opencode") or (home / ".config" / "opencode").exists():
        targets.append("opencode")
    if (home / ".cursor").exists() or Path("/Applications/Cursor.app").exists():
        targets.append("cursor")
    if shutil.which("codex") or (home / ".codex").exists():
        targets.append("codex")
    return targets or ["agy"]


def main() -> None:
    parser = argparse.ArgumentParser(description="Install ja-agent-computer-use for your AI IDEs.")
    parser.add_argument(
        "--target",
        choices=["agy", "claude", "opencode", "cursor", "codex", "detected", "all"],
        default="detected",
        help="Which IDE/agent to configure (default: detected)",
    )
    parser.add_argument("--build", action="store_true", help="Build release binary if missing.")
    parser.add_argument("--dry-run", action="store_true", help="Print actions without modifying files.")
    args = parser.parse_args()

    binary = _ensure_binary(args.build, args.dry_run)

    if args.target == "all":
        targets = ["agy", "claude", "opencode", "cursor", "codex"]
    elif args.target == "detected":
        targets = detect_installed_targets()
    else:
        targets = [args.target]

    handlers = {
        "agy": install_agy,
        "claude": install_claude,
        "opencode": install_opencode,
        "cursor": install_cursor,
        "codex": install_codex,
    }
    errors = []
    for t in targets:
        try:
            handlers[t](binary, args.dry_run)
        except Exception as exc:
            errors.append((t, str(exc)))
            print(f"  ERROR ({t}): {exc}", file=sys.stderr)

    if platform.system() == "Darwin":
        print("\n--- macOS Permissions Reminder ---")
        print("Ensure your terminal/IDE host app has permissions in System Settings > Privacy & Security:")
        print("  1. Accessibility")
        print("  2. Screen & System Audio Recording")

    if errors:
        sys.exit(1)


if __name__ == "__main__":
    main()
