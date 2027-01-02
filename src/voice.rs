//! Local Skydive-style Voice Control (100% local STT/TTS) and Agent Chat Runner.
//!
//! - Speech-to-Text (`listen_and_transcribe`): records mono 16kHz WAV from the local microphone
//!   via `ffmpeg` and transcribes locally using `whisper-cli` (whisper.cpp) or Python `faster-whisper`.
//!   Zero audio leaves the machine.
//! - Text-to-Speech (`speak`): speaks concise status feedback via native OS speech (`say` on macOS,
//!   `espeak-ng`/`spd-say` on Linux, Win32 SAPI on Windows).
//! - Voice Kill Switch: if the transcript contains an emergency stop phrase (`stop`, `halt`,
//!   `emergency stop`, `abort`), callers immediately trip the shared `KillSwitch`.
//! - Agent Chat Runner (`run_agent_prompt`): dispatches a natural-language chat or voice command
//!   to the configured local coding agent CLI (default: `opencode run`) so the user can control
//!   the computer via Chat or Voice right from the local console.

use anyhow::{anyhow, Result};
use std::path::PathBuf;
use std::process::Stdio;
use tokio::process::Command;

#[derive(Debug, Clone, serde::Serialize)]
pub struct VoiceListenResult {
    pub transcript: String,
    pub duration_secs: u64,
    pub backend: String,
    pub kill_switch_triggered: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AgentChatResult {
    pub prompt: String,
    pub command: String,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

const HALT_PHRASES: &[&str] = &[
    "emergency stop",
    "emergency halt",
    "stop agent",
    "halt agent",
    "halt",
    "stop",
    "abort",
];

/// Returns true if a spoken transcript is an explicit emergency halt command.
pub fn is_halt_transcript(transcript: &str) -> bool {
    let clean = transcript
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() || c.is_whitespace() { c } else { ' ' })
        .collect::<String>();
    let norm = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    if norm.is_empty() {
        return false;
    }
    if matches!(norm.as_str(), "stop" | "halt" | "abort" | "cancel" | "stop now" | "halt now") {
        return true;
    }
    HALT_PHRASES
        .iter()
        .filter(|p| p.contains(' '))
        .any(|p| norm.contains(p))
}

fn find_ffmpeg() -> String {
    for cand in ["/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg", "ffmpeg"] {
        if cand == "ffmpeg" || std::path::Path::new(cand).is_file() {
            return cand.to_string();
        }
    }
    "ffmpeg".to_string()
}

/// Auto-detect the best macOS avfoundation audio device index (prefers built-in MacBook mic over iPhone).
async fn detect_macos_mic_index() -> String {
    if let Ok(env_dev) = std::env::var("JA_COMPUTER_MIC_DEVICE") {
        let trimmed = env_dev.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let ffmpeg = find_ffmpeg();
    if let Ok(out) = Command::new(&ffmpeg)
        .args(["-f", "avfoundation", "-list_devices", "true", "-i", ""])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .await
    {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let mut in_audio = false;
        let mut fallback: Option<String> = None;
        for line in stderr.lines() {
            if line.contains("AVFoundation audio devices:") {
                in_audio = true;
                continue;
            }
            if !in_audio {
                continue;
            }
            // Format: [AVFoundation indev @ 0x...] [1] MacBook Pro Microphone
            if let Some(pos) = line.rfind("] [") {
                let rest = &line[pos + 3..];
                if let Some((idx, name)) = rest.split_once(']') {
                    let idx_s = idx.trim().to_string();
                    let name_l = name.to_lowercase();
                    if fallback.is_none() {
                        fallback = Some(idx_s.clone());
                    }
                    if name_l.contains("macbook") || name_l.contains("built-in") || name_l.contains("studio") {
                        return idx_s;
                    }
                }
            }
        }
        if let Some(fb) = fallback {
            return fb;
        }
    }
    "0".to_string()
}

fn find_faster_whisper_python() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("JA_COMPUTER_WHISPER_PYTHON") {
        let pb = PathBuf::from(p.trim());
        if pb.is_file() {
            return Some(pb);
        }
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let candidates = [
        format!("{}/.ja-agent-computer-use/venv/bin/python", home),
        format!("{}/Projects/claude_video/.venv/bin/python", home),
        format!("{}/.venv/bin/python", home),
    ];
    for c in candidates {
        let pb = PathBuf::from(c);
        if pb.is_file() {
            return Some(pb);
        }
    }
    None
}

fn find_whisper_cli() -> Option<String> {
    for cand in ["/opt/homebrew/bin/whisper-cli", "/usr/local/bin/whisper-cli", "whisper-cli"] {
        if cand != "whisper-cli" && std::path::Path::new(cand).is_file() {
            return Some(cand.to_string());
        }
    }
    None
}

/// Record audio from the local microphone and transcribe it 100% locally.
pub async fn listen_and_transcribe(duration_secs: u64, device_override: Option<&str>) -> Result<VoiceListenResult> {
    let dur = duration_secs.clamp(1, 30);
    let wav_path = std::env::temp_dir().join(format!("ja-voice-{}.wav", uuid::Uuid::new_v4().simple()));
    let wav_str = wav_path.to_string_lossy().to_string();
    let ffmpeg = find_ffmpeg();

    let mut cmd = Command::new(&ffmpeg);
    cmd.args(["-y", "-loglevel", "error"]);

    #[cfg(target_os = "macos")]
    {
        let dev = match device_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(d) => d.to_string(),
            None => detect_macos_mic_index().await,
        };
        cmd.args(["-f", "avfoundation", "-i", &format!(":{}", dev)]);
    }
    #[cfg(target_os = "linux")]
    {
        let dev = device_override.unwrap_or("default");
        cmd.args(["-f", "pulse", "-i", dev]);
    }
    #[cfg(target_os = "windows")]
    {
        let dev = device_override.unwrap_or("audio=Microphone");
        cmd.args(["-f", "dshow", "-i", dev]);
    }

    cmd.args([
        "-t",
        &dur.to_string(),
        "-ac",
        "1",
        "-ar",
        "16000",
        "-sample_fmt",
        "s16",
        &wav_str,
    ]);

    let rec_out = cmd.output().await.map_err(|e| anyhow!("Failed to run ffmpeg for mic capture: {}", e))?;
    if !rec_out.status.success() {
        let _ = std::fs::remove_file(&wav_path);
        return Err(anyhow!(
            "Microphone recording failed (grant Microphone permission in System Settings > Privacy & Security > Microphone): {}",
            String::from_utf8_lossy(&rec_out.stderr).trim()
        ));
    }

    // 1. Try whisper-cli (whisper.cpp) if installed and model is configured
    let transcribe_res: Result<(String, String)> = if let (Some(cli), Ok(model)) =
        (find_whisper_cli(), std::env::var("JA_COMPUTER_WHISPER_MODEL"))
    {
        let out = Command::new(&cli)
            .args(["-m", model.trim(), "-f", &wav_str, "-nt"])
            .output()
            .await
            .map_err(|e| anyhow!("whisper-cli failed: {}", e))?;
        if out.status.success() {
            Ok((String::from_utf8_lossy(&out.stdout).trim().to_string(), "whisper-cli".into()))
        } else {
            Err(anyhow!("whisper-cli error: {}", String::from_utf8_lossy(&out.stderr)))
        }
    } else if let Some(py) = find_faster_whisper_python() {
        // 2. Local faster-whisper (already installed on this host, zero cloud upload)
        let model_name = std::env::var("JA_COMPUTER_WHISPER_MODEL").unwrap_or_else(|_| "small".into());
        let py_code = r#"
import sys, wave
import numpy as np
from faster_whisper import WhisperModel
wav_path, model_name = sys.argv[1], sys.argv[2]
with wave.open(wav_path, "rb") as w:
    pcm = np.frombuffer(w.readframes(w.getnframes()), np.int16).astype(np.float32) / 32768.0
model = WhisperModel(model_name, device="cpu", compute_type="int8")
segs, _ = model.transcribe(pcm, language="en", beam_size=5, vad_filter=True)
print(" ".join(s.text.strip() for s in segs).strip())
"#;
        let out = Command::new(&py)
            .args(["-c", py_code, &wav_str, &model_name])
            .output()
            .await
            .map_err(|e| anyhow!("faster-whisper failed: {}", e))?;
        if out.status.success() {
            Ok((String::from_utf8_lossy(&out.stdout).trim().to_string(), format!("faster-whisper ({})", model_name)))
        } else {
            Err(anyhow!("faster-whisper error: {}", String::from_utf8_lossy(&out.stderr).trim()))
        }
    } else {
        Err(anyhow!(
            "No local Whisper backend found. Install faster-whisper (set JA_COMPUTER_WHISPER_PYTHON) or whisper-cli (set JA_COMPUTER_WHISPER_MODEL)."
        ))
    };

    let _ = std::fs::remove_file(&wav_path);
    let (transcript, backend) = transcribe_res?;
    let kill_switch_triggered = is_halt_transcript(&transcript);
    Ok(VoiceListenResult {
        transcript,
        duration_secs: dur,
        backend,
        kill_switch_triggered,
    })
}

/// Speak a short status message aloud using the native OS speech synthesizer.
pub async fn speak(text: &str, voice: Option<&str>, rate: Option<u32>) -> Result<()> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("/usr/bin/say");
        if let Some(v) = voice.map(str::trim).filter(|s| !s.is_empty()) {
            cmd.args(["-v", v]);
        }
        if let Some(r) = rate {
            cmd.args(["-r", &r.clamp(90, 360).to_string()]);
        }
        cmd.arg(trimmed);
        let status = cmd.status().await?;
        if !status.success() {
            return Err(anyhow!("macOS say exited with {}", status));
        }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let _ = (voice, rate);
        let status = Command::new("espeak-ng").arg(trimmed).status().await?;
        if !status.success() {
            return Err(anyhow!("espeak-ng exited with {}", status));
        }
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        let _ = (voice, rate);
        let script = "Add-Type -AssemblyName System.Speech; (New-Object System.Speech.Synthesis.SpeechSynthesizer).Speak([Console]::In.ReadToEnd())";
        let mut child = Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .stdin(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            let _ = stdin.write_all(trimmed.as_bytes()).await;
        }
        let _ = child.wait().await;
        return Ok(());
    }
}

/// Dispatch a natural-language chat or voice command to the local coding agent CLI
/// (default: `opencode run <prompt>`, override via `JA_COMPUTER_AGENT_CMD`).
pub async fn run_agent_prompt(prompt: &str) -> Result<AgentChatResult> {
    let trimmed = prompt.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Prompt cannot be empty"));
    }
    let agent_bin = std::env::var("JA_COMPUTER_AGENT_CMD")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "opencode".to_string());

    let instructed = format!(
        "Use the computer-use MCP tools to complete this desktop request safely (prefer a11y_click and expected_app; respect the policy engine): {}",
        trimmed
    );

    let out = Command::new(&agent_bin)
        .args(["run", &instructed])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| anyhow!("Failed to launch local agent CLI '{}': {}", agent_bin, e))?;

    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let exit_code = out.status.code().unwrap_or(-1);

    Ok(AgentChatResult {
        prompt: trimmed.to_string(),
        command: format!("{} run ...", agent_bin),
        stdout: crate::audit::redact_text(&stdout),
        stderr: crate::audit::redact_text(&stderr),
        exit_code,
    })
}
