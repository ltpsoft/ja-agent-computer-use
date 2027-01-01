use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=macos-overlay/main.swift");

    #[cfg(target_os = "macos")]
    {
        let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
        let src = manifest_dir.join("macos-overlay").join("main.swift");
        if !src.exists() {
            return;
        }

        // Place ja-computer-overlay next to the compiled Rust binary in target/<profile>/
        let target_dir = env::var("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| manifest_dir.join("target"));
        let profile = env::var("PROFILE").unwrap_or_else(|_| "release".into());
        let profile_dir = target_dir.join(profile);
        let _ = std::fs::create_dir_all(&profile_dir);
        let bin_out = profile_dir.join("ja-computer-overlay");

        let status = Command::new("swiftc")
            .args([
                "-O",
                "-framework",
                "Cocoa",
                "-framework",
                "QuartzCore",
                src.to_str().unwrap(),
                "-o",
                bin_out.to_str().unwrap(),
            ])
            .status();

        match status {
            Ok(s) if s.success() => {}
            Ok(s) => {
                println!(
                    "cargo:warning=swiftc exited with {} while building ja-computer-overlay (overlay disabled)",
                    s
                );
            }
            Err(e) => {
                println!(
                    "cargo:warning=swiftc not available ({}); ja-computer-overlay will not be built",
                    e
                );
            }
        }
    }
}
