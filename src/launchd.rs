use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::ipc::{current_euid, execute_request, is_daemon_alive, verify_secure_dir, RequestFrame};

pub const LAUNCHD_LABEL: &str = "com.noyzilla.saphan";

pub fn launch_agent_plist_path(home_dir: &Path) -> PathBuf {
    home_dir
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LAUNCHD_LABEL}.plist"))
}

pub fn render_plist_xml(exe_path: &Path, home_dir: &Path) -> String {
    let log_path = home_dir.join(".saphan").join("daemon.log");
    let search_path = format!(
        "/opt/homebrew/bin:/opt/homebrew/opt/rustup/bin:{}/.cargo/bin:/usr/local/bin:{}/.local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        home_dir.display(),
        home_dir.display()
    );

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{exe}</string>
    <string>--daemon</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>WorkingDirectory</key>
  <string>{home}</string>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key>
    <string>{home}</string>
    <key>PATH</key>
    <string>{path}</string>
  </dict>
</dict>
</plist>
"#,
        label = xml_escape(LAUNCHD_LABEL),
        exe = xml_escape(&exe_path.display().to_string()),
        home = xml_escape(&home_dir.display().to_string()),
        log = xml_escape(&log_path.display().to_string()),
        path = xml_escape(&search_path),
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn enable_launchd(home_dir: &Path, exe_path: &Path, ipc_dir: &Path) -> Result<PathBuf, String> {
    let saphan_dir = home_dir.join(".saphan");
    fs::create_dir_all(&saphan_dir)
        .map_err(|e| format!("failed creating {}: {e}", saphan_dir.display()))?;
    fs::set_permissions(&saphan_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("failed setting mode 0700 on {}: {e}", saphan_dir.display()))?;

    let plist_path = launch_agent_plist_path(home_dir);
    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
    }

    let xml = render_plist_xml(exe_path, home_dir);
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(&plist_path)
        .map_err(|e| format!("failed writing {}: {e}", plist_path.display()))?;
    f.write_all(xml.as_bytes())
        .map_err(|e| format!("failed writing plist bytes: {e}"))?;

    let uid = current_euid();
    let domain = format!("gui/{uid}");
    let service = format!("{domain}/{LAUNCHD_LABEL}");

    let _ = Command::new("launchctl")
        .args(["bootout", &service])
        .output();

    let boot = Command::new("launchctl")
        .args(["bootstrap", &domain, &plist_path.display().to_string()])
        .output()
        .map_err(|e| format!("failed invoking launchctl bootstrap: {e}"))?;
    if !boot.status.success() {
        let stderr = String::from_utf8_lossy(&boot.stderr);
        return Err(format!("launchctl bootstrap failed: {}", stderr.trim()));
    }

    let _ = Command::new("launchctl")
        .args(["kickstart", "-k", &service])
        .output();

    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if is_daemon_alive(ipc_dir) {
            return Ok(plist_path);
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    Err(format!(
        "LaunchAgent {} installed, but daemon did not become ready at {} (inspect ~/.saphan/daemon.log)",
        plist_path.display(),
        ipc_dir.display()
    ))
}

pub fn disable_launchd(home_dir: &Path, ipc_dir: &Path) -> Result<(), String> {
    if is_daemon_alive(ipc_dir) {
        let mut sink_out = Vec::new();
        let mut sink_err = Vec::new();
        let _ = execute_request(
            ipc_dir,
            &RequestFrame::Kill {
                selector: "all".to_string(),
            },
            None,
            &mut sink_out,
            &mut sink_err,
        );
    }

    let uid = current_euid();
    let service = format!("gui/{uid}/{LAUNCHD_LABEL}");
    let _ = Command::new("launchctl")
        .args(["bootout", &service])
        .output();

    let plist_path = launch_agent_plist_path(home_dir);
    if plist_path.exists() {
        fs::remove_file(&plist_path)
            .map_err(|e| format!("failed removing {}: {e}", plist_path.display()))?;
    }

    if verify_secure_dir(ipc_dir).is_ok() {
        let _ = fs::remove_dir_all(ipc_dir);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_xml_escapes_paths_and_sets_daemon_arg() {
        let xml = render_plist_xml(
            Path::new("/Users/demo/.cargo/bin/saphan"),
            Path::new("/Users/demo"),
        );
        assert!(xml.contains("<string>com.noyzilla.saphan</string>"));
        assert!(xml.contains("<string>--daemon</string>"));
        assert!(xml.contains("/Users/demo/.saphan/daemon.log"));
    }
}
