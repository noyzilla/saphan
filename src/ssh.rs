use std::path::Path;

#[derive(Debug, Clone)]
pub struct SshOptions<'a> {
    pub ssh_host: &'a str,
    pub remote_workdir: Option<&'a str>,
    pub program: &'a str,
    pub args: &'a [String],
    pub env: &'a [(String, String)],
    pub multiplex: bool,
    pub persist: &'a str,
    pub control_dir: Option<&'a Path>,
}

/// Validates a remote target identifier (`@prod-01` or `prod-01`), returning the clean name without `@`.
pub fn validate_remote_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_start_matches('@');
    if trimmed.is_empty() {
        return Err("remote host name must not be empty".to_string());
    }
    if trimmed.starts_with('-') {
        return Err(format!(
            "invalid remote host name {raw:?}: must not start with '-'"
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "invalid remote host name {raw:?}: only [a-zA-Z0-9._-] characters are permitted"
        ));
    }
    Ok(trimmed.to_string())
}

/// Escapes an arbitrary string as a single-quoted POSIX shell literal (`'` -> `'\''`).
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Quotes a remote working directory while allowing leading `~` or `~/` to expand to `$HOME` on the remote host.
pub fn shell_quote_workdir(workdir: &str) -> Result<String, String> {
    let wd = workdir.trim();
    if wd.is_empty() {
        return Ok(String::new());
    }
    if wd == "~" {
        return Ok("\"$HOME\"".to_string());
    }
    if let Some(rel) = wd.strip_prefix("~/") {
        if rel
            .chars()
            .any(|c| matches!(c, '"' | '$' | '`' | '\\' | '\n' | '\r' | ';'))
        {
            return Err(format!(
                "unsafe characters in tilde-relative remote workdir {workdir:?}"
            ));
        }
        return Ok(format!("\"$HOME/{rel}\""));
    }
    Ok(shell_quote(wd))
}

/// Builds non-interactive `ssh` arguments with optional `ControlMaster` connection reuse and `--` option termination.
pub fn build_remote_ssh_args(opts: &SshOptions<'_>) -> Result<Vec<String>, String> {
    let host = opts.ssh_host.trim();
    if host.is_empty() {
        return Err("remote SSH host is empty".to_string());
    }
    if host.starts_with('-') {
        return Err(format!(
            "invalid remote SSH host {host:?}: must not start with '-'"
        ));
    }
    let prog = opts.program.trim();
    if prog.is_empty() {
        return Err("remote program name is empty".to_string());
    }

    let mut cmd_parts = Vec::with_capacity(opts.env.len() + opts.args.len() + 2);
    if !opts.env.is_empty() {
        cmd_parts.push("env".to_string());
        for (k, v) in opts.env {
            cmd_parts.push(format!("{k}={}", shell_quote(v)));
        }
    } else {
        cmd_parts.push("exec".to_string());
    }
    cmd_parts.push(shell_quote(prog));
    for a in opts.args {
        cmd_parts.push(shell_quote(a));
    }
    let exec_line = cmd_parts.join(" ");

    let remote_script = match opts.remote_workdir {
        Some(wd) if !wd.trim().is_empty() => {
            let quoted_wd = shell_quote_workdir(wd)?;
            format!("cd {quoted_wd} && {exec_line}")
        }
        _ => exec_line,
    };

    let mut ssh_args = vec![
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=accept-new".to_string(),
        "-o".to_string(),
        "ServerAliveInterval=5".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=3".to_string(),
    ];

    if opts.multiplex {
        if let Some(ctrl_dir) = opts.control_dir {
            let persist = if opts.persist.trim().is_empty() {
                "5m"
            } else {
                opts.persist.trim()
            };
            let ctrl_pattern = ctrl_dir.join("%C");
            ssh_args.push("-o".to_string());
            ssh_args.push("ControlMaster=auto".to_string());
            ssh_args.push("-o".to_string());
            ssh_args.push(format!("ControlPersist={persist}"));
            ssh_args.push("-o".to_string());
            ssh_args.push(format!("ControlPath={}", ctrl_pattern.display()));
        }
    }

    ssh_args.push("--".to_string());
    ssh_args.push(host.to_string());
    ssh_args.push(remote_script);
    Ok(ssh_args)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn remote_name_validation_rejects_injection_and_leading_dash() {
        assert_eq!(validate_remote_name("@prod-01").unwrap(), "prod-01");
        assert_eq!(
            validate_remote_name("sbx01_01.internal").unwrap(),
            "sbx01_01.internal"
        );
        assert!(validate_remote_name("@-oProxyCommand=evil").is_err());
        assert!(validate_remote_name("bad;id").is_err());
        assert!(validate_remote_name("@").is_err());
    }

    #[test]
    fn ssh_args_single_quote_metacharacters_and_configure_control_master() {
        let args = vec!["-l".to_string(), "a'b; $(uname -a) `id`".to_string()];
        let env = vec![("RUST_LOG".to_string(), "info".to_string())];
        let ctrl_dir = PathBuf::from("/Users/demo/.saphan/ssh");

        let built = build_remote_ssh_args(&SshOptions {
            ssh_host: "prod-01",
            remote_workdir: Some("~/oopsbox"),
            program: "ls",
            args: &args,
            env: &env,
            multiplex: true,
            persist: "5m",
            control_dir: Some(&ctrl_dir),
        })
        .expect("ssh args");

        let joined = built.join(" ");
        assert!(joined.contains("ControlMaster=auto"));
        assert!(joined.contains("ControlPersist=5m"));
        assert!(joined.contains("ControlPath=/Users/demo/.saphan/ssh/%C"));
        assert!(joined.contains(
            "-- prod-01 cd \"$HOME/oopsbox\" && env RUST_LOG='info' 'ls' '-l' 'a'\\''b; $(uname -a) `id`'"
        ));

        // Reject leading-dash ssh_host
        assert!(build_remote_ssh_args(&SshOptions {
            ssh_host: "-oProxyCommand=sh",
            remote_workdir: None,
            program: "ls",
            args: &[],
            env: &[],
            multiplex: false,
            persist: "5m",
            control_dir: None,
        })
        .is_err());
    }
}
