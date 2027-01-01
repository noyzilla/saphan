use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::daemon::{render_policy_rules, run_daemon, DaemonConfig};
use crate::ipc::{default_ipc_dir, execute_request, is_daemon_alive, watch_events, RequestFrame};
use crate::launchd::{disable_launchd, enable_launchd};
use crate::policy::PolicyConfig;

pub const EMBEDDED_GEMINI_SKILL: &str = include_str!("../docs/howto/gemini-skill/SKILL.md");
pub const EMBEDDED_ORCHESTRATOR_SKILL: &str =
    include_str!("../docs/howto/saphan-orchestrator-skill/SKILL.md");

static SIGNAL_ABORT: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: libc::c_int) {
    SIGNAL_ABORT.store(true, Ordering::Relaxed);
}

pub fn install_signal_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    Help,
    Version,
    Skill {
        name: Option<String>,
    },
    Status,
    Enable,
    Disable,
    Daemon,
    Jobs {
        follow: bool,
        all: bool,
        wide: bool,
    },
    Watch,
    InitConfig {
        force: bool,
    },
    Rules {
        target: String,
    },
    Logs {
        selector: String,
        tail_lines: u32,
        follow: bool,
    },
    Wait {
        selector: String,
        timeout: String,
        tail_lines: u32,
    },
    Attach {
        selector: String,
    },
    Kill {
        selector: String,
    },
    QueueList,
    QueueCreate {
        name: String,
        slots: u32,
    },
    QueueDestroy {
        name: String,
    },
    QueuePause {
        name: String,
    },
    QueueResume {
        name: String,
    },
    Exec {
        detach: bool,
        name: String,
        after: String,
        on_dep_fail: String,
        queue: String,
        slot: u32,
        insert: String,
        service: bool,
        target: String,
        cwd: Option<String>,
        timeout: Option<String>,
        env: Vec<(String, String)>,
        argv: Vec<String>,
    },
}

pub fn parse_cli_args(args: &[String]) -> Result<CliAction, String> {
    if args.is_empty() {
        return Ok(CliAction::Status);
    }
    if args[0] == "queue" {
        return parse_queue_subcommand(&args[1..]);
    }

    let mut detach = false;
    let mut name = String::new();
    let mut after = String::new();
    let on_dep_fail = String::new();
    let queue = String::new();
    let slot: Option<u32> = None;
    let insert = String::new();
    let mut service = false;
    let mut cwd: Option<String> = None;
    let mut timeout: Option<String> = None;
    let mut env_pairs: Vec<(String, String)> = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let tok = &args[i];
        if tok == "--" {
            i += 1;
            break;
        }
        if !tok.starts_with('-') || tok == "-" {
            break;
        }

        match tok.as_str() {
            "-h" | "--help" => return Ok(CliAction::Help),
            "-V" | "--version" => return Ok(CliAction::Version),
            "--skill" => {
                ensure_no_exec_modifiers(
                    detach,
                    &name,
                    &after,
                    &on_dep_fail,
                    &queue,
                    slot,
                    &insert,
                    service,
                    &cwd,
                    &timeout,
                    &env_pairs,
                    tok,
                )?;
                if args.len() > i + 2 {
                    return Err(
                        "usage: saphan --skill [saphan|saphan-orchestrator|--list]".to_string()
                    );
                }
                let selected = args.get(i + 1).map(|s| s.as_str());
                return parse_skill_selector(selected);
            }
            "--status" => {
                ensure_no_exec_modifiers(
                    detach,
                    &name,
                    &after,
                    &on_dep_fail,
                    &queue,
                    slot,
                    &insert,
                    service,
                    &cwd,
                    &timeout,
                    &env_pairs,
                    tok,
                )?;
                return Ok(CliAction::Status);
            }
            "--enable" => {
                ensure_no_exec_modifiers(
                    detach,
                    &name,
                    &after,
                    &on_dep_fail,
                    &queue,
                    slot,
                    &insert,
                    service,
                    &cwd,
                    &timeout,
                    &env_pairs,
                    tok,
                )?;
                return Ok(CliAction::Enable);
            }
            "--disable" => {
                ensure_no_exec_modifiers(
                    detach,
                    &name,
                    &after,
                    &on_dep_fail,
                    &queue,
                    slot,
                    &insert,
                    service,
                    &cwd,
                    &timeout,
                    &env_pairs,
                    tok,
                )?;
                return Ok(CliAction::Disable);
            }
            "--daemon" => {
                ensure_no_exec_modifiers(
                    detach,
                    &name,
                    &after,
                    &on_dep_fail,
                    &queue,
                    slot,
                    &insert,
                    service,
                    &cwd,
                    &timeout,
                    &env_pairs,
                    tok,
                )?;
                return Ok(CliAction::Daemon);
            }
            "--ps" => {
                ensure_no_exec_modifiers(
                    detach,
                    &name,
                    &after,
                    &on_dep_fail,
                    &queue,
                    slot,
                    &insert,
                    service,
                    &cwd,
                    &timeout,
                    &env_pairs,
                    tok,
                )?;
                let mut follow = false;
                let mut all = false;
                let mut wide = false;
                for extra in &args[i + 1..] {
                    match extra.as_str() {
                        "-f" | "--follow" => follow = true,
                        "-a" | "--all" => all = true,
                        "-w" | "--wide" => wide = true,
                        other
                            if other.starts_with('-')
                                && !other.starts_with("--")
                                && other.len() > 1 =>
                        {
                            for ch in other[1..].chars() {
                                match ch {
                                    'f' => follow = true,
                                    'a' => all = true,
                                    'w' => wide = true,
                                    _ => {
                                        return Err(format!(
                                            "unexpected option {other:?} after --ps (usage: saphan --ps [-a|--all] [-w|--wide] [-f|--follow])"
                                        ));
                                    }
                                }
                            }
                        }
                        other => {
                            return Err(format!(
                                "unexpected option {other:?} after --ps (usage: saphan --ps [-a|--all] [-w|--wide] [-f|--follow])"
                            ));
                        }
                    }
                }
                return Ok(CliAction::Jobs { follow, all, wide });
            }
            "--jobs" => {
                return Err(
                    "flag '--jobs' was removed; use 'saphan --ps [-a] [-w] [-f]'".to_string(),
                );
            }
            "--watch" => {
                ensure_no_exec_modifiers(
                    detach,
                    &name,
                    &after,
                    &on_dep_fail,
                    &queue,
                    slot,
                    &insert,
                    service,
                    &cwd,
                    &timeout,
                    &env_pairs,
                    tok,
                )?;
                return Ok(CliAction::Watch);
            }
            "--init-config" => {
                ensure_no_exec_modifiers(
                    detach,
                    &name,
                    &after,
                    &on_dep_fail,
                    &queue,
                    slot,
                    &insert,
                    service,
                    &cwd,
                    &timeout,
                    &env_pairs,
                    tok,
                )?;
                let mut force = false;
                for extra in &args[i + 1..] {
                    if extra == "-f" || extra == "--force" {
                        force = true;
                    } else {
                        return Err(format!(
                            "unexpected argument {extra:?} after --init-config (allowed: --force)"
                        ));
                    }
                }
                return Ok(CliAction::InitConfig { force });
            }
            "--rules" => {
                ensure_no_exec_modifiers(
                    detach,
                    &name,
                    &after,
                    &on_dep_fail,
                    &queue,
                    slot,
                    &insert,
                    service,
                    &cwd,
                    &timeout,
                    &env_pairs,
                    tok,
                )?;
                let target = args.get(i + 1).cloned().unwrap_or_default();
                if args.len() > i + 2 {
                    return Err("usage: saphan --rules [@<remote>|local]".to_string());
                }
                return Ok(CliAction::Rules { target });
            }
            "--queue-create" | "--queue-destroy" | "--queue-pause" | "--queue-resume" => {
                return Err(format!(
                    "flag '{tok}' was replaced; use 'saphan queue <ls|create|pause|resume|destroy|run>'"
                ));
            }
            "--kill" => {
                ensure_no_exec_modifiers(
                    detach,
                    &name,
                    &after,
                    &on_dep_fail,
                    &queue,
                    slot,
                    &insert,
                    service,
                    &cwd,
                    &timeout,
                    &env_pairs,
                    tok,
                )?;
                let sel = args
                    .get(i + 1)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "usage: saphan --kill <job-id|name|all>".to_string())?;
                return Ok(CliAction::Kill {
                    selector: sel.clone(),
                });
            }
            "--attach" => {
                ensure_no_exec_modifiers(
                    detach,
                    &name,
                    &after,
                    &on_dep_fail,
                    &queue,
                    slot,
                    &insert,
                    service,
                    &cwd,
                    &timeout,
                    &env_pairs,
                    tok,
                )?;
                let sel = args
                    .get(i + 1)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "usage: saphan --attach <job-id|name>".to_string())?;
                return Ok(CliAction::Attach {
                    selector: sel.clone(),
                });
            }
            "--logs" => {
                ensure_no_exec_modifiers(
                    detach,
                    &name,
                    &after,
                    &on_dep_fail,
                    &queue,
                    slot,
                    &insert,
                    service,
                    &cwd,
                    &timeout,
                    &env_pairs,
                    tok,
                )?;
                let mut selector: Option<String> = None;
                let mut tail_lines: u32 = 100;
                let mut follow = false;
                let mut j = i + 1;
                while j < args.len() {
                    match args[j].as_str() {
                        "-f" | "--follow" => {
                            follow = true;
                            j += 1;
                        }
                        "--tail" => {
                            let raw = args.get(j + 1).ok_or_else(|| {
                                "flag '--tail' requires a non-negative line count".to_string()
                            })?;
                            tail_lines = raw
                                .parse::<u32>()
                                .map_err(|_| format!("invalid line count {raw:?} for --logs"))?;
                            j += 2;
                        }
                        "-n" | "--lines" => {
                            return Err(
                                "flag '-n/--lines' was removed; use '--tail <lines>'".to_string()
                            );
                        }
                        other => {
                            if let Some(raw) = other.strip_prefix("--tail=") {
                                tail_lines = raw.parse::<u32>().map_err(|_| {
                                    format!("invalid line count {raw:?} for --logs")
                                })?;
                                j += 1;
                            } else if other.starts_with('-') {
                                return Err(format!(
                                    "unexpected option {other:?} after --logs (usage: saphan --logs [-f] [--tail <lines>] <job-id|name>)"
                                ));
                            } else if selector.is_none() && !other.trim().is_empty() {
                                selector = Some(other.to_string());
                                j += 1;
                            } else {
                                return Err(format!(
                                    "unexpected argument {other:?} after --logs (usage: saphan --logs [-f] [--tail <lines>] <job-id|name>)"
                                ));
                            }
                        }
                    }
                }
                let sel = selector.ok_or_else(|| {
                    "usage: saphan --logs [-f|--follow] [--tail <lines>] <job-id|name>".to_string()
                })?;
                return Ok(CliAction::Logs {
                    selector: sel,
                    tail_lines,
                    follow,
                });
            }
            "--wait" => {
                ensure_no_exec_modifiers(
                    detach,
                    &name,
                    &after,
                    &on_dep_fail,
                    &queue,
                    slot,
                    &insert,
                    service,
                    &cwd,
                    &timeout,
                    &env_pairs,
                    tok,
                )?;
                let mut selector: Option<String> = None;
                let mut wait_timeout = String::new();
                let mut tail_lines: u32 = 40;
                let mut j = i + 1;
                while j < args.len() {
                    match args[j].as_str() {
                        "-t" | "--timeout" => {
                            let raw = args.get(j + 1).ok_or_else(|| {
                                "flag '-t/--timeout' requires a duration (e.g. 50s, 5m, 0)"
                                    .to_string()
                            })?;
                            wait_timeout = raw.clone();
                            j += 2;
                        }
                        "--tail" => {
                            let raw = args.get(j + 1).ok_or_else(|| {
                                "flag '--tail' requires a non-negative line count".to_string()
                            })?;
                            tail_lines = raw
                                .parse::<u32>()
                                .map_err(|_| format!("invalid line count {raw:?} for --wait"))?;
                            j += 2;
                        }
                        other => {
                            if let Some(raw) = other.strip_prefix("--timeout=") {
                                wait_timeout = raw.to_string();
                                j += 1;
                            } else if let Some(raw) = other.strip_prefix("--tail=") {
                                tail_lines = raw.parse::<u32>().map_err(|_| {
                                    format!("invalid line count {raw:?} for --wait")
                                })?;
                                j += 1;
                            } else if other.starts_with('-') {
                                return Err(format!(
                                    "unexpected option {other:?} after --wait (usage: saphan --wait [-t <dur>] [--tail <lines>] <id|name|any|all>)"
                                ));
                            } else if selector.is_none() && !other.trim().is_empty() {
                                selector = Some(other.to_string());
                                j += 1;
                            } else {
                                return Err(format!(
                                    "unexpected argument {other:?} after --wait (usage: saphan --wait [-t <dur>] [--tail <lines>] <id|name|any|all>)"
                                ));
                            }
                        }
                    }
                }
                let sel = selector.ok_or_else(|| {
                    "usage: saphan --wait [-t <dur>] [--tail <lines>] <id|name|any|all>".to_string()
                })?;
                return Ok(CliAction::Wait {
                    selector: sel,
                    timeout: wait_timeout,
                    tail_lines,
                });
            }
            "-d" | "--detach" => {
                detach = true;
                i += 1;
            }
            "--service" => {
                service = true;
                i += 1;
            }
            "--after" => {
                let val = args
                    .get(i + 1)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "flag '--after' requires a job id or name".to_string())?;
                after = val.clone();
                i += 2;
            }
            "-q" | "--queue" | "--slot" | "--insert" | "--on-dep-fail" => {
                return Err(format!(
                    "flag '{tok}' was moved under 'saphan queue run' (no -d needed)"
                ));
            }
            "--name" => {
                let val = args
                    .get(i + 1)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "flag '--name' requires a session label".to_string())?;
                name = val.clone();
                i += 2;
            }
            "-C" | "--dir" => {
                let val = args
                    .get(i + 1)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| format!("flag '{tok}' requires a directory path"))?;
                cwd = Some(val.clone());
                i += 2;
            }
            "--cwd" | "--pwd" => {
                return Err(format!(
                    "flag '{tok}' was removed; use '-C' / '--dir <dir>'"
                ));
            }
            "-t" | "--timeout" => {
                let val = args
                    .get(i + 1)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        format!("flag '{tok}' requires a duration (e.g. 30s, 10m, 0)")
                    })?;
                timeout = Some(val.clone());
                i += 2;
            }
            "-e" | "--env" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "flag '-e/--env' requires KEY=VALUE".to_string())?;
                env_pairs.push(parse_env_pair(raw)?);
                i += 2;
            }
            other => {
                if let Some(val) = other.strip_prefix("--skill=") {
                    ensure_no_exec_modifiers(
                        detach,
                        &name,
                        &after,
                        &on_dep_fail,
                        &queue,
                        slot,
                        &insert,
                        service,
                        &cwd,
                        &timeout,
                        &env_pairs,
                        "--skill",
                    )?;
                    if args.len() > i + 1 {
                        return Err(
                            "usage: saphan --skill [saphan|saphan-orchestrator|--list]".to_string()
                        );
                    }
                    return parse_skill_selector(Some(val));
                }
                if let Some(val) = other.strip_prefix("--rules=") {
                    ensure_no_exec_modifiers(
                        detach,
                        &name,
                        &after,
                        &on_dep_fail,
                        &queue,
                        slot,
                        &insert,
                        service,
                        &cwd,
                        &timeout,
                        &env_pairs,
                        "--rules",
                    )?;
                    return Ok(CliAction::Rules {
                        target: val.to_string(),
                    });
                }
                if let Some(val) = other.strip_prefix("--kill=") {
                    ensure_no_exec_modifiers(
                        detach,
                        &name,
                        &after,
                        &on_dep_fail,
                        &queue,
                        slot,
                        &insert,
                        service,
                        &cwd,
                        &timeout,
                        &env_pairs,
                        "--kill",
                    )?;
                    if val.trim().is_empty() {
                        return Err("usage: saphan --kill <job-id|name|all>".to_string());
                    }
                    return Ok(CliAction::Kill {
                        selector: val.to_string(),
                    });
                }
                if let Some(val) = other.strip_prefix("--attach=") {
                    ensure_no_exec_modifiers(
                        detach,
                        &name,
                        &after,
                        &on_dep_fail,
                        &queue,
                        slot,
                        &insert,
                        service,
                        &cwd,
                        &timeout,
                        &env_pairs,
                        "--attach",
                    )?;
                    if val.trim().is_empty() {
                        return Err("usage: saphan --attach <job-id|name>".to_string());
                    }
                    return Ok(CliAction::Attach {
                        selector: val.to_string(),
                    });
                }
                if let Some(val) = other.strip_prefix("--after=") {
                    if val.trim().is_empty() {
                        return Err("flag '--after=' requires a job id or name".to_string());
                    }
                    after = val.to_string();
                    i += 1;
                    continue;
                }
                if let Some(val) = other.strip_prefix("--name=") {
                    if val.trim().is_empty() {
                        return Err("flag '--name=' requires a session label".to_string());
                    }
                    name = val.to_string();
                    i += 1;
                    continue;
                }
                if let Some(val) = other.strip_prefix("--dir=") {
                    if val.trim().is_empty() {
                        return Err("flag '--dir=' requires a directory path".to_string());
                    }
                    cwd = Some(val.to_string());
                    i += 1;
                    continue;
                }
                if other.starts_with("--cwd=") || other.starts_with("--pwd=") {
                    return Err(
                        "flag '--cwd/--pwd' was removed; use '-C' / '--dir <dir>'".to_string()
                    );
                }
                if let Some(val) = other.strip_prefix("--timeout=") {
                    if val.trim().is_empty() {
                        return Err(
                            "flag '--timeout=' requires a duration (e.g. 30s, 10m, 0)".to_string()
                        );
                    }
                    timeout = Some(val.to_string());
                    i += 1;
                    continue;
                }
                if let Some(val) = other.strip_prefix("--env=") {
                    env_pairs.push(parse_env_pair(val)?);
                    i += 1;
                    continue;
                }
                if other.starts_with("-q=")
                    || other.starts_with("--queue=")
                    || other.starts_with("--slot=")
                    || other.starts_with("--insert=")
                    || other.starts_with("--on-dep-fail=")
                {
                    return Err(format!(
                        "flag {other:?} was moved under 'saphan queue run' (no -d needed)"
                    ));
                }
                return Err(format!(
                    "unknown saphan flag {other:?} (use '--' before command if it starts with '-')"
                ));
            }
        }
    }

    if !name.is_empty() && !detach {
        return Err("flag '--name' requires '-d' / '--detach'".to_string());
    }
    if !after.is_empty() && !detach {
        return Err("flag '--after' requires '-d' / '--detach'".to_string());
    }
    if !on_dep_fail.is_empty() && !detach {
        return Err("flag '--on-dep-fail' requires '-d' / '--detach'".to_string());
    }
    if !on_dep_fail.is_empty() && after.is_empty() {
        return Err("flag '--on-dep-fail' requires '--after <id|name>'".to_string());
    }
    if !queue.is_empty() && !detach {
        return Err("flag '-q/--queue' requires '-d' / '--detach'".to_string());
    }
    if slot.is_some() && !detach {
        return Err("flag '--slot' requires '-d' / '--detach'".to_string());
    }
    if slot.is_some() && queue.is_empty() {
        return Err("flag '--slot' requires '-q/--queue <name>'".to_string());
    }
    if !insert.is_empty() && !detach {
        return Err("flag '--insert' requires '-d' / '--detach'".to_string());
    }
    if !insert.is_empty() && queue.is_empty() {
        return Err("flag '--insert' requires '-q/--queue <name>'".to_string());
    }
    if service && !detach {
        return Err("flag '--service' requires '-d' / '--detach'".to_string());
    }

    if i >= args.len() {
        return Err("missing command to execute (run 'saphan --help' for usage)".to_string());
    }

    let mut target = String::new();
    if args[i].starts_with('@') {
        target = args[i].clone();
        i += 1;
        if i >= args.len() {
            return Err(format!(
                "missing command after remote target {target:?} (example: saphan {target} ls -l)"
            ));
        }
    }

    let argv = args[i..].to_vec();
    Ok(CliAction::Exec {
        detach,
        name,
        after,
        on_dep_fail,
        queue,
        slot: 0,
        insert,
        service,
        target,
        cwd,
        timeout,
        env: env_pairs,
        argv,
    })
}

#[allow(clippy::too_many_arguments)]
fn ensure_no_exec_modifiers(
    detach: bool,
    name: &str,
    after: &str,
    on_dep_fail: &str,
    queue: &str,
    slot: Option<u32>,
    insert: &str,
    service: bool,
    cwd: &Option<String>,
    timeout: &Option<String>,
    env: &[(String, String)],
    flag: &str,
) -> Result<(), String> {
    if detach
        || !name.is_empty()
        || !after.is_empty()
        || !on_dep_fail.is_empty()
        || !queue.is_empty()
        || slot.is_some()
        || !insert.is_empty()
        || service
        || cwd.is_some()
        || timeout.is_some()
        || !env.is_empty()
    {
        return Err(format!(
            "cannot combine execution modifiers (-d/--name/--after/--on-dep-fail/-q/--slot/--insert/--service/-C/-t/-e) with management flag {flag:?}"
        ));
    }
    Ok(())
}

fn parse_queue_subcommand(args: &[String]) -> Result<CliAction, String> {
    let Some(sub) = args.first() else {
        return Err("usage: saphan queue <ls|create|pause|resume|destroy|run>".to_string());
    };
    let rest = &args[1..];

    match sub.as_str() {
        "-h" | "--help" => Ok(CliAction::Help),
        "ls" => {
            if rest.iter().any(|a| a == "-h" || a == "--help") {
                return Ok(CliAction::Help);
            }
            if !rest.is_empty() {
                return Err("usage: saphan queue ls".to_string());
            }
            Ok(CliAction::QueueList)
        }
        "create" => {
            if rest.iter().any(|a| a == "-h" || a == "--help") {
                return Ok(CliAction::Help);
            }
            let qname = rest
                .first()
                .filter(|s| !s.trim().is_empty() && !s.starts_with('-'))
                .ok_or_else(|| "usage: saphan queue create <name> [--slots <n>]".to_string())?
                .clone();
            let mut slots: u32 = 1;
            let mut j = 1;
            while j < rest.len() {
                match rest[j].as_str() {
                    "--slots" => {
                        let raw = rest.get(j + 1).ok_or_else(|| {
                            "flag '--slots' requires a positive integer".to_string()
                        })?;
                        slots = raw.parse::<u32>().map_err(|_| {
                            format!("invalid '--slots' value {raw:?} (expected integer >= 1)")
                        })?;
                        if slots == 0 {
                            return Err("flag '--slots' must be >= 1".to_string());
                        }
                        j += 2;
                    }
                    other => {
                        if let Some(raw) = other.strip_prefix("--slots=") {
                            slots = raw.parse::<u32>().map_err(|_| {
                                format!("invalid '--slots=' value {raw:?} (expected integer >= 1)")
                            })?;
                            if slots == 0 {
                                return Err("flag '--slots=' must be >= 1".to_string());
                            }
                            j += 1;
                        } else {
                            return Err(format!(
                                "unexpected argument {other:?} (usage: saphan queue create <name> [--slots <n>])"
                            ));
                        }
                    }
                }
            }
            Ok(CliAction::QueueCreate { name: qname, slots })
        }
        "destroy" => {
            if rest.iter().any(|a| a == "-h" || a == "--help") {
                return Ok(CliAction::Help);
            }
            let qname = rest
                .first()
                .filter(|s| !s.trim().is_empty() && !s.starts_with('-'))
                .ok_or_else(|| "usage: saphan queue destroy <name>".to_string())?
                .clone();
            if rest.len() > 1 {
                return Err("usage: saphan queue destroy <name>".to_string());
            }
            Ok(CliAction::QueueDestroy { name: qname })
        }
        "pause" => {
            if rest.iter().any(|a| a == "-h" || a == "--help") {
                return Ok(CliAction::Help);
            }
            let qname = rest
                .first()
                .filter(|s| !s.trim().is_empty() && !s.starts_with('-'))
                .ok_or_else(|| "usage: saphan queue pause <name>".to_string())?
                .clone();
            if rest.len() > 1 {
                return Err("usage: saphan queue pause <name>".to_string());
            }
            Ok(CliAction::QueuePause { name: qname })
        }
        "resume" => {
            if rest.iter().any(|a| a == "-h" || a == "--help") {
                return Ok(CliAction::Help);
            }
            let qname = rest
                .first()
                .filter(|s| !s.trim().is_empty() && !s.starts_with('-'))
                .ok_or_else(|| "usage: saphan queue resume <name>".to_string())?
                .clone();
            if rest.len() > 1 {
                return Err("usage: saphan queue resume <name>".to_string());
            }
            Ok(CliAction::QueueResume { name: qname })
        }
        "run" => {
            let mut queue = "default".to_string();
            let mut slot: u32 = 0;
            let mut insert = String::new();
            let mut name = String::new();
            let mut after = String::new();
            let mut on_dep_fail = String::new();
            let mut service = false;
            let mut cwd: Option<String> = None;
            let mut timeout: Option<String> = None;
            let mut env_pairs: Vec<(String, String)> = Vec::new();
            let mut i = 0;

            while i < rest.len() {
                let tok = &rest[i];
                if tok == "--" {
                    i += 1;
                    break;
                }
                if !tok.starts_with('-') || tok == "-" {
                    break;
                }
                match tok.as_str() {
                    "-h" | "--help" => return Ok(CliAction::Help),
                    "-q" | "--queue" => {
                        let val = rest
                            .get(i + 1)
                            .filter(|s| !s.trim().is_empty() && !s.starts_with('-'))
                            .ok_or_else(|| "flag '-q/--queue' requires a queue name".to_string())?;
                        queue = val.clone();
                        i += 2;
                    }
                    "--service" => {
                        service = true;
                        i += 1;
                    }
                    "--name" => {
                        let val = rest
                            .get(i + 1)
                            .filter(|s| !s.trim().is_empty())
                            .ok_or_else(|| "flag '--name' requires a session label".to_string())?;
                        name = val.clone();
                        i += 2;
                    }
                    "--after" => {
                        let val = rest
                            .get(i + 1)
                            .filter(|s| !s.trim().is_empty())
                            .ok_or_else(|| {
                                "flag '--after' requires a job id or name".to_string()
                            })?;
                        after = val.clone();
                        i += 2;
                    }
                    "--on-dep-fail" => {
                        let val = rest.get(i + 1).ok_or_else(|| {
                            "flag '--on-dep-fail' requires 'cancel' or 'hold'".to_string()
                        })?;
                        on_dep_fail = parse_on_dep_fail(val)?;
                        i += 2;
                    }
                    "--slot" => {
                        let raw = rest.get(i + 1).ok_or_else(|| {
                            "flag '--slot' requires a non-negative integer".to_string()
                        })?;
                        slot = raw.parse::<u32>().map_err(|_| {
                            format!(
                                "invalid '--slot' value {raw:?} (expected non-negative integer)"
                            )
                        })?;
                        i += 2;
                    }
                    "--insert" => {
                        let val = rest
                            .get(i + 1)
                            .filter(|s| !s.trim().is_empty())
                            .ok_or_else(|| {
                                "flag '--insert' requires a position (1-based index, before:<sel>, or after:<sel>)".to_string()
                            })?;
                        insert = val.clone();
                        i += 2;
                    }
                    "-C" | "--dir" => {
                        let val = rest
                            .get(i + 1)
                            .filter(|s| !s.trim().is_empty())
                            .ok_or_else(|| format!("flag '{tok}' requires a directory path"))?;
                        cwd = Some(val.clone());
                        i += 2;
                    }
                    "-t" | "--timeout" => {
                        let val = rest
                            .get(i + 1)
                            .filter(|s| !s.trim().is_empty())
                            .ok_or_else(|| {
                                format!("flag '{tok}' requires a duration (e.g. 30s, 10m, 0)")
                            })?;
                        timeout = Some(val.clone());
                        i += 2;
                    }
                    "-e" | "--env" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "flag '-e/--env' requires KEY=VALUE".to_string())?;
                        env_pairs.push(parse_env_pair(raw)?);
                        i += 2;
                    }
                    "-d" | "--detach" => {
                        return Err(
                            "flag '-d/--detach' is not needed with 'saphan queue run' (all queued jobs run detached automatically)".to_string(),
                        );
                    }
                    other => {
                        if let Some(val) = other
                            .strip_prefix("--queue=")
                            .or_else(|| other.strip_prefix("-q="))
                        {
                            if val.trim().is_empty() || val.starts_with('-') {
                                return Err(
                                    "flag '-q/--queue=' requires a valid queue name".to_string()
                                );
                            }
                            queue = val.to_string();
                            i += 1;
                            continue;
                        }
                        if let Some(val) = other.strip_prefix("--slot=") {
                            slot = val.parse::<u32>().map_err(|_| {
                                format!(
                                    "invalid '--slot=' value {val:?} (expected non-negative integer)"
                                )
                            })?;
                            i += 1;
                            continue;
                        }
                        if let Some(val) = other.strip_prefix("--insert=") {
                            if val.trim().is_empty() {
                                return Err(
                                    "flag '--insert=' requires a position (1-based index, before:<sel>, or after:<sel>)".to_string(),
                                );
                            }
                            insert = val.to_string();
                            i += 1;
                            continue;
                        }
                        if let Some(val) = other.strip_prefix("--name=") {
                            if val.trim().is_empty() {
                                return Err("flag '--name=' requires a session label".to_string());
                            }
                            name = val.to_string();
                            i += 1;
                            continue;
                        }
                        if let Some(val) = other.strip_prefix("--after=") {
                            if val.trim().is_empty() {
                                return Err("flag '--after=' requires a job id or name".to_string());
                            }
                            after = val.to_string();
                            i += 1;
                            continue;
                        }
                        if let Some(val) = other.strip_prefix("--on-dep-fail=") {
                            on_dep_fail = parse_on_dep_fail(val)?;
                            i += 1;
                            continue;
                        }
                        if let Some(val) = other.strip_prefix("--dir=") {
                            if val.trim().is_empty() {
                                return Err("flag '--dir=' requires a directory path".to_string());
                            }
                            cwd = Some(val.to_string());
                            i += 1;
                            continue;
                        }
                        if let Some(val) = other.strip_prefix("--timeout=") {
                            if val.trim().is_empty() {
                                return Err(
                                    "flag '--timeout=' requires a duration (e.g. 30s, 10m, 0)"
                                        .to_string(),
                                );
                            }
                            timeout = Some(val.to_string());
                            i += 1;
                            continue;
                        }
                        if let Some(val) = other.strip_prefix("--env=") {
                            env_pairs.push(parse_env_pair(val)?);
                            i += 1;
                            continue;
                        }
                        return Err(format!(
                            "unknown 'saphan queue run' flag {other:?} (use '--' before command if it starts with '-')"
                        ));
                    }
                }
            }

            if !on_dep_fail.is_empty() && after.is_empty() {
                return Err("flag '--on-dep-fail' requires '--after <id|name>'".to_string());
            }
            if i >= rest.len() {
                return Err(
                    "missing command (usage: saphan queue run [opts] [--] <cmd...>)".to_string(),
                );
            }

            let mut target = String::new();
            if rest[i].starts_with('@') {
                target = rest[i].clone();
                i += 1;
                if i >= rest.len() {
                    return Err(format!("missing command after remote target {target:?}"));
                }
            }
            let argv = rest[i..].to_vec();
            Ok(CliAction::Exec {
                detach: true,
                name,
                after,
                on_dep_fail,
                queue,
                slot,
                insert,
                service,
                target,
                cwd,
                timeout,
                env: env_pairs,
                argv,
            })
        }
        other => Err(format!(
            "unknown queue subcommand {other:?} (expected: ls, create, pause, resume, destroy, run)"
        )),
    }
}

fn parse_skill_selector(selected: Option<&str>) -> Result<CliAction, String> {
    match selected {
        None => Ok(CliAction::Skill { name: None }),
        Some("saphan") => Ok(CliAction::Skill {
            name: Some("saphan".to_string()),
        }),
        Some("saphan-orchestrator") => Ok(CliAction::Skill {
            name: Some("saphan-orchestrator".to_string()),
        }),
        Some("--list" | "list") => Ok(CliAction::Skill {
            name: Some("--list".to_string()),
        }),
        Some(other) => Err(format!(
            "unknown skill {other:?} (available: saphan, saphan-orchestrator)"
        )),
    }
}

fn parse_on_dep_fail(raw: &str) -> Result<String, String> {
    match raw.trim() {
        "cancel" => Ok("cancel".to_string()),
        "hold" => Ok("hold".to_string()),
        other => Err(format!(
            "invalid '--on-dep-fail' value {other:?} (expected 'cancel' or 'hold')"
        )),
    }
}

fn parse_env_pair(raw: &str) -> Result<(String, String), String> {
    let (k, v) = raw
        .split_once('=')
        .ok_or_else(|| format!("invalid -e/--env argument {raw:?} (expected KEY=VALUE)"))?;
    if k.trim().is_empty() {
        return Err(format!("empty variable name in -e/--env {raw:?}"));
    }
    Ok((k.trim().to_string(), v.to_string()))
}

pub fn run_cli(raw_args: &[String]) -> i32 {
    install_signal_handlers();

    let action = match parse_cli_args(raw_args) {
        Ok(a) => a,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "saphan: {msg}");
            return 2;
        }
    };

    let ipc_dir = std::env::var_os("SAPHAN_IPC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(default_ipc_dir);

    match action {
        CliAction::Help => {
            print_help(&mut io::stdout());
            0
        }
        CliAction::Version => {
            println!("saphan {}", env!("CARGO_PKG_VERSION"));
            0
        }
        CliAction::Skill { name } => {
            match name.as_deref() {
                None | Some("saphan") => print!("{EMBEDDED_GEMINI_SKILL}"),
                Some("saphan-orchestrator") => print!("{EMBEDDED_ORCHESTRATOR_SKILL}"),
                Some("--list") => {
                    println!("saphan");
                    println!("saphan-orchestrator");
                }
                Some(_) => unreachable!("validated by parse_skill_selector"),
            }
            let _ = io::stdout().flush();
            0
        }
        CliAction::Status => run_status_cmd(&ipc_dir),
        CliAction::Enable => run_enable_cmd(&ipc_dir),
        CliAction::Disable => run_disable_cmd(&ipc_dir),
        CliAction::Daemon => run_daemon_cmd(&ipc_dir),
        CliAction::InitConfig { force } => match resolve_home_dir() {
            Ok(home) => match init_config_file(&home.join(".saphan").join("config.toml"), force) {
                Ok(path) => {
                    println!("Wrote starter policy config (0600): {}", path.display());
                    0
                }
                Err(msg) => {
                    eprintln!("saphan: {msg}");
                    1
                }
            },
            Err(msg) => {
                eprintln!("saphan: {msg}");
                1
            }
        },
        CliAction::Rules { target } => run_rules_cmd(&ipc_dir, &target),
        CliAction::Jobs { follow, all, wide } => {
            if follow {
                run_jobs_follow_cmd(&ipc_dir, all, wide)
            } else {
                let (cols, color) = detect_tty_style();
                let width = if wide { 0 } else { cols };
                relay_simple_request(&ipc_dir, &RequestFrame::Jobs { all, width, color })
            }
        }
        CliAction::Logs {
            selector,
            tail_lines,
            follow,
        } => {
            if follow {
                relay_detachable_stream(
                    &ipc_dir,
                    &RequestFrame::LogsFollow {
                        selector,
                        tail_lines,
                    },
                )
            } else {
                relay_simple_request(
                    &ipc_dir,
                    &RequestFrame::Logs {
                        selector,
                        tail_lines,
                    },
                )
            }
        }
        CliAction::Wait {
            selector,
            timeout,
            tail_lines,
        } => relay_detachable_stream(
            &ipc_dir,
            &RequestFrame::Wait {
                selector,
                timeout,
                tail_lines,
            },
        ),
        CliAction::Attach { selector } => {
            relay_detachable_stream(&ipc_dir, &RequestFrame::Attach { selector })
        }
        CliAction::Kill { selector } => {
            relay_simple_request(&ipc_dir, &RequestFrame::Kill { selector })
        }
        CliAction::QueueList => relay_simple_request(&ipc_dir, &RequestFrame::QueueList),
        CliAction::QueueCreate { name, slots } => {
            relay_simple_request(&ipc_dir, &RequestFrame::QueueCreate { name, slots })
        }
        CliAction::QueueDestroy { name } => {
            relay_simple_request(&ipc_dir, &RequestFrame::QueueDestroy { name })
        }
        CliAction::QueuePause { name } => {
            relay_simple_request(&ipc_dir, &RequestFrame::QueuePause { name })
        }
        CliAction::QueueResume { name } => {
            relay_simple_request(&ipc_dir, &RequestFrame::QueueResume { name })
        }
        CliAction::Watch => {
            let mut out = io::stdout();
            match watch_events(&ipc_dir, &SIGNAL_ABORT, &mut out) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("saphan: {e}");
                    1
                }
            }
        }
        CliAction::Exec {
            detach,
            name,
            after,
            on_dep_fail,
            queue,
            slot,
            insert,
            service,
            target,
            cwd,
            timeout,
            env,
            argv,
        } => {
            let cwd_str = match cwd {
                Some(dir) => {
                    let p = Path::new(&dir);
                    if p.is_absolute() {
                        dir
                    } else {
                        match std::env::current_dir() {
                            Ok(cur) => cur.join(p).display().to_string(),
                            Err(e) => {
                                eprintln!(
                                    "saphan: failed resolving current working directory: {e}"
                                );
                                return 1;
                            }
                        }
                    }
                }
                None => match std::env::current_dir() {
                    Ok(d) => d.display().to_string(),
                    Err(e) => {
                        eprintln!("saphan: failed resolving current working directory: {e}");
                        return 1;
                    }
                },
            };
            let timeout_str = timeout.unwrap_or_default();
            let req = if detach {
                RequestFrame::ExecDetach {
                    name,
                    after,
                    on_dep_fail,
                    queue,
                    slot,
                    insert,
                    service,
                    target,
                    cwd: cwd_str,
                    timeout: timeout_str,
                    env,
                    argv,
                }
            } else {
                RequestFrame::ExecFg {
                    target,
                    cwd: cwd_str,
                    timeout: timeout_str,
                    env,
                    argv,
                }
            };
            relay_simple_request(&ipc_dir, &req)
        }
    }
}

fn relay_simple_request(ipc_dir: &Path, req: &RequestFrame) -> i32 {
    let mut out = io::stdout();
    let mut err_out = io::stderr();
    match execute_request(ipc_dir, req, Some(&SIGNAL_ABORT), &mut out, &mut err_out) {
        Ok(st) => st.exit_code,
        Err(e) => {
            let _ = writeln!(err_out, "saphan: {e}");
            if e.kind() == io::ErrorKind::ConnectionRefused {
                126
            } else {
                1
            }
        }
    }
}

fn relay_detachable_stream(ipc_dir: &Path, req: &RequestFrame) -> i32 {
    let code = relay_simple_request(ipc_dir, req);
    if code == 130 && SIGNAL_ABORT.load(Ordering::Relaxed) {
        0
    } else {
        code
    }
}

struct TtyCursorGuard {
    active: bool,
}

impl Drop for TtyCursorGuard {
    fn drop(&mut self) {
        if self.active {
            let mut out = io::stdout();
            let _ = out.write_all(b"\x1b[?25h\n");
            let _ = out.flush();
        }
    }
}

pub fn render_tty_live_frame(first_frame: bool, clock: &str, body: &str) -> Vec<u8> {
    let mut frame = Vec::with_capacity(body.len() + 192);
    if first_frame {
        frame.extend_from_slice(b"\x1b[?25l\x1b[2J\x1b[H");
    } else {
        frame.extend_from_slice(b"\x1b[H");
    }
    let _ = write!(
        frame,
        "Every 1.0s: saphan --ps (Ctrl+C to exit)   {clock}\x1b[K\n\x1b[K\n"
    );
    let trimmed = body.trim_end_matches('\n');
    for line in trimmed.split('\n') {
        frame.extend_from_slice(line.as_bytes());
        frame.extend_from_slice(b"\x1b[K\n");
    }
    frame.extend_from_slice(b"\x1b[J");
    frame
}

fn format_local_clock() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as libc::time_t;
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if !libc::localtime_r(&now, &mut tm).is_null() {
            return format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec);
        }
    }
    let secs = now as u64;
    format!(
        "{:02}:{:02}:{:02}Z",
        (secs / 3600) % 24,
        (secs / 60) % 60,
        secs % 60
    )
}

fn detect_tty_style() -> (u16, bool) {
    let is_tty = unsafe { libc::isatty(libc::STDOUT_FILENO) == 1 };
    if !is_tty {
        return (0, false);
    }
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
        || std::env::var("TERM").map(|t| t == "dumb").unwrap_or(false);
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let cols = unsafe {
        if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_col > 0 {
            ws.ws_col
        } else {
            120
        }
    };
    (cols, !no_color)
}

fn run_jobs_follow_cmd(ipc_dir: &Path, all: bool, wide: bool) -> i32 {
    let is_tty = unsafe { libc::isatty(libc::STDOUT_FILENO) == 1 };
    let _cursor_guard = TtyCursorGuard { active: is_tty };
    let mut out = io::stdout();
    let mut first_frame = true;

    while !SIGNAL_ABORT.load(Ordering::Relaxed) {
        let clock = format_local_clock();
        let (cols, color) = detect_tty_style();
        let width = if wide { 0 } else { cols };
        let body = if is_daemon_alive(ipc_dir) {
            let mut snap_out = Vec::with_capacity(512);
            let mut snap_err = Vec::new();
            match execute_request(
                ipc_dir,
                &RequestFrame::Jobs { all, width, color },
                Some(&SIGNAL_ABORT),
                &mut snap_out,
                &mut snap_err,
            ) {
                Ok(_) => String::from_utf8_lossy(&snap_out).into_owned(),
                Err(e) => format!("[error querying jobs: {e}]\n"),
            }
        } else {
            "[daemon stopped - waiting for 'saphan --enable'...]\n".to_string()
        };

        if SIGNAL_ABORT.load(Ordering::Relaxed) {
            break;
        }

        if is_tty {
            let frame = render_tty_live_frame(first_frame, &clock, &body);
            if out.write_all(&frame).is_err() || out.flush().is_err() {
                break;
            }
        } else {
            if !first_frame && out.write_all(b"\n").is_err() {
                break;
            }
            let header = format!("[{clock}] saphan --ps\n");
            if out.write_all(header.as_bytes()).is_err()
                || out.write_all(body.as_bytes()).is_err()
                || out.flush().is_err()
            {
                break;
            }
        }
        first_frame = false;

        for _ in 0..20 {
            if SIGNAL_ABORT.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    0
}

fn run_status_cmd(ipc_dir: &Path) -> i32 {
    if is_daemon_alive(ipc_dir) {
        return relay_simple_request(ipc_dir, &RequestFrame::Status);
    }
    println!("status:         stopped");
    println!("version:        {}", env!("CARGO_PKG_VERSION"));
    println!("ipc_dir:        {}", ipc_dir.display());
    println!("hint:           run 'saphan --enable' on your Mac to start the LaunchAgent");
    0
}

fn run_rules_cmd(ipc_dir: &Path, target: &str) -> i32 {
    if is_daemon_alive(ipc_dir) {
        return relay_simple_request(
            ipc_dir,
            &RequestFrame::Rules {
                target: target.to_string(),
            },
        );
    }
    let Ok(home) = resolve_home_dir() else {
        eprintln!("saphan: daemon is stopped and HOME is unavailable");
        return 1;
    };
    let policy_path = home.join(".saphan").join("config.toml");
    match PolicyConfig::load_with_source(&policy_path, &home) {
        Ok((pol, src)) => {
            let mut out = io::stdout();
            if let Err(msg) = render_policy_rules(&pol, src, &policy_path, target, &mut out) {
                eprintln!("saphan: {msg}");
                1
            } else {
                0
            }
        }
        Err(e) => {
            eprintln!("saphan: {e}");
            1
        }
    }
}

fn run_enable_cmd(ipc_dir: &Path) -> i32 {
    let home = match resolve_home_dir() {
        Ok(h) => h,
        Err(msg) => {
            eprintln!("saphan: {msg}");
            return 1;
        }
    };
    let exe = match std::env::current_exe().and_then(fs::canonicalize) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("saphan: failed resolving executable path: {e}");
            return 1;
        }
    };
    match enable_launchd(&home, &exe, ipc_dir) {
        Ok(plist) => {
            println!("Enabled saphan LaunchAgent: {}", plist.display());
            run_status_cmd(ipc_dir)
        }
        Err(msg) => {
            eprintln!("saphan: {msg}");
            1
        }
    }
}

fn run_disable_cmd(ipc_dir: &Path) -> i32 {
    let home = match resolve_home_dir() {
        Ok(h) => h,
        Err(msg) => {
            eprintln!("saphan: {msg}");
            return 1;
        }
    };
    match disable_launchd(&home, ipc_dir) {
        Ok(()) => {
            println!(
                "Disabled saphan LaunchAgent and cleaned {}",
                ipc_dir.display()
            );
            0
        }
        Err(msg) => {
            eprintln!("saphan: {msg}");
            1
        }
    }
}

fn run_daemon_cmd(ipc_dir: &Path) -> i32 {
    let home = match resolve_home_dir() {
        Ok(h) => h,
        Err(msg) => {
            eprintln!("saphan: {msg}");
            return 1;
        }
    };
    let cfg = DaemonConfig::standard(home, ipc_dir.to_path_buf());
    let shutdown = Arc::new(AtomicBool::new(false));
    let sd_poll = Arc::clone(&shutdown);
    std::thread::spawn(move || {
        while !SIGNAL_ABORT.load(Ordering::Relaxed) {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        sd_poll.store(true, Ordering::Relaxed);
    });

    match run_daemon(cfg, shutdown) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("saphan daemon error: {e}");
            1
        }
    }
}

pub fn init_config_file(policy_path: &Path, force: bool) -> Result<PathBuf, String> {
    if let Some(parent) = policy_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating {}: {e}", parent.display()))?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed setting 0700 on {}: {e}", parent.display()))?;
    }
    if fs::symlink_metadata(policy_path).is_ok() && !force {
        return Err(format!(
            "{} already exists (pass --force to overwrite)",
            policy_path.display()
        ));
    }
    if fs::symlink_metadata(policy_path).is_ok() {
        fs::remove_file(policy_path)
            .map_err(|e| format!("failed removing {}: {e}", policy_path.display()))?;
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(policy_path)
        .map_err(|e| format!("failed creating {}: {e}", policy_path.display()))?;
    f.write_all(PolicyConfig::default_toml().as_bytes())
        .map_err(|e| format!("failed writing {}: {e}", policy_path.display()))?;
    fs::set_permissions(policy_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed setting 0600 on {}: {e}", policy_path.display()))?;
    Ok(policy_path.to_path_buf())
}

fn resolve_home_dir() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "HOME environment variable is not set".to_string())
}

pub fn print_help(out: &mut dyn Write) {
    let _ = writeln!(
        out,
        r#"saphan {} - macOS Named-Pipe Sandbox Execution Bridge

USAGE:
  saphan [FLAGS...] <cmd> [args...]                   Run on local Mac outside sandbox
  saphan [FLAGS...] @<remote> <cmd> [args...]         Run on @<remote> over multiplexed SSH
  saphan -d [--name <label>] [FLAGS...] <cmd>         Start detached tmux-style session
  saphan queue <ls|create|pause|resume|destroy|run>   Manage queues & run queued jobs (always detached)

EXECUTION MODIFIERS (must appear before @<remote> or <cmd>):
  -d, --detach                       Run in background daemon session (survives turn exit)
      --name <label>                 Assign unique label to a detached session
      --after <id|name>              Wait for dependency to exit 0 (non-blocking skip inside queues)
      --service                      Mark as long-running service (excluded from --wait all & IDLE)
  -t, --timeout <dur>                Override timeout (e.g. 30s, 10m, 6h, 0 for unlimited)
  -C, --dir <dir>                    Override working directory (must be in allowed_dirs)
  -e, --env <KEY=VAL>                Pass safe environment variable override (repeatable)

SESSION & MONITOR FLAGS:
      --ps [-a] [-w] [-f]            List active jobs (-a/--all include finished, -w/--wide full cmd, -f live)
      --logs [-f] [--tail N] <id>    Show detached logs (default --tail 100, 0 = full 512 KiB buffer)
      --wait [-t <dur>] [--tail N] <id|name|any|all>
                                     Block in daemon until done or timeout (prints STATE/EXIT/IDLE/TAIL)
      --attach <id|name>             Attach to backlog + live stream (Ctrl+C detaches safely)
      --kill <id|name|all>           Terminate matching job(s), queued job(s), or service(s) (-pgid)
      --watch                        Stream live execution & policy events (ideal for tmux)

QUEUE SUBCOMMANDS (saphan queue ...; always detached, no -d needed):
      queue ls                       List queues, slots, paused state, and running/queued/held counts
      queue create <name> [--slots N]
                                     Create or resize a runtime queue (default --slots 1)
      queue pause <name>             Pause dispatching new jobs (running jobs finish)
      queue resume <name>            Resume dispatching jobs in a paused queue
      queue destroy <name>           Destroy queue and kill all its running/queued jobs
      queue run [opts] [--] <cmd...> Enqueue detached job (-q <name>, --slot N, --insert <spec>,
                                     --name <label>, --after <id|name>, --on-dep-fail <cancel|hold>,
                                     --service, -t <dur>, -C <dir>, -e <KEY=VAL>)

DAEMON & POLICY FLAGS:
      --status                       Show daemon health, PID, and policy status (default with no args)
      --rules [@<remote>]            Inspect effective allow/deny rules for all hosts or one host
      --init-config [--force]        Write starter ~/.saphan/config.toml (mode 0600)
      --skill [name|--list]          Print embedded Gemini App SKILL.md (saphan, saphan-orchestrator)
      --enable                       Install and start ~/Library/LaunchAgents/com.noyzilla.saphan.plist
      --disable                      Stop active jobs, unload LaunchAgent, and remove /tmp/saphan-<uid>
  -V, --version                      Print saphan version
  -h, --help                         Show this help text

EXIT CODES:
  0     Success (or --wait any/all matched, or Ctrl+C detached viewer)
  2     CLI usage error (unknown flag, removed alias, missing arg)
  124   --wait timeout elapsed before completion
  126   Policy, dir, env, or target rejected
  127   Executable not found
  130   Client interrupted
  137   Killed or command timeout

GOTCHAS:
  - Place saphan flags BEFORE @<remote> or <cmd>; trailing flags pass verbatim to <cmd>.
  - Detached sessions survive turn exit; Ctrl+C on --ps -f, --logs -f, --attach, or --wait never kills them.
  - --logs defaults to --tail 100; pass --tail 0 to read or grep the full 512 KiB ring buffer.
  - Omit @<remote> to run locally on the workstation Mac.

EXAMPLES:
  saphan git push
  saphan -t 0 cargo test --all
  saphan -C ~/Workspaces/app go test ./...
  saphan oops ps -a
  saphan @prod-01 ls -l
  saphan -d --name build cargo build --release
  saphan -d --name test --after build cargo test
  saphan -d --service --name dev-api cargo run
  saphan queue run --name step1 cargo build --release
  saphan queue run --name step2 --after step1 --on-dep-fail hold cargo test
  saphan queue create abcwork --slots 2
  saphan queue run -q abcwork --slot 1 cargo clippy
  saphan --ps -f
  saphan --wait any -t 50s --tail 40
  saphan --logs build --tail 0
  saphan --logs dev-api --tail 50 -f
  saphan --watch"#,
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn cli_parser_preserves_trailing_command_flags_and_handles_modifiers() {
        assert_eq!(parse_cli_args(&[]).unwrap(), CliAction::Status);
        assert_eq!(
            parse_cli_args(&vec_s(&["--skill"])).unwrap(),
            CliAction::Skill { name: None }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["--skill", "saphan"])).unwrap(),
            CliAction::Skill {
                name: Some("saphan".to_string())
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["--skill", "saphan-orchestrator"])).unwrap(),
            CliAction::Skill {
                name: Some("saphan-orchestrator".to_string())
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["--skill=saphan-orchestrator"])).unwrap(),
            CliAction::Skill {
                name: Some("saphan-orchestrator".to_string())
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["--skill", "--list"])).unwrap(),
            CliAction::Skill {
                name: Some("--list".to_string())
            }
        );
        assert!(parse_cli_args(&vec_s(&["--skill", "unknown"])).is_err());
        assert!(EMBEDDED_GEMINI_SKILL.contains("name: saphan"));
        assert!(EMBEDDED_ORCHESTRATOR_SKILL.contains("name: saphan-orchestrator"));

        assert_eq!(
            parse_cli_args(&vec_s(&["ls", "-la"])).unwrap(),
            CliAction::Exec {
                detach: false,
                name: String::new(),
                after: String::new(),
                on_dep_fail: String::new(),
                queue: String::new(),
                slot: 0,
                insert: String::new(),
                service: false,
                target: String::new(),
                cwd: None,
                timeout: None,
                env: Vec::new(),
                argv: vec_s(&["ls", "-la"]),
            }
        );

        assert_eq!(
            parse_cli_args(&vec_s(&["@prod-01", "ls", "-l"])).unwrap(),
            CliAction::Exec {
                detach: false,
                name: String::new(),
                after: String::new(),
                on_dep_fail: String::new(),
                queue: String::new(),
                slot: 0,
                insert: String::new(),
                service: false,
                target: "@prod-01".to_string(),
                cwd: None,
                timeout: None,
                env: Vec::new(),
                argv: vec_s(&["ls", "-l"]),
            }
        );

        // Trailing -d belongs to `oops up -d`, NOT saphan detach!
        assert_eq!(
            parse_cli_args(&vec_s(&["oops", "up", "-d"])).unwrap(),
            CliAction::Exec {
                detach: false,
                name: String::new(),
                after: String::new(),
                on_dep_fail: String::new(),
                queue: String::new(),
                slot: 0,
                insert: String::new(),
                service: false,
                target: String::new(),
                cwd: None,
                timeout: None,
                env: Vec::new(),
                argv: vec_s(&["oops", "up", "-d"]),
            }
        );

        // Leading -d + --name + --after + --service + -e + -t + -C detaches session while preserving trailing flags
        assert_eq!(
            parse_cli_args(&vec_s(&[
                "-d",
                "--name",
                "api",
                "--after",
                "build",
                "--service",
                "--timeout=0",
                "-C",
                "/Users/demo/Workspaces/app",
                "-e",
                "RUST_LOG=debug",
                "cargo",
                "run",
                "--",
                "--port",
                "8080"
            ]))
            .unwrap(),
            CliAction::Exec {
                detach: true,
                name: "api".to_string(),
                after: "build".to_string(),
                on_dep_fail: String::new(),
                queue: String::new(),
                slot: 0,
                insert: String::new(),
                service: true,
                target: String::new(),
                cwd: Some("/Users/demo/Workspaces/app".to_string()),
                timeout: Some("0".to_string()),
                env: vec![("RUST_LOG".to_string(), "debug".to_string())],
                argv: vec_s(&["cargo", "run", "--", "--port", "8080"]),
            }
        );

        // --dir= and -t before <cmd>, while trailing -t/--cwd belong to <cmd>
        assert_eq!(
            parse_cli_args(&vec_s(&[
                "-t",
                "10m",
                "--dir=/tmp",
                "cmd",
                "-t",
                "foo",
                "--cwd",
                "bar"
            ]))
            .unwrap(),
            CliAction::Exec {
                detach: false,
                name: String::new(),
                after: String::new(),
                on_dep_fail: String::new(),
                queue: String::new(),
                slot: 0,
                insert: String::new(),
                service: false,
                target: String::new(),
                cwd: Some("/tmp".to_string()),
                timeout: Some("10m".to_string()),
                env: Vec::new(),
                argv: vec_s(&["cmd", "-t", "foo", "--cwd", "bar"]),
            }
        );

        // `saphan ps aux` runs /bin/ps, whereas `saphan --ps` lists saphan jobs
        assert_eq!(
            parse_cli_args(&vec_s(&["ps", "aux"])).unwrap(),
            CliAction::Exec {
                detach: false,
                name: String::new(),
                after: String::new(),
                on_dep_fail: String::new(),
                queue: String::new(),
                slot: 0,
                insert: String::new(),
                service: false,
                target: String::new(),
                cwd: None,
                timeout: None,
                env: Vec::new(),
                argv: vec_s(&["ps", "aux"]),
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["--ps"])).unwrap(),
            CliAction::Jobs {
                follow: false,
                all: false,
                wide: false,
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["--ps", "-f"])).unwrap(),
            CliAction::Jobs {
                follow: true,
                all: false,
                wide: false,
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["--ps", "--follow"])).unwrap(),
            CliAction::Jobs {
                follow: true,
                all: false,
                wide: false,
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["--ps", "-afw"])).unwrap(),
            CliAction::Jobs {
                follow: true,
                all: true,
                wide: true,
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["--ps", "--all", "--wide"])).unwrap(),
            CliAction::Jobs {
                follow: false,
                all: true,
                wide: true,
            }
        );
        assert!(parse_cli_args(&vec_s(&["--ps", "--bogus"])).is_err());

        // Removed aliases must fail fast with canonical guidance
        assert!(parse_cli_args(&vec_s(&["--jobs"])).is_err());
        assert!(parse_cli_args(&vec_s(&["--cwd", "/tmp", "ls"])).is_err());
        assert!(parse_cli_args(&vec_s(&["--pwd", "/tmp", "ls"])).is_err());
        assert!(parse_cli_args(&vec_s(&["--logs", "api", "-n", "25"])).is_err());

        assert_eq!(
            parse_cli_args(&vec_s(&["--logs", "api", "--tail", "0"])).unwrap(),
            CliAction::Logs {
                selector: "api".to_string(),
                tail_lines: 0,
                follow: false,
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["--logs", "api", "--tail", "25"])).unwrap(),
            CliAction::Logs {
                selector: "api".to_string(),
                tail_lines: 25,
                follow: false,
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["--logs", "api", "-f", "--tail=20"])).unwrap(),
            CliAction::Logs {
                selector: "api".to_string(),
                tail_lines: 20,
                follow: true,
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["--logs", "-f", "api"])).unwrap(),
            CliAction::Logs {
                selector: "api".to_string(),
                tail_lines: 100,
                follow: true,
            }
        );
        assert!(parse_cli_args(&vec_s(&["--logs", "-f"])).is_err());

        let mut help_buf = Vec::new();
        print_help(&mut help_buf);
        let help_text = String::from_utf8(help_buf).unwrap();
        assert!(help_text.contains("0 = full 512 KiB buffer"));
        assert!(help_text.contains("saphan --logs build --tail 0"));

        assert_eq!(
            parse_cli_args(&vec_s(&["--wait", "any", "-t", "50s", "--tail", "30"])).unwrap(),
            CliAction::Wait {
                selector: "any".to_string(),
                timeout: "50s".to_string(),
                tail_lines: 30,
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["--wait", "build"])).unwrap(),
            CliAction::Wait {
                selector: "build".to_string(),
                timeout: String::new(),
                tail_lines: 40,
            }
        );
        assert!(parse_cli_args(&vec_s(&["--wait"])).is_err());

        // --name / --after / --service without -d must fail
        assert!(parse_cli_args(&vec_s(&["--name", "api", "cargo", "run"])).is_err());
        assert!(parse_cli_args(&vec_s(&["--after", "build", "cargo", "test"])).is_err());
        assert!(parse_cli_args(&vec_s(&["--service", "cargo", "run"])).is_err());
        // Queue subcommand: `saphan queue ...` (no -d needed for `run`)
        assert_eq!(
            parse_cli_args(&vec_s(&["queue", "ls"])).unwrap(),
            CliAction::QueueList
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["queue", "create", "-h"])).unwrap(),
            CliAction::Help
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["queue", "run", "-q", "abcwork", "cargo", "check"])).unwrap(),
            CliAction::Exec {
                detach: true,
                name: String::new(),
                after: String::new(),
                on_dep_fail: String::new(),
                queue: "abcwork".to_string(),
                slot: 0,
                insert: String::new(),
                service: false,
                target: String::new(),
                cwd: None,
                timeout: None,
                env: Vec::new(),
                argv: vec_s(&["cargo", "check"]),
            }
        );
        assert!(parse_cli_args(&vec_s(&["queue", "run", "-q", "--slot", "1", "ls"])).is_err());
        assert_eq!(
            parse_cli_args(&vec_s(&["queue", "run", "cargo", "build"])).unwrap(),
            CliAction::Exec {
                detach: true,
                name: String::new(),
                after: String::new(),
                on_dep_fail: String::new(),
                queue: "default".to_string(),
                slot: 0,
                insert: String::new(),
                service: false,
                target: String::new(),
                cwd: None,
                timeout: None,
                env: Vec::new(),
                argv: vec_s(&["cargo", "build"]),
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&[
                "queue",
                "run",
                "-q=cpu",
                "--slot",
                "1",
                "--insert",
                "before:job2",
                "--after",
                "prep",
                "--on-dep-fail",
                "hold",
                "--name",
                "z",
                "--",
                "cargo",
                "test"
            ]))
            .unwrap(),
            CliAction::Exec {
                detach: true,
                name: "z".to_string(),
                after: "prep".to_string(),
                on_dep_fail: "hold".to_string(),
                queue: "cpu".to_string(),
                slot: 1,
                insert: "before:job2".to_string(),
                service: false,
                target: String::new(),
                cwd: None,
                timeout: None,
                env: Vec::new(),
                argv: vec_s(&["cargo", "test"]),
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["queue", "create", "abcwork", "--slots", "2"])).unwrap(),
            CliAction::QueueCreate {
                name: "abcwork".to_string(),
                slots: 2,
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["queue", "create", "abcwork"])).unwrap(),
            CliAction::QueueCreate {
                name: "abcwork".to_string(),
                slots: 1,
            }
        );
        assert!(parse_cli_args(&vec_s(&["queue", "create", "abcwork", "--slots", "0"])).is_err());
        assert_eq!(
            parse_cli_args(&vec_s(&["queue", "destroy", "abcwork"])).unwrap(),
            CliAction::QueueDestroy {
                name: "abcwork".to_string(),
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["queue", "pause", "abcwork"])).unwrap(),
            CliAction::QueuePause {
                name: "abcwork".to_string(),
            }
        );
        assert_eq!(
            parse_cli_args(&vec_s(&["queue", "resume", "abcwork"])).unwrap(),
            CliAction::QueueResume {
                name: "abcwork".to_string(),
            }
        );
        // -d is disallowed on `saphan queue run` because queueing is always detached
        assert!(parse_cli_args(&vec_s(&["queue", "run", "-d", "ls"])).is_err());
        assert!(parse_cli_args(&vec_s(&["queue", "run", "--on-dep-fail", "hold", "ls"])).is_err());
        assert!(parse_cli_args(&vec_s(&[
            "queue",
            "run",
            "--after",
            "a",
            "--on-dep-fail",
            "skip",
            "ls"
        ]))
        .is_err());
        assert!(parse_cli_args(&vec_s(&["queue"])).is_err());
        assert!(parse_cli_args(&vec_s(&["queue", "bogus"])).is_err());
        // Old top-level queue flags are removed and fail fast
        assert!(parse_cli_args(&vec_s(&["-d", "-q", "ls"])).is_err());
        assert!(parse_cli_args(&vec_s(&["-d", "--slot", "1", "ls"])).is_err());
        assert!(parse_cli_args(&vec_s(&["-d", "--insert", "1", "ls"])).is_err());
        assert!(parse_cli_args(&vec_s(&["--queue-create", "abcwork"])).is_err());
        assert!(parse_cli_args(&vec_s(&["--queue-destroy", "abcwork"])).is_err());
        assert!(parse_cli_args(&vec_s(&["--queue-pause", "abcwork"])).is_err());
        assert!(parse_cli_args(&vec_s(&["--queue-resume", "abcwork"])).is_err());
        // Unknown leading flag must fail
        assert!(parse_cli_args(&vec_s(&["--bogus", "ls"])).is_err());
    }

    #[test]
    fn render_tty_live_frame_emits_flicker_free_ansi_sequences() {
        let f1 = String::from_utf8(render_tty_live_frame(
            true,
            "05:16:00",
            "No active or retained saphan jobs.\n",
        ))
        .unwrap();
        assert!(f1.starts_with("\x1b[?25l\x1b[2J\x1b[H"));
        assert!(f1.contains("05:16:00\x1b[K\n"));
        assert!(f1.ends_with("No active or retained saphan jobs.\x1b[K\n\x1b[J"));

        let f2 =
            String::from_utf8(render_tty_live_frame(false, "05:16:01", "ROW1\nROW2\n")).unwrap();
        assert!(f2.starts_with("\x1b[H"));
        assert!(!f2.contains("\x1b[2J"));
        assert!(f2.ends_with("ROW1\x1b[K\nROW2\x1b[K\n\x1b[J"));
    }

    #[test]
    fn init_config_writes_0600_and_guards_overwrite() {
        let dir =
            std::env::temp_dir().join(format!("saphan-cli-init-{}", crate::ipc::next_job_id()));
        let cfg_path = dir.join("config.toml");

        init_config_file(&cfg_path, false).expect("first write");
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(&cfg_path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);

        assert!(init_config_file(&cfg_path, false).is_err());
        assert!(init_config_file(&cfg_path, true).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }
}
