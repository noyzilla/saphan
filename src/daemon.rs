use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::ipc::{
    create_fifo, ensure_ipc_tree, ignore_sigpipe, open_fifo_raw, set_fd_blocking,
    verify_secure_dir, RawFdGuard, RequestFrame, StatusFrame, StatusTag, CTL_PING_BYTE,
};
use crate::policy::{parse_timeout_spec, EvalDecision, PolicyConfig};
use crate::ssh::{build_remote_ssh_args, SshOptions};

pub const ENV_INTERNAL_MARKER: &str = "SAPHAN_INTERNAL";
const DETACHED_RING_CAPACITY: usize = 512 * 1024;
const MAX_RETAINED_FINISHED_SESSIONS: usize = 32;
const KILL_GRACE_PERIOD: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub ipc_dir: PathBuf,
    pub policy_path: PathBuf,
    pub home_dir: PathBuf,
    pub ssh_binary: PathBuf,
    pub version: String,
    pub extra_path_dirs: Vec<PathBuf>,
}

impl DaemonConfig {
    pub fn standard(home_dir: PathBuf, ipc_dir: PathBuf) -> Self {
        Self {
            ipc_dir,
            policy_path: home_dir.join(".saphan").join("config.toml"),
            home_dir,
            ssh_binary: PathBuf::from("/usr/bin/ssh"),
            version: env!("CARGO_PKG_VERSION").to_string(),
            extra_path_dirs: Vec::new(),
        }
    }
}

struct ActiveFgJob {
    job_id: String,
    target: String,
    pid: u32,
    pgid: i32,
    argv: Vec<String>,
    started_at: Instant,
    cancel_flag: Arc<AtomicBool>,
    log_entry: Arc<Mutex<DetachedSessionEntry>>,
}

struct DetachedSessionEntry {
    job_id: String,
    name: String,
    service: bool,
    target: String,
    pid: u32,
    pgid: i32,
    argv: Vec<String>,
    started_at: Instant,
    finished_at: Option<Instant>,
    finished: bool,
    exit_code: Option<i32>,
    status_label: String,
    cancel_flag: Arc<AtomicBool>,
    ring: VecDeque<u8>,
    viewers: Vec<mpsc::Sender<Option<Vec<u8>>>>,
}

impl DetachedSessionEntry {
    fn push_output(&mut self, chunk: &[u8]) {
        for &b in chunk {
            if self.ring.len() >= DETACHED_RING_CAPACITY {
                self.ring.pop_front();
            }
            self.ring.push_back(b);
        }
        let payload = Some(chunk.to_vec());
        self.viewers.retain(|tx| tx.send(payload.clone()).is_ok());
    }

    fn mark_finished(&mut self, exit_code: i32, label: &str) {
        self.finished = true;
        self.finished_at = Some(Instant::now());
        self.exit_code = Some(exit_code);
        self.status_label = label.to_string();
        for tx in self.viewers.drain(..) {
            let _ = tx.send(None);
        }
    }

    fn snapshot_bytes(&self) -> Vec<u8> {
        self.ring.iter().copied().collect()
    }
}

struct SharedState {
    started_at: Instant,
    fg_jobs: BTreeMap<String, ActiveFgJob>,
    detached: BTreeMap<String, Arc<Mutex<DetachedSessionEntry>>>,
    detached_order: VecDeque<String>,
    notifier: Arc<(Mutex<u64>, Condvar)>,
}

impl SharedState {
    fn new() -> Self {
        Self {
            started_at: Instant::now(),
            fg_jobs: BTreeMap::new(),
            detached: BTreeMap::new(),
            detached_order: VecDeque::new(),
            notifier: Arc::new((Mutex::new(0u64), Condvar::new())),
        }
    }

    fn notify_change(&self) {
        notify_state_change(&self.notifier);
    }

    fn non_service_running_count(&self) -> usize {
        self.detached
            .values()
            .filter(|entry| {
                entry
                    .lock()
                    .map(|g| !g.finished && !g.service)
                    .unwrap_or(false)
            })
            .count()
    }

    fn service_running_count(&self) -> usize {
        self.detached
            .values()
            .filter(|entry| {
                entry
                    .lock()
                    .map(|g| !g.finished && g.service)
                    .unwrap_or(false)
            })
            .count()
    }

    fn find_detached(&self, selector: &str) -> Option<Arc<Mutex<DetachedSessionEntry>>> {
        if let Some(s) = self.detached.get(selector) {
            return Some(Arc::clone(s));
        }
        for (id, entry) in &self.detached {
            if id.starts_with(selector) {
                return Some(Arc::clone(entry));
            }
            if let Ok(guard) = entry.lock() {
                if !guard.name.is_empty() && guard.name == selector {
                    return Some(Arc::clone(entry));
                }
            }
        }
        None
    }

    fn find_log_session(&self, selector: &str) -> Option<Arc<Mutex<DetachedSessionEntry>>> {
        if let Some(fg) = self.fg_jobs.get(selector) {
            return Some(Arc::clone(&fg.log_entry));
        }
        for (id, fg) in &self.fg_jobs {
            if id.starts_with(selector) {
                return Some(Arc::clone(&fg.log_entry));
            }
        }
        self.find_detached(selector)
    }

    fn has_running_detached_name(&self, name: &str) -> bool {
        if name.is_empty() {
            return false;
        }
        self.detached.values().any(|entry| {
            entry
                .lock()
                .map(|g| !g.finished && g.name == name)
                .unwrap_or(false)
        })
    }

    fn prune_finished_detached(&mut self) {
        while self.detached_order.len() > MAX_RETAINED_FINISHED_SESSIONS {
            let finished_count = self
                .detached
                .values()
                .filter(|e| e.lock().map(|g| g.finished).unwrap_or(false))
                .count();
            if finished_count <= MAX_RETAINED_FINISHED_SESSIONS {
                break;
            }
            let pos = self.detached_order.iter().position(|id| {
                self.detached
                    .get(id)
                    .and_then(|e| e.lock().ok().map(|g| g.finished))
                    .unwrap_or(true)
            });
            if let Some(idx) = pos {
                if let Some(old_id) = self.detached_order.remove(idx) {
                    self.detached.remove(&old_id);
                }
            } else {
                break;
            }
        }
    }
}

pub fn run_daemon(cfg: DaemonConfig, shutdown_flag: Arc<AtomicBool>) -> io::Result<()> {
    ignore_sigpipe();
    ensure_ipc_tree(&cfg.ipc_dir)?;

    let lock_path = cfg.ipc_dir.join("daemon.lock");
    let lock_file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)?;
    let flock_rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if flock_rc != 0 {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "another saphan daemon is already holding {}",
                lock_path.display()
            ),
        ));
    }

    // Purge any leftover transient job directories from a prior crash
    if let Ok(entries) = fs::read_dir(cfg.ipc_dir.join("jobs")) {
        for ent in entries.flatten() {
            let _ = fs::remove_dir_all(ent.path());
        }
    }

    let ssh_ctrl_dir = cfg.home_dir.join(".saphan").join("ssh");
    if fs::create_dir_all(&ssh_ctrl_dir).is_ok() {
        let _ = fs::set_permissions(&ssh_ctrl_dir, fs::Permissions::from_mode(0o700));
    }

    let alive_path = cfg.ipc_dir.join("alive.fifo");
    let submit_path = cfg.ipc_dir.join("submit.fifo");
    create_fifo(&alive_path, 0o600)?;
    create_fifo(&submit_path, 0o600)?;

    let mut alive_guard = RawFdGuard::new(open_fifo_raw(
        &alive_path,
        libc::O_RDONLY | libc::O_NONBLOCK,
    )?);
    let submit_guard = RawFdGuard::new(open_fifo_raw(
        &submit_path,
        libc::O_RDWR | libc::O_NONBLOCK,
    )?);
    let submit_fd = submit_guard.as_raw().unwrap_or(-1);

    let state = Arc::new(Mutex::new(SharedState::new()));
    let cfg_arc = Arc::new(cfg);

    let mut line_buf = Vec::with_capacity(128);
    let mut scratch = [0u8; 4096];

    while !shutdown_flag.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd {
            fd: submit_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 250) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if rc == 0 {
            continue;
        }

        loop {
            let n = unsafe {
                libc::read(
                    submit_fd,
                    scratch.as_mut_ptr() as *mut libc::c_void,
                    scratch.len(),
                )
            };
            if n > 0 {
                for &b in &scratch[..n as usize] {
                    if b == b'\n' {
                        if let Ok(job_id) = std::str::from_utf8(&line_buf) {
                            let clean_id = job_id.trim().to_string();
                            if is_safe_job_id(&clean_id) {
                                let worker_cfg = Arc::clone(&cfg_arc);
                                let worker_state = Arc::clone(&state);
                                let worker_shutdown = Arc::clone(&shutdown_flag);
                                thread::spawn(move || {
                                    handle_job(
                                        &worker_cfg,
                                        &worker_state,
                                        &worker_shutdown,
                                        &clean_id,
                                    );
                                });
                            }
                        }
                        line_buf.clear();
                    } else if line_buf.len() < 128 {
                        line_buf.push(b);
                    }
                }
            } else {
                break;
            }
        }
    }

    // Close alive.fifo first so incoming clients immediately see ENXIO during shutdown
    alive_guard.close_now();
    terminate_all_jobs(&state);
    let _ = fs::remove_file(&alive_path);
    let _ = fs::remove_file(&submit_path);
    Ok(())
}

fn is_safe_job_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

fn open_job_writer_file(path: &Path) -> Option<File> {
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match open_fifo_raw(path, libc::O_WRONLY | libc::O_NONBLOCK) {
            Ok(fd) => {
                let _ = set_fd_blocking(fd, true);
                return Some(unsafe { File::from_raw_fd_checked(fd) });
            }
            Err(e) if e.raw_os_error() == Some(libc::ENXIO) && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return None,
        }
    }
}

trait FromRawFdChecked {
    unsafe fn from_raw_fd_checked(fd: i32) -> Self;
}

impl FromRawFdChecked for File {
    unsafe fn from_raw_fd_checked(fd: i32) -> Self {
        use std::os::unix::io::FromRawFd;
        File::from_raw_fd(fd)
    }
}

fn handle_job(
    cfg: &Arc<DaemonConfig>,
    state: &Arc<Mutex<SharedState>>,
    shutdown_flag: &Arc<AtomicBool>,
    job_id: &str,
) {
    let job_dir = cfg.ipc_dir.join("jobs").join(job_id);
    if verify_secure_dir(&job_dir).is_err() {
        return;
    }

    let out_w = match open_job_writer_file(&job_dir.join("out.fifo")) {
        Some(f) => f,
        None => return,
    };
    let mut err_w = match open_job_writer_file(&job_dir.join("err.fifo")) {
        Some(f) => f,
        None => return,
    };
    let mut ctl_w = match open_job_writer_file(&job_dir.join("ctl.fifo")) {
        Some(f) => f,
        None => return,
    };

    let req_bytes = match fs::read(job_dir.join("req.bin")) {
        Ok(b) => b,
        Err(e) => {
            let msg = format!("saphan: failed reading request frame: {e}");
            let _ = writeln!(err_w, "{msg}");
            drop(out_w);
            drop(err_w);
            let _ = ctl_w.write_all(
                &StatusFrame {
                    exit_code: 126,
                    tag: StatusTag::Failed,
                    message: msg,
                }
                .encode(),
            );
            return;
        }
    };

    let req = match RequestFrame::decode(&req_bytes) {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("saphan: malformed request frame: {e}");
            let _ = writeln!(err_w, "{msg}");
            drop(out_w);
            drop(err_w);
            let _ = ctl_w.write_all(
                &StatusFrame {
                    exit_code: 126,
                    tag: StatusTag::Failed,
                    message: msg,
                }
                .encode(),
            );
            return;
        }
    };

    match req {
        RequestFrame::ExecFg {
            target,
            cwd,
            timeout,
            env,
            argv,
        } => handle_exec_fg(
            cfg,
            state,
            shutdown_flag,
            job_id,
            &target,
            Path::new(&cwd),
            &timeout,
            &env,
            &argv,
            out_w,
            err_w,
            ctl_w,
        ),
        RequestFrame::ExecDetach {
            name,
            after,
            service,
            target,
            cwd,
            timeout,
            env,
            argv,
        } => handle_exec_detach(
            cfg,
            state,
            shutdown_flag,
            job_id,
            &name,
            &after,
            service,
            &target,
            Path::new(&cwd),
            &timeout,
            &env,
            &argv,
            out_w,
            err_w,
            ctl_w,
        ),
        RequestFrame::Status => handle_status(cfg, state, out_w, err_w, ctl_w),
        RequestFrame::Rules { target } => handle_rules(cfg, &target, out_w, err_w, ctl_w),
        RequestFrame::Jobs => handle_jobs_table(state, out_w, err_w, ctl_w),
        RequestFrame::Logs {
            selector,
            tail_lines,
        } => handle_logs(state, &selector, tail_lines, out_w, err_w, ctl_w),
        RequestFrame::LogsFollow {
            selector,
            tail_lines,
        } => handle_logs_follow(
            state,
            shutdown_flag,
            &selector,
            tail_lines,
            out_w,
            err_w,
            ctl_w,
        ),
        RequestFrame::Attach { selector } => {
            handle_logs_follow(state, shutdown_flag, &selector, 0, out_w, err_w, ctl_w)
        }
        RequestFrame::Kill { selector } => handle_kill(cfg, state, &selector, out_w, err_w, ctl_w),
        RequestFrame::Wait {
            selector,
            timeout,
            tail_lines,
        } => handle_wait(
            state,
            shutdown_flag,
            &selector,
            &timeout,
            tail_lines,
            out_w,
            err_w,
            ctl_w,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_exec_fg(
    cfg: &Arc<DaemonConfig>,
    state: &Arc<Mutex<SharedState>>,
    shutdown_flag: &Arc<AtomicBool>,
    job_id: &str,
    target: &str,
    cwd: &Path,
    timeout_override: &str,
    env: &[(String, String)],
    argv: &[String],
    out_w: File,
    mut err_w: File,
    mut ctl_w: File,
) {
    let target_label = if target.trim().is_empty() {
        "local".to_string()
    } else if target.trim().starts_with('@') {
        target.trim().to_string()
    } else {
        format!("@{}", target.trim())
    };
    let cmd_preview = argv.join(" ");

    let decision = match load_and_evaluate(cfg, target, cwd, env, argv, timeout_override, false) {
        Ok(d) => d,
        Err(msg) => {
            broadcast_watch(
                &cfg.ipc_dir,
                &format!("DENY   {target_label} $ {cmd_preview} ({msg})"),
            );
            let _ = writeln!(err_w, "saphan: {msg}");
            drop(out_w);
            drop(err_w);
            let _ = ctl_w.write_all(
                &StatusFrame {
                    exit_code: 126,
                    tag: StatusTag::Rejected,
                    message: msg,
                }
                .encode(),
            );
            return;
        }
    };

    let mut child = match spawn_evaluated_command(cfg, &decision, Stdio::piped(), Stdio::piped()) {
        Ok(c) => c,
        Err((code, msg)) => {
            broadcast_watch(
                &cfg.ipc_dir,
                &format!("FAIL   {target_label} $ {cmd_preview} ({msg})"),
            );
            let _ = writeln!(err_w, "saphan: {msg}");
            drop(out_w);
            drop(err_w);
            let _ = ctl_w.write_all(
                &StatusFrame {
                    exit_code: code,
                    tag: StatusTag::Failed,
                    message: msg,
                }
                .encode(),
            );
            return;
        }
    };

    let pid = child.id();
    let pgid = pid as i32;
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let started_at = Instant::now();

    let log_entry = Arc::new(Mutex::new(DetachedSessionEntry {
        job_id: job_id.to_string(),
        name: String::new(),
        service: false,
        target: target_label.clone(),
        pid,
        pgid,
        argv: argv.to_vec(),
        started_at,
        finished_at: None,
        finished: false,
        exit_code: None,
        status_label: "running".to_string(),
        cancel_flag: Arc::clone(&cancel_flag),
        ring: VecDeque::with_capacity(16 * 1024),
        viewers: Vec::new(),
    }));

    let out_handle = child.stdout.take().map(|child_out| {
        let entry_out = Arc::clone(&log_entry);
        thread::spawn(move || pump_pipe_tee(child_out, out_w, entry_out))
    });
    let err_handle = child.stderr.take().map(|child_err| {
        let entry_err = Arc::clone(&log_entry);
        thread::spawn(move || pump_pipe_tee(child_err, err_w, entry_err))
    });

    if let Ok(mut st) = state.lock() {
        st.fg_jobs.insert(
            job_id.to_string(),
            ActiveFgJob {
                job_id: job_id.to_string(),
                target: target_label.clone(),
                pid,
                pgid,
                argv: argv.to_vec(),
                started_at,
                cancel_flag: Arc::clone(&cancel_flag),
                log_entry: Arc::clone(&log_entry),
            },
        );
    }

    broadcast_watch(
        &cfg.ipc_dir,
        &format!("START  {target_label} [fg:{job_id} pid={pid}] $ {cmd_preview}"),
    );

    let deadline = decision.timeout.map(|d| started_at + d);
    let mut final_tag = StatusTag::Ok;
    let mut final_msg = String::new();
    let mut last_ping = Instant::now();

    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                break exit_status_code(status);
            }
            Ok(None) => {}
            Err(e) => {
                final_tag = StatusTag::Failed;
                final_msg = format!("wait error: {e}");
                break 1;
            }
        }

        if shutdown_flag.load(Ordering::Relaxed) || cancel_flag.load(Ordering::Relaxed) {
            terminate_process_group(&mut child, pgid);
            final_tag = StatusTag::Killed;
            final_msg = "job killed".to_string();
            break 137;
        }

        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            terminate_process_group(&mut child, pgid);
            final_tag = StatusTag::TimedOut;
            final_msg = format!(
                "command timed out after {:?}",
                decision.timeout.unwrap_or_default()
            );
            break 137;
        }

        if last_ping.elapsed() >= Duration::from_millis(100) {
            if ctl_w.write_all(&[CTL_PING_BYTE]).is_err() || ctl_w.flush().is_err() {
                // Client closed ctl.fifo (Ctrl+C or died) -> kill -pgid immediately!
                terminate_process_group(&mut child, pgid);
                final_tag = StatusTag::Killed;
                final_msg = "client disconnected".to_string();
                break 137;
            }
            last_ping = Instant::now();
        }

        thread::sleep(Duration::from_millis(15));
    };

    if let Some(h) = out_handle {
        let _ = h.join();
    }
    if let Some(h) = err_handle {
        let _ = h.join();
    }
    if let Ok(mut g) = log_entry.lock() {
        let label = match final_tag {
            StatusTag::Killed => "killed",
            StatusTag::TimedOut => "timed_out",
            StatusTag::Failed => "failed",
            _ => "exited",
        };
        g.mark_finished(exit_code, label);
    }

    if let Ok(mut st) = state.lock() {
        st.fg_jobs.remove(job_id);
    }

    broadcast_watch(
        &cfg.ipc_dir,
        &format!(
            "EXIT   {target_label} [fg:{job_id}] code={exit_code} ({}ms) $ {cmd_preview}",
            started_at.elapsed().as_millis()
        ),
    );

    let _ = ctl_w.write_all(
        &StatusFrame {
            exit_code,
            tag: final_tag,
            message: final_msg,
        }
        .encode(),
    );
}

#[allow(clippy::too_many_arguments)]
fn handle_exec_detach(
    cfg: &Arc<DaemonConfig>,
    state: &Arc<Mutex<SharedState>>,
    shutdown_flag: &Arc<AtomicBool>,
    job_id: &str,
    name: &str,
    after: &str,
    service: bool,
    target: &str,
    cwd: &Path,
    timeout_override: &str,
    env: &[(String, String)],
    argv: &[String],
    mut out_w: File,
    mut err_w: File,
    mut ctl_w: File,
) {
    let clean_name = name.trim().to_string();
    if !clean_name.is_empty() {
        if !clean_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            let msg = format!("invalid session name {clean_name:?} (use [a-zA-Z0-9._-])");
            let _ = writeln!(err_w, "saphan: {msg}");
            drop(out_w);
            drop(err_w);
            let _ = ctl_w.write_all(
                &StatusFrame {
                    exit_code: 2,
                    tag: StatusTag::Rejected,
                    message: msg,
                }
                .encode(),
            );
            return;
        }
        if state
            .lock()
            .map(|st| st.has_running_detached_name(&clean_name))
            .unwrap_or(false)
        {
            let msg = format!("detached session named {clean_name:?} is already running");
            let _ = writeln!(err_w, "saphan: {msg}");
            drop(out_w);
            drop(err_w);
            let _ = ctl_w.write_all(
                &StatusFrame {
                    exit_code: 126,
                    tag: StatusTag::Rejected,
                    message: msg,
                }
                .encode(),
            );
            return;
        }
    }

    let clean_after = after.trim().to_string();
    let dep_entry = if !clean_after.is_empty() {
        let found = state
            .lock()
            .ok()
            .and_then(|st| st.find_detached(&clean_after));
        let Some(dep) = found else {
            let msg = format!("no active or retained job matching --after {clean_after:?}");
            let _ = writeln!(err_w, "saphan: {msg}");
            drop(out_w);
            drop(err_w);
            let _ = ctl_w.write_all(
                &StatusFrame {
                    exit_code: 126,
                    tag: StatusTag::Rejected,
                    message: msg,
                }
                .encode(),
            );
            return;
        };
        let (dep_finished, dep_exit) = dep
            .lock()
            .map(|g| (g.finished, g.exit_code.unwrap_or(1)))
            .unwrap_or((true, 1));
        if dep_finished && dep_exit != 0 {
            let msg = format!(
                "dependency --after {clean_after:?} already finished with exit code {dep_exit}"
            );
            let _ = writeln!(err_w, "saphan: {msg}");
            drop(out_w);
            drop(err_w);
            let _ = ctl_w.write_all(
                &StatusFrame {
                    exit_code: 126,
                    tag: StatusTag::Rejected,
                    message: msg,
                }
                .encode(),
            );
            return;
        }
        if dep_finished {
            None
        } else {
            Some(dep)
        }
    } else {
        None
    };

    let target_label = if target.trim().is_empty() {
        "local".to_string()
    } else if target.trim().starts_with('@') {
        target.trim().to_string()
    } else {
        format!("@{}", target.trim())
    };
    let cmd_preview = argv.join(" ");

    let decision = match load_and_evaluate(cfg, target, cwd, env, argv, timeout_override, true) {
        Ok(d) => d,
        Err(msg) => {
            broadcast_watch(
                &cfg.ipc_dir,
                &format!("DENY   {target_label} $ {cmd_preview} ({msg})"),
            );
            let _ = writeln!(err_w, "saphan: {msg}");
            drop(out_w);
            drop(err_w);
            let _ = ctl_w.write_all(
                &StatusFrame {
                    exit_code: 126,
                    tag: StatusTag::Rejected,
                    message: msg,
                }
                .encode(),
            );
            return;
        }
    };

    let label_disp = if clean_name.is_empty() {
        job_id.to_string()
    } else {
        format!("{clean_name} ({job_id})")
    };

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let started_at = Instant::now();
    let notifier = state
        .lock()
        .map(|st| Arc::clone(&st.notifier))
        .unwrap_or_else(|_| Arc::new((Mutex::new(0u64), Condvar::new())));

    if let Some(dep) = dep_entry {
        let entry = Arc::new(Mutex::new(DetachedSessionEntry {
            job_id: job_id.to_string(),
            name: clean_name.clone(),
            service,
            target: target_label.clone(),
            pid: 0,
            pgid: 0,
            argv: argv.to_vec(),
            started_at,
            finished_at: None,
            finished: false,
            exit_code: None,
            status_label: "queued".to_string(),
            cancel_flag: Arc::clone(&cancel_flag),
            ring: VecDeque::with_capacity(16 * 1024),
            viewers: Vec::new(),
        }));

        if let Ok(mut st) = state.lock() {
            st.detached.insert(job_id.to_string(), Arc::clone(&entry));
            st.detached_order.push_back(job_id.to_string());
            st.prune_finished_detached();
            st.notify_change();
        }

        let _ = writeln!(
            out_w,
            "detached session queued: {label_disp} [after={clean_after}]"
        );
        drop(out_w);
        drop(err_w);
        let _ = ctl_w.write_all(&StatusFrame::ok(0).encode());
        drop(ctl_w);

        broadcast_watch(
            &cfg.ipc_dir,
            &format!("QUEUE  {target_label} [{label_disp} after={clean_after}] $ {cmd_preview}"),
        );

        let bg_cfg = Arc::clone(cfg);
        let bg_state = Arc::clone(state);
        let bg_shutdown = Arc::clone(shutdown_flag);
        let bg_id = job_id.to_string();
        thread::spawn(move || {
            let mut seen_seq = notifier.0.lock().map(|g| *g).unwrap_or(0);
            let proceed = loop {
                if bg_shutdown.load(Ordering::Relaxed) || cancel_flag.load(Ordering::Relaxed) {
                    if let Ok(mut g) = entry.lock() {
                        g.mark_finished(137, "killed");
                    }
                    notify_state_change(&notifier);
                    broadcast_watch(
                        &bg_cfg.ipc_dir,
                        &format!("KILL   {target_label} [bg:{bg_id}] cancelled while queued $ {cmd_preview}"),
                    );
                    break false;
                }
                let dep_status = dep
                    .lock()
                    .map(|g| (g.finished, g.exit_code.unwrap_or(1)))
                    .unwrap_or((true, 1));
                if dep_status.0 {
                    if dep_status.1 == 0 {
                        break true;
                    }
                    if let Ok(mut g) = entry.lock() {
                        g.mark_finished(125, "cancelled");
                    }
                    notify_state_change(&notifier);
                    broadcast_watch(
                        &bg_cfg.ipc_dir,
                        &format!("EXIT   {target_label} [bg:{bg_id}] cancelled (after={clean_after} exit={}) $ {cmd_preview}", dep_status.1),
                    );
                    break false;
                }
                if let Ok(guard) = notifier.0.lock() {
                    if *guard == seen_seq {
                        let (g, _) = notifier
                            .1
                            .wait_timeout(guard, Duration::from_millis(200))
                            .unwrap_or_else(|e| e.into_inner());
                        seen_seq = *g;
                    } else {
                        seen_seq = *guard;
                    }
                }
            };
            if !proceed {
                if let Ok(mut st) = bg_state.lock() {
                    st.prune_finished_detached();
                }
                return;
            }

            let mut child =
                match spawn_evaluated_command(&bg_cfg, &decision, Stdio::piped(), Stdio::piped()) {
                    Ok(c) => c,
                    Err((code, msg)) => {
                        if let Ok(mut g) = entry.lock() {
                            g.push_output(format!("saphan: {msg}\n").as_bytes());
                            g.mark_finished(code, "failed");
                        }
                        notify_state_change(&notifier);
                        if let Ok(mut st) = bg_state.lock() {
                            st.prune_finished_detached();
                        }
                        broadcast_watch(
                            &bg_cfg.ipc_dir,
                            &format!(
                            "EXIT   {target_label} [bg:{bg_id}] failed code={code} $ {cmd_preview}"
                        ),
                        );
                        return;
                    }
                };

            let pid = child.id();
            let pgid = pid as i32;
            let run_started = Instant::now();
            if let Ok(mut g) = entry.lock() {
                g.pid = pid;
                g.pgid = pgid;
                g.started_at = run_started;
                g.status_label = "running".to_string();
            }
            notify_state_change(&notifier);
            if let Some(child_out) = child.stdout.take() {
                let entry_out = Arc::clone(&entry);
                thread::spawn(move || pump_pipe_to_session(child_out, entry_out));
            }
            if let Some(child_err) = child.stderr.take() {
                let entry_err = Arc::clone(&entry);
                thread::spawn(move || pump_pipe_to_session(child_err, entry_err));
            }
            broadcast_watch(
                &bg_cfg.ipc_dir,
                &format!("DETACH {target_label} [{label_disp} pid={pid}] $ {cmd_preview}"),
            );
            supervise_detached_child(
                bg_cfg,
                bg_state,
                bg_shutdown,
                entry,
                notifier,
                cancel_flag,
                child,
                pgid,
                run_started,
                decision.detached_timeout,
                target_label,
                bg_id,
                cmd_preview,
            );
        });
        return;
    }

    let mut child = match spawn_evaluated_command(cfg, &decision, Stdio::piped(), Stdio::piped()) {
        Ok(c) => c,
        Err((code, msg)) => {
            let _ = writeln!(err_w, "saphan: {msg}");
            drop(out_w);
            drop(err_w);
            let _ = ctl_w.write_all(
                &StatusFrame {
                    exit_code: code,
                    tag: StatusTag::Failed,
                    message: msg,
                }
                .encode(),
            );
            return;
        }
    };

    let pid = child.id();
    let pgid = pid as i32;

    let entry = Arc::new(Mutex::new(DetachedSessionEntry {
        job_id: job_id.to_string(),
        name: clean_name.clone(),
        service,
        target: target_label.clone(),
        pid,
        pgid,
        argv: argv.to_vec(),
        started_at,
        finished_at: None,
        finished: false,
        exit_code: None,
        status_label: "running".to_string(),
        cancel_flag: Arc::clone(&cancel_flag),
        ring: VecDeque::with_capacity(16 * 1024),
        viewers: Vec::new(),
    }));

    if let Ok(mut st) = state.lock() {
        st.detached.insert(job_id.to_string(), Arc::clone(&entry));
        st.detached_order.push_back(job_id.to_string());
        st.prune_finished_detached();
        st.notify_change();
    }

    if let Some(child_out) = child.stdout.take() {
        let entry_out = Arc::clone(&entry);
        thread::spawn(move || pump_pipe_to_session(child_out, entry_out));
    }
    if let Some(child_err) = child.stderr.take() {
        let entry_err = Arc::clone(&entry);
        thread::spawn(move || pump_pipe_to_session(child_err, entry_err));
    }

    let mode_tag = if service { " service" } else { "" };
    let _ = writeln!(
        out_w,
        "detached{mode_tag} session started: {label_disp} [pid={pid}]"
    );
    drop(out_w);
    drop(err_w);
    let _ = ctl_w.write_all(&StatusFrame::ok(0).encode());
    drop(ctl_w);

    broadcast_watch(
        &cfg.ipc_dir,
        &format!("DETACH {target_label} [{label_disp} pid={pid}] $ {cmd_preview}"),
    );

    let bg_cfg = Arc::clone(cfg);
    let bg_state = Arc::clone(state);
    let bg_shutdown = Arc::clone(shutdown_flag);
    let bg_id = job_id.to_string();
    let max_dur = decision.detached_timeout;

    thread::spawn(move || {
        supervise_detached_child(
            bg_cfg,
            bg_state,
            bg_shutdown,
            entry,
            notifier,
            cancel_flag,
            child,
            pgid,
            started_at,
            max_dur,
            target_label,
            bg_id,
            cmd_preview,
        );
    });
}

fn notify_state_change(notifier: &Arc<(Mutex<u64>, Condvar)>) {
    if let Ok(mut seq) = notifier.0.lock() {
        *seq = seq.wrapping_add(1);
        notifier.1.notify_all();
    }
}

#[allow(clippy::too_many_arguments)]
fn supervise_detached_child(
    bg_cfg: Arc<DaemonConfig>,
    bg_state: Arc<Mutex<SharedState>>,
    bg_shutdown: Arc<AtomicBool>,
    entry: Arc<Mutex<DetachedSessionEntry>>,
    notifier: Arc<(Mutex<u64>, Condvar)>,
    cancel_flag: Arc<AtomicBool>,
    mut child: Child,
    pgid: i32,
    started_at: Instant,
    max_dur: Option<Duration>,
    target_label: String,
    bg_id: String,
    cmd_preview: String,
) {
    let deadline = max_dur.map(|d| started_at + d);
    let (code, label) = loop {
        match child.try_wait() {
            Ok(Some(st)) => break (exit_status_code(st), "exited"),
            Ok(None) => {}
            Err(_) => break (1, "failed"),
        }
        if bg_shutdown.load(Ordering::Relaxed) || cancel_flag.load(Ordering::Relaxed) {
            terminate_process_group(&mut child, pgid);
            break (137, "killed");
        }
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            terminate_process_group(&mut child, pgid);
            break (137, "timed_out");
        }
        thread::sleep(Duration::from_millis(30));
    };

    if let Ok(mut g) = entry.lock() {
        g.mark_finished(code, label);
    }
    notify_state_change(&notifier);
    if let Ok(mut st) = bg_state.lock() {
        st.prune_finished_detached();
    }
    broadcast_watch(
        &bg_cfg.ipc_dir,
        &format!("EXIT   {target_label} [bg:{bg_id}] {label} code={code} $ {cmd_preview}"),
    );
}

fn pump_pipe_to_session<R: Read>(mut reader: R, entry: Arc<Mutex<DetachedSessionEntry>>) {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if let Ok(mut g) = entry.lock() {
                    g.push_output(&buf[..n]);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn pump_pipe_tee<R: Read>(
    mut reader: R,
    mut client_writer: File,
    entry: Arc<Mutex<DetachedSessionEntry>>,
) {
    let mut buf = [0u8; 8192];
    let mut writer_alive = true;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = &buf[..n];
                if writer_alive && client_writer.write_all(chunk).is_err() {
                    writer_alive = false;
                }
                if let Ok(mut g) = entry.lock() {
                    g.push_output(chunk);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    drop(client_writer);
}

fn handle_status(
    cfg: &Arc<DaemonConfig>,
    state: &Arc<Mutex<SharedState>>,
    mut out_w: File,
    err_w: File,
    mut ctl_w: File,
) {
    let pol_res = PolicyConfig::load_with_source(&cfg.policy_path, &cfg.home_dir);
    let (uptime_s, fg_count, bg_running, bg_total) = state
        .lock()
        .map(|st| {
            let running = st
                .detached
                .values()
                .filter(|e| e.lock().map(|g| !g.finished).unwrap_or(false))
                .count();
            (
                st.started_at.elapsed().as_secs(),
                st.fg_jobs.len(),
                running,
                st.detached.len(),
            )
        })
        .unwrap_or((0, 0, 0, 0));

    let _ = writeln!(out_w, "status:         running");
    let _ = writeln!(out_w, "pid:            {}", std::process::id());
    let _ = writeln!(out_w, "version:        {}", cfg.version);
    let _ = writeln!(out_w, "uptime:         {}", format_duration_human(uptime_s));
    let _ = writeln!(
        out_w,
        "ipc_dir:        {} (mkfifo stream)",
        cfg.ipc_dir.display()
    );
    let _ = writeln!(out_w, "policy_path:    {}", cfg.policy_path.display());
    match pol_res {
        Ok((pol, src)) => {
            let _ = writeln!(out_w, "policy_status:  valid (source={src})");
            let hosts: Vec<String> = pol.hosts.keys().cloned().collect();
            let _ = writeln!(out_w, "configured_hosts: {}", hosts.join(", "));
        }
        Err(e) => {
            let _ = writeln!(out_w, "policy_status:  INVALID ({e})");
        }
    }
    let _ = writeln!(
        out_w,
        "active_jobs:    {fg_count} foreground, {bg_running} detached running ({bg_total} retained)"
    );

    drop(out_w);
    drop(err_w);
    let _ = ctl_w.write_all(&StatusFrame::ok(0).encode());
}

fn handle_rules(
    cfg: &Arc<DaemonConfig>,
    target_filter: &str,
    mut out_w: File,
    mut err_w: File,
    mut ctl_w: File,
) {
    match PolicyConfig::load_with_source(&cfg.policy_path, &cfg.home_dir) {
        Ok((pol, src)) => {
            if let Err(e) =
                render_policy_rules(&pol, src, &cfg.policy_path, target_filter, &mut out_w)
            {
                let _ = writeln!(err_w, "saphan: {e}");
                drop(out_w);
                drop(err_w);
                let _ = ctl_w.write_all(
                    &StatusFrame {
                        exit_code: 1,
                        tag: StatusTag::Failed,
                        message: e,
                    }
                    .encode(),
                );
                return;
            }
            drop(out_w);
            drop(err_w);
            let _ = ctl_w.write_all(&StatusFrame::ok(0).encode());
        }
        Err(e) => {
            let msg = e.to_string();
            let _ = writeln!(err_w, "saphan: {msg}");
            drop(out_w);
            drop(err_w);
            let _ = ctl_w.write_all(
                &StatusFrame {
                    exit_code: 1,
                    tag: StatusTag::Failed,
                    message: msg,
                }
                .encode(),
            );
        }
    }
}

pub fn render_policy_rules(
    pol: &PolicyConfig,
    source: &str,
    policy_path: &Path,
    target_filter: &str,
    out: &mut dyn Write,
) -> Result<(), String> {
    let _ = writeln!(out, "Policy Source: {source} ({})", policy_path.display());
    let _ = writeln!(out, "Allowed Dirs:  {}", pol.allowed_dirs.join(", "));
    let _ = writeln!(
        out,
        "Timeouts:      default={} max={} detached_max={}",
        pol.timeout.default, pol.timeout.max, pol.timeout.detached_max
    );

    let keys: Vec<String> = if target_filter.trim().is_empty() {
        pol.hosts.keys().cloned().collect()
    } else {
        let clean = target_filter.trim().trim_start_matches('@');
        let k = if clean.is_empty() || clean.eq_ignore_ascii_case("local") {
            "local".to_string()
        } else {
            clean.to_string()
        };
        vec![k]
    };

    for k in keys {
        let resolved = pol
            .resolve_host(&k)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("host target {k:?} is not configured under [hosts]"))?;

        let header = if resolved.host_key == "local" {
            "[hosts.local]".to_string()
        } else {
            format!("[hosts.{}] (@{})", resolved.host_key, resolved.host_key)
        };
        let _ = writeln!(out, "\n{header}");
        if !resolved.extends.is_empty() {
            let _ = writeln!(out, "  extends: {}", resolved.extends.join(", "));
        }
        if let Some(ssh) = &resolved.ssh_host {
            let _ = writeln!(
                out,
                "  ssh:     {ssh} (multiplex={}, persist={})",
                resolved.ssh_multiplex, resolved.ssh_persist
            );
        }
        if let Some(wd) = &resolved.workdir {
            let _ = writeln!(out, "  workdir: {wd}");
        }
        let _ = writeln!(out, "  allow:");
        for r in &resolved.allow {
            let _ = writeln!(out, "    + {}", r.summarize());
        }
        if !resolved.deny.is_empty() {
            let _ = writeln!(out, "  deny:");
            for r in &resolved.deny {
                let _ = writeln!(out, "    - {}", r.cmd);
            }
        }
    }
    Ok(())
}

fn handle_jobs_table(
    state: &Arc<Mutex<SharedState>>,
    mut out_w: File,
    err_w: File,
    mut ctl_w: File,
) {
    if let Ok(st) = state.lock() {
        if st.fg_jobs.is_empty() && st.detached.is_empty() {
            let _ = writeln!(out_w, "No active or retained saphan jobs.");
        } else {
            let _ = writeln!(
                out_w,
                "{:<22} {:<14} {:<8} {:<8} {:<10} {:<12} {:<14} COMMAND",
                "JOB ID", "NAME", "MODE", "PID", "TARGET", "STATE", "ELAPSED"
            );
            for j in st.fg_jobs.values() {
                let _ = writeln!(
                    out_w,
                    "{:<22} {:<14} {:<8} {:<8} {:<10} {:<12} {:<14} {}",
                    j.job_id,
                    "-",
                    "fg",
                    j.pid,
                    j.target,
                    "running",
                    format_duration_human(j.started_at.elapsed().as_secs()),
                    j.argv.join(" ")
                );
            }
            let running = st.non_service_running_count();
            let services = st.service_running_count();
            for id in &st.detached_order {
                if let Some(entry) = st.detached.get(id) {
                    if let Ok(g) = entry.lock() {
                        let name_disp = if g.name.is_empty() { "-" } else { &g.name };
                        let mode_disp = if g.service { "service" } else { "detach" };
                        let state_disp = match g.exit_code {
                            Some(c) if g.finished => format!("{}({c})", g.status_label),
                            _ => g.status_label.clone(),
                        };
                        let elapsed_secs = g
                            .finished_at
                            .unwrap_or_else(Instant::now)
                            .saturating_duration_since(g.started_at)
                            .as_secs();
                        let _ = writeln!(
                            out_w,
                            "{:<22} {:<14} {:<8} {:<8} {:<10} {:<12} {:<14} {}",
                            g.job_id,
                            name_disp,
                            mode_disp,
                            g.pid,
                            g.target,
                            state_disp,
                            format_duration_human(elapsed_secs),
                            g.argv.join(" ")
                        );
                    }
                }
            }
            let _ = writeln!(
                out_w,
                "RUNNING: {running}  SERVICES: {services}  IDLE: {}",
                running == 0
            );
        }
    }
    drop(out_w);
    drop(err_w);
    let _ = ctl_w.write_all(&StatusFrame::ok(0).encode());
}

fn format_duration_human(total_secs: u64) -> String {
    let days = total_secs / 86_400;
    let hours = (total_secs % 86_400) / 3_600;
    let mins = (total_secs % 3_600) / 60;
    let secs = total_secs % 60;

    let mut parts = Vec::with_capacity(4);
    if days > 0 {
        parts.push(format!("{days}d"));
    }
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if mins > 0 {
        parts.push(format!("{mins}m"));
    }
    if secs > 0 || parts.is_empty() {
        parts.push(format!("{secs}s"));
    }
    parts.join("·")
}

fn handle_logs(
    state: &Arc<Mutex<SharedState>>,
    selector: &str,
    tail_lines: u32,
    mut out_w: File,
    mut err_w: File,
    mut ctl_w: File,
) {
    let found = state
        .lock()
        .ok()
        .and_then(|st| st.find_log_session(selector));
    let Some(entry) = found else {
        let msg = format!("no active job or detached session matching {selector:?}");
        let _ = writeln!(err_w, "saphan: {msg}");
        drop(out_w);
        drop(err_w);
        let _ = ctl_w.write_all(
            &StatusFrame {
                exit_code: 1,
                tag: StatusTag::Failed,
                message: msg,
            }
            .encode(),
        );
        return;
    };

    let bytes = entry.lock().map(|g| g.snapshot_bytes()).unwrap_or_default();
    let slice = tail_byte_lines(&bytes, tail_lines as usize);
    let _ = out_w.write_all(slice);
    drop(out_w);
    drop(err_w);
    let _ = ctl_w.write_all(&StatusFrame::ok(0).encode());
}

fn tail_byte_lines(bytes: &[u8], max_lines: usize) -> &[u8] {
    if max_lines == 0 || bytes.is_empty() {
        return bytes;
    }
    let mut count = 0usize;
    let end = if bytes.last() == Some(&b'\n') {
        bytes.len().saturating_sub(1)
    } else {
        bytes.len()
    };
    for idx in (0..end).rev() {
        if bytes[idx] == b'\n' {
            count += 1;
            if count == max_lines {
                return &bytes[idx + 1..];
            }
        }
    }
    bytes
}

fn handle_logs_follow(
    state: &Arc<Mutex<SharedState>>,
    shutdown_flag: &Arc<AtomicBool>,
    selector: &str,
    tail_lines: u32,
    mut out_w: File,
    mut err_w: File,
    mut ctl_w: File,
) {
    let found = state
        .lock()
        .ok()
        .and_then(|st| st.find_log_session(selector));
    let Some(entry) = found else {
        let msg = format!("no active job or detached session matching {selector:?}");
        let _ = writeln!(err_w, "saphan: {msg}");
        drop(out_w);
        drop(err_w);
        let _ = ctl_w.write_all(
            &StatusFrame {
                exit_code: 1,
                tag: StatusTag::Failed,
                message: msg,
            }
            .encode(),
        );
        return;
    };

    let (tx, rx) = mpsc::channel::<Option<Vec<u8>>>();
    let (initial_bytes, already_finished, finished_code) = match entry.lock() {
        Ok(mut g) => {
            let snap = g.snapshot_bytes();
            let sliced = tail_byte_lines(&snap, tail_lines as usize).to_vec();
            let fin = g.finished;
            let code = g.exit_code.unwrap_or(0);
            if !fin {
                g.viewers.push(tx);
            }
            (sliced, fin, code)
        }
        Err(_) => (Vec::new(), true, 1),
    };

    if !initial_bytes.is_empty() && out_w.write_all(&initial_bytes).is_err() {
        return;
    }
    let _ = out_w.flush();

    if already_finished {
        drop(out_w);
        drop(err_w);
        let _ = ctl_w.write_all(&StatusFrame::ok(finished_code).encode());
        return;
    }

    while !shutdown_flag.load(Ordering::Relaxed) {
        match rx.recv_timeout(Duration::from_millis(120)) {
            Ok(Some(chunk)) => {
                if out_w.write_all(&chunk).is_err() || out_w.flush().is_err() {
                    // Viewer detached -> leave background session running!
                    return;
                }
            }
            Ok(None) => {
                let code = entry.lock().ok().and_then(|g| g.exit_code).unwrap_or(0);
                drop(out_w);
                drop(err_w);
                let _ = ctl_w.write_all(&StatusFrame::ok(code).encode());
                return;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Ping ctl_w; if viewer pressed Ctrl+C, EPIPE detaches viewer without killing session!
                if ctl_w.write_all(&[CTL_PING_BYTE]).is_err() || ctl_w.flush().is_err() {
                    return;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    drop(out_w);
    drop(err_w);
    let _ = ctl_w.write_all(&StatusFrame::ok(0).encode());
}

#[allow(clippy::too_many_arguments)]
fn handle_wait(
    state: &Arc<Mutex<SharedState>>,
    shutdown_flag: &Arc<AtomicBool>,
    selector: &str,
    timeout_raw: &str,
    tail_lines: u32,
    mut out_w: File,
    mut err_w: File,
    mut ctl_w: File,
) {
    let sel = selector.trim();
    let max_wait = match timeout_raw.trim() {
        "" | "0" => None,
        raw => match parse_timeout_spec(raw) {
            Ok(d) => d,
            Err(msg) => {
                let _ = writeln!(err_w, "saphan: {msg}");
                drop(out_w);
                drop(err_w);
                let _ = ctl_w.write_all(
                    &StatusFrame {
                        exit_code: 2,
                        tag: StatusTag::Rejected,
                        message: msg,
                    }
                    .encode(),
                );
                return;
            }
        },
    };
    let deadline = max_wait.map(|d| Instant::now() + d);

    let (notifier, single_target, initial_finished_ids) = match state.lock() {
        Ok(st) => {
            let n = Arc::clone(&st.notifier);
            if sel == "any" || sel == "all" {
                let fin_ids: std::collections::BTreeSet<String> = st
                    .detached
                    .iter()
                    .filter(|(_, e)| e.lock().map(|g| g.finished && !g.service).unwrap_or(false))
                    .map(|(id, _)| id.clone())
                    .collect();
                (n, None, fin_ids)
            } else {
                match st.find_detached(sel) {
                    Some(e) => (n, Some(e), std::collections::BTreeSet::new()),
                    None => {
                        let msg =
                            format!("no active or retained detached session matching {sel:?}");
                        let _ = writeln!(err_w, "saphan: {msg}");
                        drop(out_w);
                        drop(err_w);
                        let _ = ctl_w.write_all(
                            &StatusFrame {
                                exit_code: 1,
                                tag: StatusTag::Failed,
                                message: msg,
                            }
                            .encode(),
                        );
                        return;
                    }
                }
            }
        }
        Err(_) => {
            let _ = ctl_w.write_all(
                &StatusFrame {
                    exit_code: 1,
                    tag: StatusTag::Failed,
                    message: "internal state lock poisoned".to_string(),
                }
                .encode(),
            );
            return;
        }
    };

    let mut seen_seq = notifier.0.lock().map(|g| *g).unwrap_or(0);
    let wait_outcome = loop {
        if shutdown_flag.load(Ordering::Relaxed) {
            break WaitOutcome::Timeout;
        }

        if let Some(ref target_entry) = single_target {
            let info = target_entry.lock().ok().map(|g| {
                let elapsed = g
                    .finished_at
                    .unwrap_or_else(Instant::now)
                    .saturating_duration_since(g.started_at)
                    .as_secs();
                (
                    g.finished,
                    g.job_id.clone(),
                    g.name.clone(),
                    g.status_label.clone(),
                    g.exit_code,
                    elapsed,
                    if g.finished && tail_lines > 0 {
                        let snap = g.snapshot_bytes();
                        tail_byte_lines(&snap, tail_lines as usize).to_vec()
                    } else {
                        Vec::new()
                    },
                )
            });
            if let Some((true, job_id, name, status_label, exit_code, elapsed, tail)) = info {
                let (running, services) = state
                    .lock()
                    .map(|st| (st.non_service_running_count(), st.service_running_count()))
                    .unwrap_or((0, 0));
                let code = exit_code.unwrap_or(0);
                break WaitOutcome::Done {
                    exit_code: code,
                    report_exit: code,
                    state_label: status_label,
                    job_id,
                    name,
                    elapsed_secs: elapsed,
                    running,
                    services,
                    tail,
                };
            }
        } else if let Ok(st) = state.lock() {
            let running = st.non_service_running_count();
            let services = st.service_running_count();
            if sel == "all" && running == 0 {
                break WaitOutcome::Done {
                    exit_code: 0,
                    report_exit: 0,
                    state_label: "idle".to_string(),
                    job_id: "-".to_string(),
                    name: "-".to_string(),
                    elapsed_secs: 0,
                    running: 0,
                    services,
                    tail: Vec::new(),
                };
            }
            if sel == "any" {
                let newly_finished = st.detached_order.iter().rev().find_map(|id| {
                    if initial_finished_ids.contains(id) {
                        return None;
                    }
                    let e = st.detached.get(id)?;
                    let g = e.lock().ok()?;
                    if g.finished && !g.service {
                        let elapsed = g
                            .finished_at
                            .unwrap_or_else(Instant::now)
                            .saturating_duration_since(g.started_at)
                            .as_secs();
                        let tail = if tail_lines > 0 {
                            let snap = g.snapshot_bytes();
                            tail_byte_lines(&snap, tail_lines as usize).to_vec()
                        } else {
                            Vec::new()
                        };
                        Some((
                            g.job_id.clone(),
                            g.name.clone(),
                            g.status_label.clone(),
                            g.exit_code.unwrap_or(0),
                            elapsed,
                            tail,
                        ))
                    } else {
                        None
                    }
                });
                if let Some((job_id, name, status_label, code, elapsed, tail)) = newly_finished {
                    break WaitOutcome::Done {
                        exit_code: 0,
                        report_exit: code,
                        state_label: status_label,
                        job_id,
                        name,
                        elapsed_secs: elapsed,
                        running,
                        services,
                        tail,
                    };
                }
                if running == 0 {
                    break WaitOutcome::Done {
                        exit_code: 0,
                        report_exit: 0,
                        state_label: "idle".to_string(),
                        job_id: "-".to_string(),
                        name: "-".to_string(),
                        elapsed_secs: 0,
                        running: 0,
                        services,
                        tail: Vec::new(),
                    };
                }
            }
        }

        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                break WaitOutcome::Timeout;
            }
        }

        let wait_slice = match deadline {
            Some(dl) => dl
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(120)),
            None => Duration::from_millis(120),
        };
        if let Ok(guard) = notifier.0.lock() {
            if *guard == seen_seq {
                let (g, _) = notifier
                    .1
                    .wait_timeout(guard, wait_slice)
                    .unwrap_or_else(|e| e.into_inner());
                seen_seq = *g;
            } else {
                seen_seq = *guard;
            }
        }
        // Check if client detached via Ctrl+C; never kill any background session.
        if ctl_w.write_all(&[CTL_PING_BYTE]).is_err() || ctl_w.flush().is_err() {
            return;
        }
    };

    match wait_outcome {
        WaitOutcome::Done {
            exit_code,
            report_exit,
            state_label,
            job_id,
            name,
            elapsed_secs,
            running,
            services,
            tail,
        } => {
            let name_disp = if name.is_empty() { "-" } else { &name };
            let _ = writeln!(out_w, "STATE: {state_label}");
            let _ = writeln!(out_w, "JOB: {job_id}");
            let _ = writeln!(out_w, "NAME: {name_disp}");
            let _ = writeln!(out_w, "EXIT: {report_exit}");
            let _ = writeln!(out_w, "ELAPSED: {}", format_duration_human(elapsed_secs));
            let _ = writeln!(
                out_w,
                "RUNNING: {running}  SERVICES: {services}  IDLE: {}",
                running == 0
            );
            if !tail.is_empty() {
                let _ = writeln!(out_w, "TAIL:");
                let _ = out_w.write_all(&tail);
                if tail.last() != Some(&b'\n') {
                    let _ = writeln!(out_w);
                }
            }
            drop(out_w);
            drop(err_w);
            let _ = ctl_w.write_all(&StatusFrame::ok(exit_code).encode());
        }
        WaitOutcome::Timeout => {
            let (running, services) = state
                .lock()
                .map(|st| (st.non_service_running_count(), st.service_running_count()))
                .unwrap_or((0, 0));
            let _ = writeln!(out_w, "STATE: timeout");
            if let Some(ref target_entry) = single_target {
                if let Ok(g) = target_entry.lock() {
                    let name_disp = if g.name.is_empty() { "-" } else { &g.name };
                    let elapsed = g
                        .finished_at
                        .unwrap_or_else(Instant::now)
                        .saturating_duration_since(g.started_at)
                        .as_secs();
                    let _ = writeln!(out_w, "JOB: {}", g.job_id);
                    let _ = writeln!(out_w, "NAME: {name_disp}");
                    let _ = writeln!(out_w, "ELAPSED: {}", format_duration_human(elapsed));
                    let _ = writeln!(
                        out_w,
                        "RUNNING: {running}  SERVICES: {services}  IDLE: {}",
                        running == 0
                    );
                    if tail_lines > 0 {
                        let snap = g.snapshot_bytes();
                        let sliced = tail_byte_lines(&snap, tail_lines as usize);
                        if !sliced.is_empty() {
                            let _ = writeln!(out_w, "TAIL:");
                            let _ = out_w.write_all(sliced);
                            if sliced.last() != Some(&b'\n') {
                                let _ = writeln!(out_w);
                            }
                        }
                    }
                }
            } else {
                let _ = writeln!(
                    out_w,
                    "RUNNING: {running}  SERVICES: {services}  IDLE: {}",
                    running == 0
                );
            }
            drop(out_w);
            drop(err_w);
            let _ = ctl_w.write_all(
                &StatusFrame {
                    exit_code: 124,
                    tag: StatusTag::TimedOut,
                    message: String::new(),
                }
                .encode(),
            );
        }
    }
}

enum WaitOutcome {
    Done {
        exit_code: i32,
        report_exit: i32,
        state_label: String,
        job_id: String,
        name: String,
        elapsed_secs: u64,
        running: usize,
        services: usize,
        tail: Vec<u8>,
    },
    Timeout,
}

fn handle_kill(
    cfg: &Arc<DaemonConfig>,
    state: &Arc<Mutex<SharedState>>,
    selector: &str,
    mut out_w: File,
    mut err_w: File,
    mut ctl_w: File,
) {
    let sel = selector.trim();
    let mut killed = Vec::new();
    if let Ok(st) = state.lock() {
        for (id, fg) in &st.fg_jobs {
            if sel == "all" || id == sel || id.starts_with(sel) {
                fg.cancel_flag.store(true, Ordering::Relaxed);
                killed.push(format!("fg:{id}"));
            }
        }
        for (id, entry) in &st.detached {
            if let Ok(g) = entry.lock() {
                if !g.finished
                    && (sel == "all"
                        || id == sel
                        || id.starts_with(sel)
                        || (!g.name.is_empty() && g.name == sel))
                {
                    g.cancel_flag.store(true, Ordering::Relaxed);
                    killed.push(if g.name.is_empty() {
                        format!("detach:{id}")
                    } else {
                        format!("detach:{}({id})", g.name)
                    });
                }
            }
        }
        if !killed.is_empty() {
            st.notify_change();
        }
    }

    if killed.is_empty() && sel != "all" {
        let msg = format!("no active job or detached session matching {sel:?}");
        let _ = writeln!(err_w, "saphan: {msg}");
        drop(out_w);
        drop(err_w);
        let _ = ctl_w.write_all(
            &StatusFrame {
                exit_code: 1,
                tag: StatusTag::Failed,
                message: msg,
            }
            .encode(),
        );
        return;
    }

    if killed.is_empty() {
        let _ = writeln!(out_w, "No active jobs running.");
    } else {
        broadcast_watch(&cfg.ipc_dir, &format!("KILL   {}", killed.join(", ")));
        let _ = writeln!(out_w, "Signaled termination: {}", killed.join(", "));
    }
    drop(out_w);
    drop(err_w);
    let _ = ctl_w.write_all(&StatusFrame::ok(0).encode());
}

fn terminate_all_jobs(state: &Arc<Mutex<SharedState>>) {
    if let Ok(st) = state.lock() {
        for fg in st.fg_jobs.values() {
            fg.cancel_flag.store(true, Ordering::Relaxed);
            unsafe {
                libc::kill(-fg.pgid, libc::SIGTERM);
            }
        }
        for entry in st.detached.values() {
            if let Ok(g) = entry.lock() {
                if !g.finished {
                    g.cancel_flag.store(true, Ordering::Relaxed);
                    unsafe {
                        libc::kill(-g.pgid, libc::SIGTERM);
                    }
                }
            }
        }
    }
    thread::sleep(Duration::from_millis(100));
}

fn terminate_process_group(child: &mut Child, pgid: i32) {
    if pgid > 0 {
        unsafe {
            libc::kill(-pgid, libc::SIGTERM);
        }
    }
    let deadline = Instant::now() + KILL_GRACE_PERIOD;
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    if pgid > 0 {
        unsafe {
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    let _ = child.wait();
}

fn exit_status_code(st: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = st.code() {
        code
    } else if let Some(sig) = st.signal() {
        128 + sig
    } else {
        1
    }
}

fn load_and_evaluate(
    cfg: &DaemonConfig,
    target: &str,
    cwd: &Path,
    env: &[(String, String)],
    argv: &[String],
    timeout_override: &str,
    is_detached: bool,
) -> Result<EvalDecision, String> {
    let (pol, _src) = PolicyConfig::load_with_source(&cfg.policy_path, &cfg.home_dir)
        .map_err(|e| e.to_string())?;
    let ovr = (!timeout_override.trim().is_empty()).then_some(timeout_override);
    pol.evaluate_with_timeout(target, cwd, env, argv, &cfg.home_dir, ovr, is_detached)
        .map_err(|e| e.to_string())
}

fn build_search_path(cfg: &DaemonConfig) -> Vec<PathBuf> {
    let mut dirs = cfg.extra_path_dirs.clone();
    dirs.push(PathBuf::from("/opt/homebrew/bin"));
    dirs.push(PathBuf::from("/opt/homebrew/opt/rustup/bin"));
    dirs.push(cfg.home_dir.join(".cargo").join("bin"));
    dirs.push(PathBuf::from("/usr/local/bin"));
    dirs.push(cfg.home_dir.join(".local").join("bin"));
    if let Some(env_path) = std::env::var_os("PATH") {
        for p in std::env::split_paths(&env_path) {
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
    }
    for sys in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
        let p = PathBuf::from(sys);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs
}

fn resolve_executable(program: &str, search_dirs: &[PathBuf]) -> Option<PathBuf> {
    let p = Path::new(program);
    if p.is_absolute() {
        return is_executable_file(p).then(|| p.to_path_buf());
    }
    for dir in search_dirs {
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path)
        .map(|m| m.is_file() && (m.mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn spawn_evaluated_command(
    cfg: &DaemonConfig,
    dec: &EvalDecision,
    stdout_io: Stdio,
    stderr_io: Stdio,
) -> Result<Child, (i32, String)> {
    let search_dirs = build_search_path(cfg);
    let path_env = std::env::join_paths(&search_dirs).unwrap_or_else(|_| {
        std::ffi::OsString::from("/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
    });

    let (bin_path, final_args) = if let Some(ssh_host) = &dec.ssh_host {
        let ctrl_dir = cfg.home_dir.join(".saphan").join("ssh");
        let ssh_args = build_remote_ssh_args(&SshOptions {
            ssh_host,
            remote_workdir: dec.remote_workdir.as_deref(),
            program: &dec.program,
            args: &dec.args,
            env: &dec.env,
            multiplex: dec.ssh_multiplex,
            persist: &dec.ssh_persist,
            control_dir: Some(&ctrl_dir),
        })
        .map_err(|e| (126, e))?;
        (cfg.ssh_binary.clone(), ssh_args)
    } else {
        let exe = resolve_executable(&dec.program, &search_dirs).ok_or_else(|| {
            (
                127,
                format!("executable {:?} not found in daemon PATH", dec.program),
            )
        })?;
        (exe, dec.args.clone())
    };

    let mut cmd = Command::new(&bin_path);
    cmd.args(&final_args)
        .current_dir(&dec.cwd)
        .stdin(Stdio::null())
        .stdout(stdout_io)
        .stderr(stderr_io)
        .env("HOME", &cfg.home_dir)
        .env("PATH", &path_env)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env(ENV_INTERNAL_MARKER, "1")
        .process_group(0);

    if dec.ssh_host.is_none() {
        for (k, v) in &dec.env {
            cmd.env(k, v);
        }
    }

    cmd.spawn()
        .map_err(|e| (127, format!("failed spawning {}: {e}", bin_path.display())))
}

fn broadcast_watch(ipc_dir: &Path, event: &str) {
    let watch_dir = ipc_dir.join("watch");
    let Ok(entries) = fs::read_dir(&watch_dir) else {
        return;
    };
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let hh = (secs / 3600) % 24;
    let mm = (secs / 60) % 60;
    let ss = secs % 60;
    let line = format!("[{hh:02}:{mm:02}:{ss:02}Z] {event}\n");

    for ent in entries.flatten() {
        let p = ent.path();
        match open_fifo_raw(&p, libc::O_WRONLY | libc::O_NONBLOCK) {
            Ok(fd) => {
                let mut f = unsafe { File::from_raw_fd_checked(fd) };
                let _ = f.write_all(line.as_bytes());
            }
            Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {
                let _ = fs::remove_file(&p);
            }
            Err(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{execute_request, is_daemon_alive, next_job_id};

    struct TestDaemon {
        ipc_dir: PathBuf,
        home_dir: PathBuf,
        ws_dir: PathBuf,
        shutdown: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl TestDaemon {
        fn start(toml_body: &str, customize: impl FnOnce(&mut DaemonConfig)) -> Self {
            let root = std::env::temp_dir().join(format!("saphan-dtest-{}", next_job_id()));
            let home_dir = root.join("home");
            let ws_dir = home_dir.join("Workspaces").join("app");
            let ipc_dir = root.join("ipc");
            fs::create_dir_all(&ws_dir).unwrap();
            let saphan_dir = home_dir.join(".saphan");
            fs::create_dir_all(&saphan_dir).unwrap();
            let cfg_file = saphan_dir.join("config.toml");
            if !toml_body.is_empty() {
                fs::write(&cfg_file, toml_body).unwrap();
                fs::set_permissions(&cfg_file, fs::Permissions::from_mode(0o600)).unwrap();
            }

            let mut cfg = DaemonConfig::standard(home_dir.clone(), ipc_dir.clone());
            customize(&mut cfg);

            let shutdown = Arc::new(AtomicBool::new(false));
            let sd_clone = Arc::clone(&shutdown);
            let handle = thread::spawn(move || {
                let _ = run_daemon(cfg, sd_clone);
            });

            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline && !is_daemon_alive(&ipc_dir) {
                thread::sleep(Duration::from_millis(15));
            }
            assert!(is_daemon_alive(&ipc_dir), "test daemon failed to boot");

            Self {
                ipc_dir,
                home_dir,
                ws_dir,
                shutdown,
                handle: Some(handle),
            }
        }
    }

    impl Drop for TestDaemon {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
            let _ = fs::remove_dir_all(self.home_dir.parent().unwrap_or(&self.home_dir));
        }
    }

    #[test]
    fn concurrent_fifo_stream_separates_stdout_stderr_and_detaches_sessions() {
        let toml_cfg = r#"
allowed_dirs = ["~/Workspaces"]
[hosts.local]
inherit_defaults = false
allow = [
  { cmd = "sh", timeout = "5s" },
  { cmd = "echo", timeout = "5s" },
]
"#;
        let td = TestDaemon::start(toml_cfg, |_| {});

        // Test clean stdout vs stderr separation
        let mut out = Vec::new();
        let mut err = Vec::new();
        let st = execute_request(
            &td.ipc_dir,
            &RequestFrame::ExecFg {
                target: String::new(),
                cwd: td.ws_dir.display().to_string(),
                timeout: String::new(),
                env: vec![("DEMO_VAR".to_string(), "ok42".to_string())],
                argv: vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "printf 'OUT:%s' \"$DEMO_VAR\"; printf 'ERR_ONLY' >&2; exit 7".to_string(),
                ],
            },
            None,
            &mut out,
            &mut err,
        )
        .expect("exec fg");

        assert_eq!(st.exit_code, 7);
        assert_eq!(String::from_utf8_lossy(&out), "OUT:ok42");
        assert_eq!(String::from_utf8_lossy(&err), "ERR_ONLY");

        // Test detached session + --logs + --kill
        let mut d_out = Vec::new();
        let mut d_err = Vec::new();
        let d_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::ExecDetach {
                name: "bg-worker".to_string(),
                after: String::new(),
                service: false,
                target: String::new(),
                cwd: td.ws_dir.display().to_string(),
                timeout: String::new(),
                env: Vec::new(),
                argv: vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "printf 'ready-line\\n'; sleep 30".to_string(),
                ],
            },
            None,
            &mut d_out,
            &mut d_err,
        )
        .expect("exec detach");
        assert_eq!(d_st.exit_code, 0);

        thread::sleep(Duration::from_millis(120));

        let mut l_out = Vec::new();
        let mut l_err = Vec::new();
        let l_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::Logs {
                selector: "bg-worker".to_string(),
                tail_lines: 50,
            },
            None,
            &mut l_out,
            &mut l_err,
        )
        .expect("logs");
        assert_eq!(l_st.exit_code, 0);
        assert!(String::from_utf8_lossy(&l_out).contains("ready-line"));

        let mut k_out = Vec::new();
        let mut k_err = Vec::new();
        let k_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::Kill {
                selector: "bg-worker".to_string(),
            },
            None,
            &mut k_out,
            &mut k_err,
        )
        .expect("kill");
        assert_eq!(k_st.exit_code, 0);

        // Test LogsFollow (-n 2 -f) slices initial tail lines and streams subsequent live lines
        let mut f_out = Vec::new();
        let mut f_err = Vec::new();
        let f_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::ExecDetach {
                name: "follow-worker".to_string(),
                after: String::new(),
                service: false,
                target: String::new(),
                cwd: td.ws_dir.display().to_string(),
                timeout: String::new(),
                env: Vec::new(),
                argv: vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "printf 'L1\\nL2\\nL3\\n'; sleep 0.3; printf 'L4-LIVE\\n'; exit 3".to_string(),
                ],
            },
            None,
            &mut f_out,
            &mut f_err,
        )
        .expect("exec detach follow");
        assert_eq!(f_st.exit_code, 0);

        thread::sleep(Duration::from_millis(80));

        let mut lf_out = Vec::new();
        let mut lf_err = Vec::new();
        let lf_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::LogsFollow {
                selector: "follow-worker".to_string(),
                tail_lines: 2,
            },
            None,
            &mut lf_out,
            &mut lf_err,
        )
        .expect("logs follow");
        assert_eq!(lf_st.exit_code, 3);
        assert_eq!(String::from_utf8_lossy(&lf_out), "L2\nL3\nL4-LIVE\n");
    }

    #[test]
    fn fg_jobs_support_read_only_logs_and_logs_follow() {
        let toml_cfg = r#"
allowed_dirs = ["~/Workspaces"]
[hosts.local]
inherit_defaults = false
allow = [
  { cmd = "sh", timeout = "5s" },
]
"#;
        let td = TestDaemon::start(toml_cfg, |_| {});

        let ipc_bg = td.ipc_dir.clone();
        let ws_bg = td.ws_dir.clone();
        let fg_thread = thread::spawn(move || {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let st = execute_request(
                &ipc_bg,
                &RequestFrame::ExecFg {
                    target: String::new(),
                    cwd: ws_bg.display().to_string(),
                    timeout: String::new(),
                    env: Vec::new(),
                    argv: vec![
                        "sh".to_string(),
                        "-c".to_string(),
                        "printf 'FG1\nFG2\n'; printf 'FG_ERR\n' >&2; sleep 0.35; printf 'FG3_LIVE\n'; exit 4".to_string(),
                    ],
                },
                None,
                &mut out,
                &mut err,
            )
            .expect("exec fg");
            (st, out, err)
        });

        // Wait until the foreground job appears in --jobs / --ps
        let mut fg_id = String::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let mut j_out = Vec::new();
            let mut j_err = Vec::new();
            if execute_request(
                &td.ipc_dir,
                &RequestFrame::Jobs,
                None,
                &mut j_out,
                &mut j_err,
            )
            .is_ok()
            {
                let table = String::from_utf8_lossy(&j_out);
                for line in table.lines() {
                    if line.contains(" fg ") {
                        if let Some(id) = line.split_whitespace().next() {
                            fg_id = id.to_string();
                            break;
                        }
                    }
                }
            }
            if !fg_id.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(!fg_id.is_empty(), "foreground job did not appear in --jobs");

        thread::sleep(Duration::from_millis(80));

        // Snapshot --logs on the running fg job
        let mut snap_out = Vec::new();
        let mut snap_err = Vec::new();
        let snap_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::Logs {
                selector: fg_id.clone(),
                tail_lines: 10,
            },
            None,
            &mut snap_out,
            &mut snap_err,
        )
        .expect("fg logs snapshot");
        assert_eq!(snap_st.exit_code, 0);
        let snap_str = String::from_utf8_lossy(&snap_out);
        assert!(snap_str.contains("FG1"));
        assert!(snap_str.contains("FG_ERR"));

        // Live --logs -f on the running fg job
        let mut follow_out = Vec::new();
        let mut follow_err = Vec::new();
        let follow_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::LogsFollow {
                selector: fg_id,
                tail_lines: 1,
            },
            None,
            &mut follow_out,
            &mut follow_err,
        )
        .expect("fg logs follow");
        assert_eq!(follow_st.exit_code, 4);
        assert!(String::from_utf8_lossy(&follow_out).contains("FG3_LIVE"));

        let (fg_st, fg_out, fg_err) = fg_thread.join().expect("fg thread join");
        assert_eq!(fg_st.exit_code, 4);
        assert_eq!(String::from_utf8_lossy(&fg_out), "FG1\nFG2\nFG3_LIVE\n");
        assert_eq!(String::from_utf8_lossy(&fg_err), "FG_ERR\n");
    }

    #[test]
    fn wait_after_and_service_work_end_to_end() {
        let toml_cfg = r#"
allowed_dirs = ["~/Workspaces"]
[hosts.local]
inherit_defaults = false
allow = [
  { cmd = "sh", timeout = "10s" },
]
"#;
        let td = TestDaemon::start(toml_cfg, |_| {});

        // Launch a long-lived service (excluded from --wait all and IDLE)
        let mut s_out = Vec::new();
        let mut s_err = Vec::new();
        let s_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::ExecDetach {
                name: "dev-svc".to_string(),
                after: String::new(),
                service: true,
                target: String::new(),
                cwd: td.ws_dir.display().to_string(),
                timeout: String::new(),
                env: Vec::new(),
                argv: vec!["sh".to_string(), "-c".to_string(), "sleep 30".to_string()],
            },
            None,
            &mut s_out,
            &mut s_err,
        )
        .expect("start service");
        assert_eq!(s_st.exit_code, 0);

        // Launch step1 then chain step2 via --after step1
        let mut b1_out = Vec::new();
        let mut b1_err = Vec::new();
        let b1_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::ExecDetach {
                name: "step1".to_string(),
                after: String::new(),
                service: false,
                target: String::new(),
                cwd: td.ws_dir.display().to_string(),
                timeout: String::new(),
                env: Vec::new(),
                argv: vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "sleep 0.2; printf 'STEP1-OK\\n'".to_string(),
                ],
            },
            None,
            &mut b1_out,
            &mut b1_err,
        )
        .expect("start step1");
        assert_eq!(b1_st.exit_code, 0);

        let mut b2_out = Vec::new();
        let mut b2_err = Vec::new();
        let b2_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::ExecDetach {
                name: "step2".to_string(),
                after: "step1".to_string(),
                service: false,
                target: String::new(),
                cwd: td.ws_dir.display().to_string(),
                timeout: String::new(),
                env: Vec::new(),
                argv: vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "printf 'STEP2-DONE\\n'".to_string(),
                ],
            },
            None,
            &mut b2_out,
            &mut b2_err,
        )
        .expect("queue step2");
        assert_eq!(b2_st.exit_code, 0);
        assert!(String::from_utf8_lossy(&b2_out).contains("queued"));

        // Wait on all non-service jobs (ignores dev-svc!)
        let mut w_out = Vec::new();
        let mut w_err = Vec::new();
        let w_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::Wait {
                selector: "all".to_string(),
                timeout: "5s".to_string(),
                tail_lines: 20,
            },
            None,
            &mut w_out,
            &mut w_err,
        )
        .expect("wait all");
        assert_eq!(w_st.exit_code, 0);
        let w_str = String::from_utf8_lossy(&w_out);
        assert!(w_str.contains("IDLE: true"), "got: {w_str}");
        assert!(w_str.contains("SERVICES: 1"), "got: {w_str}");

        // Wait on step2 returns EXIT: 0 and tail containing STEP2-DONE
        let mut w2_out = Vec::new();
        let mut w2_err = Vec::new();
        let w2_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::Wait {
                selector: "step2".to_string(),
                timeout: "5s".to_string(),
                tail_lines: 10,
            },
            None,
            &mut w2_out,
            &mut w2_err,
        )
        .expect("wait step2");
        assert_eq!(w2_st.exit_code, 0);
        let w2_str = String::from_utf8_lossy(&w2_out);
        assert!(w2_str.contains("EXIT: 0"), "got: {w2_str}");
        assert!(w2_str.contains("STEP2-DONE"), "got: {w2_str}");

        // Wait timeout on running service returns exit code 124
        let mut wt_out = Vec::new();
        let mut wt_err = Vec::new();
        let wt_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::Wait {
                selector: "dev-svc".to_string(),
                timeout: "150ms".to_string(),
                tail_lines: 0,
            },
            None,
            &mut wt_out,
            &mut wt_err,
        )
        .expect("wait timeout");
        assert_eq!(wt_st.exit_code, 124);
        assert!(String::from_utf8_lossy(&wt_out).contains("STATE: timeout"));

        // Clean up service
        let mut k_out = Vec::new();
        let mut k_err = Vec::new();
        let _ = execute_request(
            &td.ipc_dir,
            &RequestFrame::Kill {
                selector: "dev-svc".to_string(),
            },
            None,
            &mut k_out,
            &mut k_err,
        );
    }

    #[test]
    fn format_duration_human_splits_days_hours_minutes_seconds() {
        assert_eq!(format_duration_human(0), "0s");
        assert_eq!(format_duration_human(59), "59s");
        assert_eq!(format_duration_human(60), "1m");
        assert_eq!(format_duration_human(2698), "44m·58s");
        assert_eq!(format_duration_human(49026), "13h·37m·6s");
        assert_eq!(format_duration_human(100_981), "1d·4h·3m·1s");
    }

    #[test]
    fn timeout_kills_entire_process_group_leaving_zero_grandchildren() {
        let bin_dir = std::env::temp_dir().join(format!("saphan-bin-{}", next_job_id()));
        fs::create_dir_all(&bin_dir).unwrap();
        let pid_file = bin_dir.join("grandchild.pid");
        let helper = bin_dir.join("saphan-sleeper");
        let script = format!(
            "#!/bin/sh\nsleep 60 &\necho $! > '{}'\nwait\n",
            pid_file.display()
        );
        fs::write(&helper, script).unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();

        let toml_cfg = r#"
allowed_dirs = ["~/Workspaces"]
[hosts.local]
inherit_defaults = false
allow = [
  { cmd = "saphan-sleeper", timeout = "1s" },
]
"#;
        let bin_clone = bin_dir.clone();
        let td = TestDaemon::start(toml_cfg, move |cfg| {
            cfg.extra_path_dirs.push(bin_clone);
        });

        let mut out = Vec::new();
        let mut err = Vec::new();
        let st = execute_request(
            &td.ipc_dir,
            &RequestFrame::ExecFg {
                target: String::new(),
                cwd: td.ws_dir.display().to_string(),
                timeout: String::new(),
                env: Vec::new(),
                argv: vec!["saphan-sleeper".to_string()],
            },
            None,
            &mut out,
            &mut err,
        )
        .expect("timeout run");
        assert_eq!(st.exit_code, 137);
        assert_eq!(st.tag, StatusTag::TimedOut);

        let raw_pid = fs::read_to_string(&pid_file).expect("grandchild pid recorded");
        let child_pid: i32 = raw_pid.trim().parse().expect("valid pid");

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut alive = true;
        while Instant::now() < deadline {
            if unsafe { libc::kill(child_pid, 0) } != 0 {
                alive = false;
                break;
            }
            thread::sleep(Duration::from_millis(40));
        }
        if alive {
            unsafe {
                libc::kill(child_pid, libc::SIGKILL);
            }
        }
        let _ = fs::remove_dir_all(&bin_dir);
        assert!(!alive, "grandchild process survived -pgid termination");
    }
}
