use std::collections::{BTreeMap, BTreeSet, VecDeque};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DepFailPolicy {
    Cancel,
    Hold,
}

struct PendingLaunch {
    decision: EvalDecision,
    target_label: String,
    cmd_preview: String,
    label_disp: String,
}

#[derive(Default)]
struct QueueState {
    pending: VecDeque<String>,
    running: BTreeMap<u32, String>,
    paused: bool,
}

struct DetachedSessionEntry {
    job_id: String,
    name: String,
    queue: String,
    requested_slot: u32,
    assigned_slot: Option<u32>,
    after_name: String,
    dep: Option<Arc<Mutex<DetachedSessionEntry>>>,
    on_dep_fail: DepFailPolicy,
    launch: Option<PendingLaunch>,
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
    queues: BTreeMap<String, QueueState>,
    runtime_queues: BTreeMap<String, u32>,
    notifier: Arc<(Mutex<u64>, Condvar)>,
}

impl SharedState {
    fn new() -> Self {
        Self {
            started_at: Instant::now(),
            fg_jobs: BTreeMap::new(),
            detached: BTreeMap::new(),
            detached_order: VecDeque::new(),
            queues: BTreeMap::new(),
            runtime_queues: BTreeMap::new(),
            notifier: Arc::new((Mutex::new(0u64), Condvar::new())),
        }
    }

    fn held_count(&self) -> usize {
        self.detached
            .values()
            .filter(|entry| {
                entry
                    .lock()
                    .map(|g| !g.finished && !g.service && g.status_label.starts_with("held("))
                    .unwrap_or(false)
            })
            .count()
    }

    fn non_service_actually_running_count(&self) -> usize {
        self.detached
            .values()
            .filter(|entry| {
                entry
                    .lock()
                    .map(|g| !g.finished && !g.service && g.status_label == "running")
                    .unwrap_or(false)
            })
            .count()
    }

    fn non_service_queued_count(&self) -> usize {
        self.detached
            .values()
            .filter(|entry| {
                entry
                    .lock()
                    .map(|g| !g.finished && !g.service && g.status_label.starts_with("queued"))
                    .unwrap_or(false)
            })
            .count()
    }

    fn entry_can_progress(&self, entry: &Arc<Mutex<DetachedSessionEntry>>, depth: usize) -> bool {
        if depth > 64 {
            return false;
        }
        let (finished, status_label, queue_name, dep_opt) = match entry.lock() {
            Ok(g) => (
                g.finished,
                g.status_label.clone(),
                g.queue.clone(),
                g.dep.clone(),
            ),
            Err(_) => return false,
        };
        if finished {
            return false;
        }
        if status_label == "running" {
            return true;
        }
        if status_label.starts_with("held(") {
            return false;
        }
        if !queue_name.is_empty() && self.queues.get(&queue_name).is_some_and(|q| q.paused) {
            return false;
        }
        if let Some(dep) = dep_opt {
            let (dep_fin, dep_code) = dep
                .lock()
                .map(|d| (d.finished, d.exit_code.unwrap_or(1)))
                .unwrap_or((true, 1));
            if dep_fin {
                return dep_code == 0;
            }
            return self.entry_can_progress(&dep, depth + 1);
        }
        true
    }

    fn non_service_progressing_count(&self) -> usize {
        self.detached
            .values()
            .filter(|entry| {
                let is_non_svc_active = entry
                    .lock()
                    .map(|g| !g.finished && !g.service)
                    .unwrap_or(false);
                is_non_svc_active && self.entry_can_progress(entry, 0)
            })
            .count()
    }

    fn queue_position_of(&self, queue: &str, job_id: &str) -> Option<usize> {
        self.queues
            .get(queue)
            .and_then(|q| q.pending.iter().position(|id| id == job_id))
    }

    fn find_pending_in_queue(&self, queue: &str, selector: &str) -> Option<usize> {
        let q = self.queues.get(queue)?;
        // Pass 1: exact job_id or exact --name match
        for (idx, id) in q.pending.iter().enumerate() {
            if id == selector {
                return Some(idx);
            }
            if let Some(entry) = self.detached.get(id) {
                if let Ok(g) = entry.lock() {
                    if !g.name.is_empty() && g.name == selector {
                        return Some(idx);
                    }
                }
            }
        }
        // Pass 2: job_id prefix fallback
        for (idx, id) in q.pending.iter().enumerate() {
            if id.starts_with(selector) {
                return Some(idx);
            }
        }
        None
    }

    fn rebind_held_dependents(
        &self,
        new_name: &str,
        new_entry: &Arc<Mutex<DetachedSessionEntry>>,
    ) -> usize {
        if new_name.is_empty() {
            return 0;
        }
        let mut rebound = 0usize;
        for entry in self.detached.values() {
            if Arc::ptr_eq(entry, new_entry) {
                continue;
            }
            if let Ok(mut g) = entry.lock() {
                if !g.finished
                    && g.on_dep_fail == DepFailPolicy::Hold
                    && g.status_label.starts_with("held(")
                    && g.after_name == new_name
                {
                    g.dep = Some(Arc::clone(new_entry));
                    g.status_label = format!("queued(after={})", g.after_name);
                    rebound += 1;
                }
            }
        }
        rebound
    }

    fn notify_change(&self) {
        notify_state_change(&self.notifier);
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
        // Active (!finished) exact --name match (newest first)
        for id in self.detached_order.iter().rev() {
            if let Some(entry) = self.detached.get(id) {
                if let Ok(g) = entry.lock() {
                    if !g.finished && !g.name.is_empty() && g.name == selector {
                        return Some(Arc::clone(entry));
                    }
                }
            }
        }
        // Retained (finished) exact --name match (newest first, never stale older run)
        for id in self.detached_order.iter().rev() {
            if let Some(entry) = self.detached.get(id) {
                if let Ok(g) = entry.lock() {
                    if g.finished && !g.name.is_empty() && g.name == selector {
                        return Some(Arc::clone(entry));
                    }
                }
            }
        }
        // Active (!finished) job_id prefix match (newest first)
        for id in self.detached_order.iter().rev() {
            if id.starts_with(selector) {
                if let Some(entry) = self.detached.get(id) {
                    if entry.lock().map(|g| !g.finished).unwrap_or(false) {
                        return Some(Arc::clone(entry));
                    }
                }
            }
        }
        // Retained (finished) job_id prefix match (newest first)
        for id in self.detached_order.iter().rev() {
            if id.starts_with(selector) {
                if let Some(entry) = self.detached.get(id) {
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
        } => handle_exec_detach(
            cfg,
            state,
            shutdown_flag,
            job_id,
            &name,
            &after,
            &on_dep_fail,
            &queue,
            slot,
            &insert,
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
        RequestFrame::Jobs { all, width, color } => {
            handle_jobs_table(state, all, width, color, out_w, err_w, ctl_w)
        }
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
        RequestFrame::Kill { selector } => {
            handle_kill(cfg, state, shutdown_flag, &selector, out_w, err_w, ctl_w)
        }
        RequestFrame::QueueCreate { name, slots } => {
            handle_queue_create(cfg, state, shutdown_flag, &name, slots, out_w, err_w, ctl_w)
        }
        RequestFrame::QueueDestroy { name } => {
            handle_queue_destroy(cfg, state, shutdown_flag, &name, out_w, err_w, ctl_w)
        }
        RequestFrame::QueuePause { name } => {
            handle_queue_pause(cfg, state, shutdown_flag, &name, true, out_w, err_w, ctl_w)
        }
        RequestFrame::QueueResume { name } => {
            handle_queue_pause(cfg, state, shutdown_flag, &name, false, out_w, err_w, ctl_w)
        }
        RequestFrame::QueueList => handle_queue_list(cfg, state, out_w, err_w, ctl_w),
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
        queue: String::new(),
        requested_slot: 0,
        assigned_slot: None,
        after_name: String::new(),
        dep: None,
        on_dep_fail: DepFailPolicy::Cancel,
        launch: None,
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
        st.notify_change();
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
    on_dep_fail_raw: &str,
    queue_raw: &str,
    requested_slot: u32,
    insert_raw: &str,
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
        if clean_name.starts_with('-')
            || !clean_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            reject_request(
                &mut out_w,
                &mut err_w,
                &mut ctl_w,
                2,
                &format!("invalid session name {clean_name:?} (use [a-zA-Z0-9._-])"),
            );
            return;
        }
        if state
            .lock()
            .map(|st| st.has_running_detached_name(&clean_name))
            .unwrap_or(false)
        {
            reject_request(
                &mut out_w,
                &mut err_w,
                &mut ctl_w,
                126,
                &format!("detached session named {clean_name:?} is already running"),
            );
            return;
        }
    }

    let clean_queue = queue_raw.trim().to_string();
    if !clean_queue.is_empty()
        && (clean_queue.starts_with('-')
            || !clean_queue
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
    {
        reject_request(
            &mut out_w,
            &mut err_w,
            &mut ctl_w,
            2,
            &format!("invalid queue name {clean_queue:?} (use [a-zA-Z0-9._-])"),
        );
        return;
    }

    let dep_fail_policy = match on_dep_fail_raw.trim() {
        "" | "cancel" => DepFailPolicy::Cancel,
        "hold" => DepFailPolicy::Hold,
        other => {
            reject_request(
                &mut out_w,
                &mut err_w,
                &mut ctl_w,
                2,
                &format!("invalid --on-dep-fail {other:?} (expected 'cancel' or 'hold')"),
            );
            return;
        }
    };

    let clean_after = after.trim().to_string();
    if dep_fail_policy == DepFailPolicy::Hold && clean_after.is_empty() {
        reject_request(
            &mut out_w,
            &mut err_w,
            &mut ctl_w,
            2,
            "flag '--on-dep-fail hold' requires '--after <name>'",
        );
        return;
    }

    let dep_entry = if !clean_after.is_empty() {
        let found = state
            .lock()
            .ok()
            .and_then(|st| st.find_detached(&clean_after));
        let Some(dep) = found else {
            reject_request(
                &mut out_w,
                &mut err_w,
                &mut ctl_w,
                126,
                &format!("no active or retained job matching --after {clean_after:?}"),
            );
            return;
        };
        if dep_fail_policy == DepFailPolicy::Hold {
            let dep_name = dep.lock().ok().map(|g| g.name.clone()).unwrap_or_default();
            if dep_name.is_empty() || dep_name != clean_after {
                reject_request(
                    &mut out_w,
                    &mut err_w,
                    &mut ctl_w,
                    2,
                    "--on-dep-fail hold requires --after to reference a named job (--name), not a job_id",
                );
                return;
            }
        }
        if !clean_name.is_empty() && has_dependency_cycle(&clean_name, &dep) {
            reject_request(
                &mut out_w,
                &mut err_w,
                &mut ctl_w,
                126,
                &format!("dependency cycle detected: {clean_name:?} --after {clean_after:?}"),
            );
            return;
        }
        let (dep_finished, dep_exit) = dep
            .lock()
            .map(|g| (g.finished, g.exit_code.unwrap_or(1)))
            .unwrap_or((true, 1));
        if dep_finished && dep_exit != 0 {
            if dep_fail_policy == DepFailPolicy::Hold {
                Some(dep)
            } else {
                reject_request(
                    &mut out_w,
                    &mut err_w,
                    &mut ctl_w,
                    126,
                    &format!(
                        "dependency --after {clean_after:?} already finished with exit code {dep_exit}"
                    ),
                );
                return;
            }
        } else if dep_finished {
            None
        } else {
            Some(dep)
        }
    } else {
        None
    };

    let clean_insert = insert_raw.trim().to_string();
    if !clean_insert.is_empty() && clean_queue.is_empty() {
        reject_request(
            &mut out_w,
            &mut err_w,
            &mut ctl_w,
            2,
            "flag '--insert' requires '-q/--queue <name>'",
        );
        return;
    }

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
            reject_request(&mut out_w, &mut err_w, &mut ctl_w, 126, &msg);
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

    // --- Path A: Named Queue (`-q` = `default`, `-q=<name>` must exist) ---
    if !clean_queue.is_empty() {
        if clean_queue != "default" {
            let exists_in_policy = PolicyConfig::load_with_source(&cfg.policy_path, &cfg.home_dir)
                .map(|(p, _)| p.queues.contains_key(&clean_queue))
                .unwrap_or(false);
            let exists_in_runtime = state
                .lock()
                .map(|st| st.runtime_queues.contains_key(&clean_queue))
                .unwrap_or(false);
            if !exists_in_policy && !exists_in_runtime {
                reject_request(
                    &mut out_w,
                    &mut err_w,
                    &mut ctl_w,
                    126,
                    &format!(
                        "unknown queue {clean_queue:?} (create with 'saphan queue create {clean_queue} --slots N' or configure [queues.{clean_queue}] in ~/.saphan/config.toml)"
                    ),
                );
                return;
            }
        }
        let initial_status = match &dep_entry {
            Some(dep) => {
                let (fin, code, dep_held) = dep
                    .lock()
                    .map(|g| {
                        (
                            g.finished,
                            g.exit_code.unwrap_or(1),
                            !g.finished && g.status_label.starts_with("held("),
                        )
                    })
                    .unwrap_or((false, 0, false));
                if fin && code != 0 && dep_fail_policy == DepFailPolicy::Hold {
                    format!("held({clean_after})")
                } else if dep_held {
                    format!("held(after={clean_after})")
                } else {
                    format!("queued(after={clean_after})")
                }
            }
            None => "queued".to_string(),
        };

        let entry = Arc::new(Mutex::new(DetachedSessionEntry {
            job_id: job_id.to_string(),
            name: clean_name.clone(),
            queue: clean_queue.clone(),
            requested_slot,
            assigned_slot: None,
            after_name: clean_after.clone(),
            dep: dep_entry.clone(),
            on_dep_fail: dep_fail_policy,
            launch: Some(PendingLaunch {
                decision,
                target_label: target_label.clone(),
                cmd_preview: cmd_preview.clone(),
                label_disp: label_disp.clone(),
            }),
            service,
            target: target_label.clone(),
            pid: 0,
            pgid: 0,
            argv: argv.to_vec(),
            started_at,
            finished_at: None,
            finished: false,
            exit_code: None,
            status_label: initial_status,
            cancel_flag: Arc::clone(&cancel_flag),
            ring: VecDeque::with_capacity(16 * 1024),
            viewers: Vec::new(),
        }));

        let insert_res = if let Ok(mut st) = state.lock() {
            let insert_idx = {
                let q_len = st
                    .queues
                    .get(&clean_queue)
                    .map(|q| q.pending.len())
                    .unwrap_or(0);
                parse_queue_insert_pos(&st, &clean_queue, &clean_insert, q_len)
            };
            match insert_idx {
                Ok(idx) => {
                    st.detached.insert(job_id.to_string(), Arc::clone(&entry));
                    st.detached_order.push_back(job_id.to_string());
                    st.queues
                        .entry(clean_queue.clone())
                        .or_default()
                        .pending
                        .insert(idx, job_id.to_string());
                    let _ = st.rebind_held_dependents(&clean_name, &entry);
                    st.prune_finished_detached();
                    st.notify_change();
                    Ok(idx + 1)
                }
                Err(msg) => Err(msg),
            }
        } else {
            Err("internal state lock poisoned".to_string())
        };

        let pos_1based = match insert_res {
            Ok(pos) => pos,
            Err(msg) => {
                reject_request(&mut out_w, &mut err_w, &mut ctl_w, 126, &msg);
                return;
            }
        };

        let after_tag = if clean_after.is_empty() {
            String::new()
        } else {
            format!(" after={clean_after}")
        };
        let _ = writeln!(
            out_w,
            "detached session queued: {label_disp} [queue={clean_queue} #{pos_1based} slot={requested_slot}{after_tag}]"
        );
        drop(out_w);
        drop(err_w);
        let _ = ctl_w.write_all(&StatusFrame::ok(0).encode());
        drop(ctl_w);

        broadcast_watch(
            &cfg.ipc_dir,
            &format!("QUEUE  {target_label} [{label_disp} q={clean_queue} #{pos_1based} s={requested_slot}{after_tag}] $ {cmd_preview}"),
        );

        dispatch_queues(cfg, state, shutdown_flag);
        return;
    }

    // --- Path B: Unqueued `--after` ---
    if let Some(dep) = dep_entry {
        let initial_status = {
            let (fin, code) = dep
                .lock()
                .map(|g| (g.finished, g.exit_code.unwrap_or(1)))
                .unwrap_or((false, 0));
            if fin && code != 0 && dep_fail_policy == DepFailPolicy::Hold {
                format!("held({clean_after})")
            } else {
                "queued".to_string()
            }
        };
        let entry = Arc::new(Mutex::new(DetachedSessionEntry {
            job_id: job_id.to_string(),
            name: clean_name.clone(),
            queue: String::new(),
            requested_slot: 0,
            assigned_slot: None,
            after_name: clean_after.clone(),
            dep: Some(dep),
            on_dep_fail: dep_fail_policy,
            launch: None,
            service,
            target: target_label.clone(),
            pid: 0,
            pgid: 0,
            argv: argv.to_vec(),
            started_at,
            finished_at: None,
            finished: false,
            exit_code: None,
            status_label: initial_status,
            cancel_flag: Arc::clone(&cancel_flag),
            ring: VecDeque::with_capacity(16 * 1024),
            viewers: Vec::new(),
        }));

        let mut rebound = 0usize;
        if let Ok(mut st) = state.lock() {
            st.detached.insert(job_id.to_string(), Arc::clone(&entry));
            st.detached_order.push_back(job_id.to_string());
            rebound = st.rebind_held_dependents(&clean_name, &entry);
            st.prune_finished_detached();
            st.notify_change();
        }
        if rebound > 0 {
            dispatch_queues(cfg, state, shutdown_flag);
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
                let cur_dep = entry.lock().ok().and_then(|g| g.dep.clone());
                let dep_status = cur_dep
                    .and_then(|d| {
                        d.lock().ok().map(|g| {
                            (
                                g.finished,
                                g.exit_code.unwrap_or(1),
                                !g.finished && g.status_label.starts_with("held("),
                            )
                        })
                    })
                    .unwrap_or((true, 0, false));
                if !dep_status.0 {
                    if let Ok(mut g) = entry.lock() {
                        let desired = if dep_status.2 {
                            format!("held(after={})", g.after_name)
                        } else {
                            "queued".to_string()
                        };
                        if g.status_label != desired {
                            g.status_label = desired;
                            notify_state_change(&notifier);
                        }
                    }
                }
                if dep_status.0 {
                    if dep_status.1 == 0 {
                        break true;
                    }
                    if dep_fail_policy == DepFailPolicy::Hold {
                        if let Ok(mut g) = entry.lock() {
                            if !g.status_label.starts_with("held(") {
                                g.status_label = format!("held({})", g.after_name);
                                notify_state_change(&notifier);
                            }
                        }
                    } else {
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
                dispatch_queues(&bg_cfg, &bg_state, &bg_shutdown);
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
                        dispatch_queues(&bg_cfg, &bg_state, &bg_shutdown);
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
                None,
            );
        });
        return;
    }

    // --- Path C: Immediate unqueued detached execution ---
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
        queue: String::new(),
        requested_slot: 0,
        assigned_slot: None,
        after_name: String::new(),
        dep: None,
        on_dep_fail: DepFailPolicy::Cancel,
        launch: None,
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

    let mut rebound = 0usize;
    if let Ok(mut st) = state.lock() {
        st.detached.insert(job_id.to_string(), Arc::clone(&entry));
        st.detached_order.push_back(job_id.to_string());
        rebound = st.rebind_held_dependents(&clean_name, &entry);
        st.prune_finished_detached();
        st.notify_change();
    }
    if rebound > 0 {
        dispatch_queues(cfg, state, shutdown_flag);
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
            None,
        );
    });
}

fn reject_request(out_w: &mut File, err_w: &mut File, ctl_w: &mut File, code: i32, msg: &str) {
    let _ = writeln!(err_w, "saphan: {msg}");
    let _ = out_w.flush();
    let _ = err_w.flush();
    let tag = if code == 126 || code == 2 {
        StatusTag::Rejected
    } else {
        StatusTag::Failed
    };
    let _ = ctl_w.write_all(
        &StatusFrame {
            exit_code: code,
            tag,
            message: msg.to_string(),
        }
        .encode(),
    );
}

fn has_dependency_cycle(new_name: &str, dep: &Arc<Mutex<DetachedSessionEntry>>) -> bool {
    let mut visited = BTreeSet::new();
    visited.insert(new_name.to_string());
    let mut cur = Some(Arc::clone(dep));
    while let Some(node) = cur {
        let (node_name, next_dep) = match node.lock() {
            Ok(g) => (g.name.clone(), g.dep.clone()),
            Err(_) => break,
        };
        if !node_name.is_empty() && !visited.insert(node_name) {
            return true;
        }
        cur = next_dep;
    }
    false
}

fn parse_queue_insert_pos(
    st: &SharedState,
    queue: &str,
    spec: &str,
    q_len: usize,
) -> Result<usize, String> {
    if spec.is_empty() {
        return Ok(q_len);
    }
    if let Some(sel) = spec.strip_prefix("before:") {
        let sel = sel.trim();
        if sel.is_empty() {
            return Err("invalid --insert 'before:' selector".to_string());
        }
        return st.find_pending_in_queue(queue, sel).ok_or_else(|| {
            format!("no pending job matching {sel:?} in queue {queue:?} for --insert before:{sel}")
        });
    }
    if let Some(sel) = spec.strip_prefix("after:") {
        let sel = sel.trim();
        if sel.is_empty() {
            return Err("invalid --insert 'after:' selector".to_string());
        }
        let idx = st.find_pending_in_queue(queue, sel).ok_or_else(|| {
            format!("no pending job matching {sel:?} in queue {queue:?} for --insert after:{sel}")
        })?;
        return Ok(idx + 1);
    }
    let pos_1based = spec.parse::<usize>().map_err(|_| {
        format!(
            "invalid --insert value {spec:?} (expected 1-based index, before:<sel>, or after:<sel>)"
        )
    })?;
    if pos_1based == 0 || pos_1based > q_len + 1 {
        return Err(format!(
            "--insert position {pos_1based} out of range for queue {queue:?} (valid: 1..={})",
            q_len + 1
        ));
    }
    Ok(pos_1based - 1)
}

fn dispatch_queues(
    cfg: &Arc<DaemonConfig>,
    state: &Arc<Mutex<SharedState>>,
    shutdown_flag: &Arc<AtomicBool>,
) {
    let pol = PolicyConfig::load_with_source(&cfg.policy_path, &cfg.home_dir)
        .map(|(p, _)| p)
        .unwrap_or_else(|_| PolicyConfig::default_config(&cfg.home_dir));

    struct DispatchedJob {
        queue: String,
        slot: u32,
        job_id: String,
        entry: Arc<Mutex<DetachedSessionEntry>>,
        launch: PendingLaunch,
    }

    let mut to_spawn: Vec<DispatchedJob> = Vec::new();
    let mut watch_events: Vec<String> = Vec::new();
    let mut notifier_opt = None;

    if let Ok(mut st) = state.lock() {
        notifier_opt = Some(Arc::clone(&st.notifier));
        let queue_names: Vec<String> = st.queues.keys().cloned().collect();

        // Pass 1: Fixed-point sweep for killed/cancelled/held pending jobs across ALL queues
        let mut changed = true;
        while changed {
            changed = false;
            for qname in &queue_names {
                let pending_ids: Vec<String> = st
                    .queues
                    .get(qname)
                    .map(|q| q.pending.iter().cloned().collect())
                    .unwrap_or_default();
                let mut remove_ids = Vec::new();

                for pid in pending_ids {
                    let Some(entry) = st.detached.get(&pid).cloned() else {
                        remove_ids.push(pid);
                        continue;
                    };
                    let mut should_remove = false;
                    let mut watch_line = None;

                    if let Ok(mut g) = entry.lock() {
                        if g.finished {
                            should_remove = true;
                        } else if shutdown_flag.load(Ordering::Relaxed)
                            || g.cancel_flag.load(Ordering::Relaxed)
                        {
                            g.mark_finished(137, "killed");
                            watch_line = Some(format!(
                                "KILL   {} [bg:{}] cancelled while queued in q={} $ {}",
                                g.target,
                                g.job_id,
                                qname,
                                g.argv.join(" ")
                            ));
                            should_remove = true;
                        } else if let Some(dep_arc) = g.dep.clone() {
                            let (dep_fin, dep_code, dep_held) = dep_arc
                                .lock()
                                .map(|d| {
                                    (
                                        d.finished,
                                        d.exit_code.unwrap_or(1),
                                        !d.finished && d.status_label.starts_with("held("),
                                    )
                                })
                                .unwrap_or((true, 1, false));
                            if dep_fin {
                                if dep_code == 0 {
                                    g.dep = None;
                                    if g.status_label != "queued" {
                                        g.status_label = "queued".to_string();
                                        changed = true;
                                    }
                                } else if g.on_dep_fail == DepFailPolicy::Hold {
                                    let held_lbl = format!("held({})", g.after_name);
                                    if g.status_label != held_lbl {
                                        g.status_label = held_lbl;
                                        changed = true;
                                    }
                                } else {
                                    let dep_ref = g.after_name.clone();
                                    g.mark_finished(125, "cancelled");
                                    watch_line = Some(format!(
                                        "EXIT   {} [bg:{}] cancelled (after={} exit={}) $ {}",
                                        g.target,
                                        g.job_id,
                                        dep_ref,
                                        dep_code,
                                        g.argv.join(" ")
                                    ));
                                    should_remove = true;
                                }
                            } else {
                                let wait_lbl = if dep_held {
                                    format!("held(after={})", g.after_name)
                                } else {
                                    format!("queued(after={})", g.after_name)
                                };
                                if g.status_label != wait_lbl {
                                    g.status_label = wait_lbl;
                                    changed = true;
                                }
                            }
                        }
                    }

                    if let Some(line) = watch_line {
                        watch_events.push(line);
                    }
                    if should_remove {
                        remove_ids.push(pid);
                        changed = true;
                    }
                }

                if !remove_ids.is_empty() {
                    if let Some(q) = st.queues.get_mut(qname) {
                        q.pending.retain(|id| !remove_ids.contains(id));
                    }
                }
            }
        }

        // Pass 2: Slot-centric exact-match first, then work-steal smallest (requested_slot, pending_idx)
        let st_ref = &mut *st;
        let detached_ref = &st_ref.detached;
        for qname in &queue_names {
            let cap = st_ref
                .runtime_queues
                .get(qname)
                .copied()
                .unwrap_or_else(|| pol.queue_slots(qname));
            let Some(q) = st_ref.queues.get_mut(qname) else {
                continue;
            };
            if q.paused {
                continue;
            }

            loop {
                if q.running.len() >= cap as usize {
                    break;
                }
                let free_slots: Vec<u32> =
                    (0..cap).filter(|s| !q.running.contains_key(s)).collect();
                if free_slots.is_empty() {
                    break;
                }

                // Exact match across free slots in ascending slot order
                let mut picked: Option<(u32, usize)> = None;
                'exact: for &s in &free_slots {
                    for (idx, jid) in q.pending.iter().enumerate() {
                        if let Some(entry) = detached_ref.get(jid) {
                            if let Ok(g) = entry.lock() {
                                if !g.finished
                                    && g.dep.is_none()
                                    && !g.status_label.starts_with("held(")
                                    && g.requested_slot == s
                                {
                                    picked = Some((s, idx));
                                    break 'exact;
                                }
                            }
                        }
                    }
                }

                // Work-steal smallest (requested_slot, pending_idx) into first free slot
                if picked.is_none() {
                    let s = free_slots[0];
                    let mut best: Option<((u32, usize), usize)> = None;
                    for (idx, jid) in q.pending.iter().enumerate() {
                        if let Some(entry) = detached_ref.get(jid) {
                            if let Ok(g) = entry.lock() {
                                if !g.finished
                                    && g.dep.is_none()
                                    && !g.status_label.starts_with("held(")
                                {
                                    let key = (g.requested_slot, idx);
                                    if best.is_none_or(|(bk, _)| key < bk) {
                                        best = Some((key, idx));
                                    }
                                }
                            }
                        }
                    }
                    if let Some((_, idx)) = best {
                        picked = Some((s, idx));
                    }
                }

                let Some((assigned_s, pending_idx)) = picked else {
                    break;
                };

                let Some(jid) = q.pending.remove(pending_idx) else {
                    break;
                };
                let Some(entry) = detached_ref.get(&jid).cloned() else {
                    continue;
                };
                let launch_opt = entry.lock().ok().and_then(|mut g| {
                    g.assigned_slot = Some(assigned_s);
                    g.status_label = "running".to_string();
                    g.launch.take()
                });
                if let Some(launch) = launch_opt {
                    q.running.insert(assigned_s, jid.clone());
                    to_spawn.push(DispatchedJob {
                        queue: qname.clone(),
                        slot: assigned_s,
                        job_id: jid,
                        entry,
                        launch,
                    });
                }
            }
        }

        st.prune_finished_detached();
        st.notify_change();
    }

    for ev in watch_events {
        broadcast_watch(&cfg.ipc_dir, &ev);
    }

    let notifier = notifier_opt.unwrap_or_else(|| Arc::new((Mutex::new(0u64), Condvar::new())));
    for job in to_spawn {
        let bg_cfg = Arc::clone(cfg);
        let bg_state = Arc::clone(state);
        let bg_shutdown = Arc::clone(shutdown_flag);
        let bg_notifier = Arc::clone(&notifier);
        thread::spawn(move || {
            let cancel_flag = job
                .entry
                .lock()
                .map(|g| Arc::clone(&g.cancel_flag))
                .unwrap_or_else(|_| Arc::new(AtomicBool::new(false)));

            let mut child = match spawn_evaluated_command(
                &bg_cfg,
                &job.launch.decision,
                Stdio::piped(),
                Stdio::piped(),
            ) {
                Ok(c) => c,
                Err((code, msg)) => {
                    if let Ok(mut g) = job.entry.lock() {
                        g.push_output(format!("saphan: {msg}\n").as_bytes());
                        g.mark_finished(code, "failed");
                    }
                    if let Ok(mut st) = bg_state.lock() {
                        if let Some(q) = st.queues.get_mut(&job.queue) {
                            if q.running.get(&job.slot).is_some_and(|id| id == &job.job_id) {
                                q.running.remove(&job.slot);
                            }
                        }
                        st.prune_finished_detached();
                    }
                    notify_state_change(&bg_notifier);
                    broadcast_watch(
                        &bg_cfg.ipc_dir,
                        &format!(
                            "EXIT   {} [bg:{}] failed code={code} $ {}",
                            job.launch.target_label, job.job_id, job.launch.cmd_preview
                        ),
                    );
                    dispatch_queues(&bg_cfg, &bg_state, &bg_shutdown);
                    return;
                }
            };

            let pid = child.id();
            let pgid = pid as i32;
            let run_started = Instant::now();
            if let Ok(mut g) = job.entry.lock() {
                g.pid = pid;
                g.pgid = pgid;
                g.started_at = run_started;
                g.status_label = "running".to_string();
            }
            notify_state_change(&bg_notifier);
            if let Some(child_out) = child.stdout.take() {
                let entry_out = Arc::clone(&job.entry);
                thread::spawn(move || pump_pipe_to_session(child_out, entry_out));
            }
            if let Some(child_err) = child.stderr.take() {
                let entry_err = Arc::clone(&job.entry);
                thread::spawn(move || pump_pipe_to_session(child_err, entry_err));
            }
            broadcast_watch(
                &bg_cfg.ipc_dir,
                &format!(
                    "DETACH {} [{} q={}[s{}] pid={pid}] $ {}",
                    job.launch.target_label,
                    job.launch.label_disp,
                    job.queue,
                    job.slot,
                    job.launch.cmd_preview
                ),
            );
            supervise_detached_child(
                bg_cfg,
                bg_state,
                bg_shutdown,
                job.entry,
                bg_notifier,
                cancel_flag,
                child,
                pgid,
                run_started,
                job.launch.decision.detached_timeout,
                job.launch.target_label,
                job.job_id,
                job.launch.cmd_preview,
                Some((job.queue, job.slot)),
            );
        });
    }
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
    queue_slot: Option<(String, u32)>,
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
    if let Ok(mut st) = bg_state.lock() {
        if let Some((ref qname, slot)) = queue_slot {
            if let Some(q) = st.queues.get_mut(qname) {
                if q.running.get(&slot).is_some_and(|id| id == &bg_id) {
                    q.running.remove(&slot);
                }
            }
        }
        st.prune_finished_detached();
    }
    notify_state_change(&notifier);
    broadcast_watch(
        &bg_cfg.ipc_dir,
        &format!("EXIT   {target_label} [bg:{bg_id}] {label} code={code} $ {cmd_preview}"),
    );
    dispatch_queues(&bg_cfg, &bg_state, &bg_shutdown);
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum JobRowKind {
    Running,
    Queued,
    Held,
    ExitedOk,
    Failed,
}

fn normalize_one_line_cmd(argv: &[String]) -> String {
    let joined = argv.join(" ");
    let mut out = String::with_capacity(joined.len());
    let mut prev_space = false;
    for ch in joined.chars() {
        if ch.is_whitespace() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars == 1 {
        return "…".to_string();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

fn wrap_ansi(s: &str, code: &str, color: bool) -> String {
    if color && !code.is_empty() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn format_jobs_table(st: &SharedState, all: bool, width: u16, color: bool) -> String {
    use std::fmt::Write as _;

    struct Row {
        id: String,
        name: String,
        mode: String,
        pid: String,
        target: String,
        state: String,
        elapsed: String,
        cmd: String,
        kind: JobRowKind,
    }

    let mut rows: Vec<Row> = Vec::new();
    for j in st.fg_jobs.values() {
        rows.push(Row {
            id: j.job_id.clone(),
            name: "-".to_string(),
            mode: "fg".to_string(),
            pid: j.pid.to_string(),
            target: j.target.clone(),
            state: "running".to_string(),
            elapsed: format_duration_human(j.started_at.elapsed().as_secs()),
            cmd: normalize_one_line_cmd(&j.argv),
            kind: JobRowKind::Running,
        });
    }

    let mut done_ok = 0usize;
    let mut done_fail = 0usize;
    for id in &st.detached_order {
        let Some(entry) = st.detached.get(id) else {
            continue;
        };
        let Ok(g) = entry.lock() else {
            continue;
        };
        if g.finished {
            if g.exit_code == Some(0) {
                done_ok += 1;
            } else {
                done_fail += 1;
            }
            if !all {
                continue;
            }
        }
        let name_disp = if g.name.is_empty() {
            "-".to_string()
        } else {
            g.name.clone()
        };
        let mode_disp = if g.service {
            "service".to_string()
        } else if !g.queue.is_empty() {
            if let Some(s_idx) = g.assigned_slot {
                format!("q:{}[s{s_idx}]", g.queue)
            } else if let Some(pos) = st.queue_position_of(&g.queue, &g.job_id) {
                format!("q:{}#{}[s{}]", g.queue, pos + 1, g.requested_slot)
            } else {
                format!("q:{}[s{}]", g.queue, g.requested_slot)
            }
        } else {
            "detach".to_string()
        };
        let pid_disp = if g.pid == 0 {
            "-".to_string()
        } else {
            g.pid.to_string()
        };
        let state_disp = match g.exit_code {
            Some(c) if g.finished => format!("{}({c})", g.status_label),
            _ => g.status_label.clone(),
        };
        let kind = if !g.finished {
            if g.status_label == "running" {
                JobRowKind::Running
            } else if g.status_label.starts_with("held(") {
                JobRowKind::Held
            } else {
                JobRowKind::Queued
            }
        } else if g.exit_code == Some(0) {
            JobRowKind::ExitedOk
        } else {
            JobRowKind::Failed
        };
        let elapsed_disp = if g.finished && g.pid == 0 {
            "-".to_string()
        } else {
            let elapsed_secs = g
                .finished_at
                .unwrap_or_else(Instant::now)
                .saturating_duration_since(g.started_at)
                .as_secs();
            format_duration_human(elapsed_secs)
        };
        rows.push(Row {
            id: g.job_id.clone(),
            name: name_disp,
            mode: mode_disp,
            pid: pid_disp,
            target: g.target.clone(),
            state: state_disp,
            elapsed: elapsed_disp,
            cmd: normalize_one_line_cmd(&g.argv),
            kind,
        });
    }

    let done_total = done_ok + done_fail;
    let running = st.non_service_actually_running_count();
    let services = st.service_running_count();
    let held = st.held_count();
    let queued = st.non_service_queued_count();
    let progressing = st.non_service_progressing_count();
    let paused_queues: Vec<String> = st
        .queues
        .iter()
        .filter(|(_, q)| q.paused)
        .map(|(n, _)| n.clone())
        .collect();

    let mut out = String::with_capacity(512);
    if rows.is_empty() && done_total == 0 && paused_queues.is_empty() {
        let _ = writeln!(out, "No active or retained saphan jobs.");
        return out;
    }

    if rows.is_empty() {
        if done_total > 0 {
            let detail = if done_fail > 0 {
                format!("{done_total} finished: {done_ok} ok, {done_fail} non-zero")
            } else {
                format!("{done_total} finished")
            };
            let msg = format!("No active saphan jobs ({detail} — run 'saphan --ps -a' to view).");
            let _ = writeln!(out, "{}", wrap_ansi(&msg, "2", color));
        } else {
            let _ = writeln!(out, "{}", wrap_ansi("No active saphan jobs.", "2", color));
        }
    } else {
        let w_id = rows
            .iter()
            .map(|r| r.id.chars().count())
            .max()
            .unwrap_or(6)
            .max("JOB ID".len());
        let w_name = rows
            .iter()
            .map(|r| r.name.chars().count())
            .max()
            .unwrap_or(4)
            .max("NAME".len());
        let w_mode = rows
            .iter()
            .map(|r| r.mode.chars().count())
            .max()
            .unwrap_or(4)
            .max("MODE".len());
        let w_pid = rows
            .iter()
            .map(|r| r.pid.chars().count())
            .max()
            .unwrap_or(3)
            .max("PID".len());
        let w_target = rows
            .iter()
            .map(|r| r.target.chars().count())
            .max()
            .unwrap_or(6)
            .max("TARGET".len());
        let w_state = rows
            .iter()
            .map(|r| r.state.chars().count())
            .max()
            .unwrap_or(5)
            .max("STATE".len());
        let w_elapsed = rows
            .iter()
            .map(|r| r.elapsed.chars().count())
            .max()
            .unwrap_or(7)
            .max("ELAPSED".len());

        let prefix_cols = w_id
            + 2
            + w_name
            + 2
            + w_mode
            + 2
            + w_pid
            + 2
            + w_target
            + 2
            + w_state
            + 2
            + w_elapsed
            + 2;
        let max_cmd_opt = if width > 0 {
            Some((width as usize).saturating_sub(prefix_cols))
        } else {
            None
        };

        let hdr_cmd = match max_cmd_opt {
            Some(mc) => truncate_chars("COMMAND", mc),
            None => "COMMAND".to_string(),
        };
        let header = format!(
            "{:<w_id$}  {:<w_name$}  {:<w_mode$}  {:<w_pid$}  {:<w_target$}  {:<w_state$}  {:<w_elapsed$}  {}",
            "JOB ID", "NAME", "MODE", "PID", "TARGET", "STATE", "ELAPSED", hdr_cmd
        );
        let _ = writeln!(out, "{}", wrap_ansi(header.trim_end(), "2", color));

        for r in &rows {
            let cmd_disp = match max_cmd_opt {
                Some(mc) => truncate_chars(&r.cmd, mc),
                None => r.cmd.clone(),
            };
            let p_id = format!("{:<w_id$}", r.id);
            let p_name = format!("{:<w_name$}", r.name);
            let p_mode = format!("{:<w_mode$}", r.mode);
            let p_pid = format!("{:<w_pid$}", r.pid);
            let p_target = format!("{:<w_target$}", r.target);
            let p_state = format!("{:<w_state$}", r.state);
            let p_elapsed = format!("{:<w_elapsed$}", r.elapsed);

            if !color {
                let line = format!(
                    "{p_id}  {p_name}  {p_mode}  {p_pid}  {p_target}  {p_state}  {p_elapsed}  {cmd_disp}"
                );
                let _ = writeln!(out, "{}", line.trim_end());
            } else if r.kind == JobRowKind::ExitedOk {
                let line = format!(
                    "{p_id}  {p_name}  {p_mode}  {p_pid}  {p_target}  {p_state}  {p_elapsed}  {cmd_disp}"
                );
                let _ = writeln!(out, "{}", wrap_ansi(line.trim_end(), "2", true));
            } else {
                let c_id = wrap_ansi(&p_id, "2", true);
                let c_name = if matches!(
                    r.kind,
                    JobRowKind::Running | JobRowKind::Queued | JobRowKind::Held
                ) && r.name != "-"
                {
                    wrap_ansi(&p_name, "1", true)
                } else {
                    p_name
                };
                let c_mode = if r.mode.starts_with("q:") {
                    wrap_ansi(&p_mode, "36", true)
                } else if r.mode == "service" {
                    wrap_ansi(&p_mode, "35", true)
                } else {
                    wrap_ansi(&p_mode, "2", true)
                };
                let c_pid = wrap_ansi(&p_pid, "2", true);
                let c_target = wrap_ansi(&p_target, "2", true);
                let state_code = match r.kind {
                    JobRowKind::Running => "1;32",
                    JobRowKind::Queued => "36",
                    JobRowKind::Held => "1;33",
                    JobRowKind::ExitedOk => "2",
                    JobRowKind::Failed => "1;31",
                };
                let c_state = wrap_ansi(&p_state, state_code, true);
                let c_cmd = if r.kind == JobRowKind::Failed {
                    wrap_ansi(&cmd_disp, "2", true)
                } else {
                    cmd_disp
                };
                let _ = writeln!(
                    out,
                    "{c_id}  {c_name}  {c_mode}  {c_pid}  {c_target}  {c_state}  {p_elapsed}  {c_cmd}"
                );
            }
        }
    }

    let paused_suffix = if paused_queues.is_empty() {
        String::new()
    } else {
        format!("  PAUSED: {}", paused_queues.join(","))
    };
    let done_suffix = if !all && done_total > 0 {
        if done_fail > 0 {
            format!("  DONE: {done_total} ({done_fail} failed; -a)")
        } else {
            format!("  DONE: {done_total} (-a)")
        }
    } else {
        String::new()
    };
    let summary = if held > 0 || queued > 0 || !paused_queues.is_empty() {
        format!(
            "RUNNING: {running}  QUEUED: {queued}  HELD: {held}  SERVICES: {services}{done_suffix}  IDLE: {}{paused_suffix}",
            progressing == 0
        )
    } else {
        format!(
            "RUNNING: {running}  SERVICES: {services}{done_suffix}  IDLE: {}",
            progressing == 0
        )
    };
    let _ = writeln!(out, "{}", wrap_ansi(&summary, "2", color));
    out
}

fn handle_jobs_table(
    state: &Arc<Mutex<SharedState>>,
    all: bool,
    width: u16,
    color: bool,
    mut out_w: File,
    err_w: File,
    mut ctl_w: File,
) {
    if let Ok(st) = state.lock() {
        let rendered = format_jobs_table(&st, all, width, color);
        let _ = out_w.write_all(rendered.as_bytes());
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
                    .map(|st| {
                        (
                            st.non_service_progressing_count(),
                            st.service_running_count(),
                        )
                    })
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
            let running = st.non_service_progressing_count();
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
                .map(|st| {
                    (
                        st.non_service_progressing_count(),
                        st.service_running_count(),
                    )
                })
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

#[allow(clippy::too_many_arguments)]
fn handle_queue_create(
    cfg: &Arc<DaemonConfig>,
    state: &Arc<Mutex<SharedState>>,
    shutdown_flag: &Arc<AtomicBool>,
    name: &str,
    slots: u32,
    mut out_w: File,
    mut err_w: File,
    mut ctl_w: File,
) {
    let clean = name.trim().to_string();
    if clean.is_empty()
        || clean.starts_with('-')
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        reject_request(
            &mut out_w,
            &mut err_w,
            &mut ctl_w,
            2,
            &format!("invalid queue name {name:?} (use [a-zA-Z0-9._-])"),
        );
        return;
    }
    if slots == 0 {
        reject_request(
            &mut out_w,
            &mut err_w,
            &mut ctl_w,
            2,
            "queue slots must be >= 1",
        );
        return;
    }
    let existed = if let Ok(mut st) = state.lock() {
        let prev = st.runtime_queues.insert(clean.clone(), slots).is_some();
        st.queues.entry(clean.clone()).or_default();
        st.notify_change();
        prev
    } else {
        false
    };
    let verb = if existed { "updated" } else { "created" };
    let _ = writeln!(out_w, "queue {verb}: {clean} [slots={slots}]");
    drop(out_w);
    drop(err_w);
    let _ = ctl_w.write_all(&StatusFrame::ok(0).encode());
    drop(ctl_w);
    broadcast_watch(&cfg.ipc_dir, &format!("QCREATE {clean} slots={slots}"));
    dispatch_queues(cfg, state, shutdown_flag);
}

fn handle_queue_destroy(
    cfg: &Arc<DaemonConfig>,
    state: &Arc<Mutex<SharedState>>,
    shutdown_flag: &Arc<AtomicBool>,
    name: &str,
    mut out_w: File,
    mut err_w: File,
    mut ctl_w: File,
) {
    let clean = name.trim().to_string();
    if clean.is_empty() {
        reject_request(
            &mut out_w,
            &mut err_w,
            &mut ctl_w,
            2,
            "usage: saphan queue destroy <name>",
        );
        return;
    }
    if clean == "default" {
        reject_request(
            &mut out_w,
            &mut err_w,
            &mut ctl_w,
            126,
            "cannot destroy built-in 'default' queue (use 'saphan --kill all' or resize with 'saphan queue create default --slots N')",
        );
        return;
    }
    let in_policy = PolicyConfig::load_with_source(&cfg.policy_path, &cfg.home_dir)
        .map(|(p, _)| p.queues.contains_key(&clean))
        .unwrap_or(false);

    let mut wait_targets: Vec<Arc<Mutex<DetachedSessionEntry>>> = Vec::new();
    let mut notifier_opt = None;
    let (found, killed_count) = if let Ok(mut st) = state.lock() {
        notifier_opt = Some(Arc::clone(&st.notifier));
        let had_rt = st.runtime_queues.remove(&clean).is_some();
        let q_opt = st.queues.remove(&clean);
        let had_q = q_opt.is_some();
        let mut killed = 0usize;
        if let Some(q) = q_opt {
            for pid in q.pending {
                if let Some(entry) = st.detached.get(&pid) {
                    if let Ok(mut g) = entry.lock() {
                        if !g.finished {
                            g.cancel_flag.store(true, Ordering::Relaxed);
                            g.mark_finished(137, "killed");
                            killed += 1;
                        }
                    }
                }
            }
            for (_slot, rid) in q.running {
                if let Some(entry) = st.detached.get(&rid) {
                    if let Ok(g) = entry.lock() {
                        if !g.finished {
                            g.cancel_flag.store(true, Ordering::Relaxed);
                            if g.pgid > 0 {
                                unsafe {
                                    libc::kill(-g.pgid, libc::SIGTERM);
                                }
                            }
                            wait_targets.push(Arc::clone(entry));
                            killed += 1;
                        }
                    }
                }
            }
        }
        st.prune_finished_detached();
        st.notify_change();
        (had_rt || had_q || in_policy, killed)
    } else {
        (false, 0)
    };

    if !found {
        reject_request(
            &mut out_w,
            &mut err_w,
            &mut ctl_w,
            126,
            &format!("unknown queue {clean:?}"),
        );
        return;
    }
    dispatch_queues(cfg, state, shutdown_flag);
    if let Some(notifier) = notifier_opt {
        wait_entries_finished(&notifier, &wait_targets);
    }
    dispatch_queues(cfg, state, shutdown_flag);

    let _ = writeln!(out_w, "queue destroyed: {clean} [killed={killed_count}]");
    if in_policy {
        let _ = writeln!(
            out_w,
            "note: [queues.{clean}] is still declared in {}; remove it there to delete permanently",
            cfg.policy_path.display()
        );
    }
    drop(out_w);
    drop(err_w);
    let _ = ctl_w.write_all(&StatusFrame::ok(0).encode());
    drop(ctl_w);
    broadcast_watch(
        &cfg.ipc_dir,
        &format!("QDESTROY {clean} killed={killed_count}"),
    );
}

#[allow(clippy::too_many_arguments)]
fn handle_queue_pause(
    cfg: &Arc<DaemonConfig>,
    state: &Arc<Mutex<SharedState>>,
    shutdown_flag: &Arc<AtomicBool>,
    name: &str,
    paused: bool,
    mut out_w: File,
    mut err_w: File,
    mut ctl_w: File,
) {
    let clean = name.trim().to_string();
    if clean.is_empty() {
        let sub = if paused { "pause" } else { "resume" };
        reject_request(
            &mut out_w,
            &mut err_w,
            &mut ctl_w,
            2,
            &format!("usage: saphan queue {sub} <name>"),
        );
        return;
    }
    let in_policy = clean == "default"
        || PolicyConfig::load_with_source(&cfg.policy_path, &cfg.home_dir)
            .map(|(p, _)| p.queues.contains_key(&clean))
            .unwrap_or(false);

    let ok = if let Ok(mut st) = state.lock() {
        let exists =
            in_policy || st.runtime_queues.contains_key(&clean) || st.queues.contains_key(&clean);
        if exists {
            let q = st.queues.entry(clean.clone()).or_default();
            q.paused = paused;
            st.notify_change();
        }
        exists
    } else {
        false
    };

    if !ok {
        reject_request(
            &mut out_w,
            &mut err_w,
            &mut ctl_w,
            126,
            &format!("unknown queue {clean:?}"),
        );
        return;
    }

    let state_word = if paused { "paused" } else { "resumed" };
    let ev_word = if paused { "QPAUSE" } else { "QRESUME" };
    let _ = writeln!(out_w, "queue {state_word}: {clean}");
    drop(out_w);
    drop(err_w);
    let _ = ctl_w.write_all(&StatusFrame::ok(0).encode());
    drop(ctl_w);
    broadcast_watch(&cfg.ipc_dir, &format!("{ev_word} {clean}"));
    if !paused {
        dispatch_queues(cfg, state, shutdown_flag);
    }
}

fn handle_queue_list(
    cfg: &Arc<DaemonConfig>,
    state: &Arc<Mutex<SharedState>>,
    mut out_w: File,
    err_w: File,
    mut ctl_w: File,
) {
    let pol = PolicyConfig::load_with_source(&cfg.policy_path, &cfg.home_dir)
        .map(|(p, _)| p)
        .unwrap_or_else(|_| PolicyConfig::default_config(&cfg.home_dir));

    if let Ok(st) = state.lock() {
        let mut names: BTreeSet<String> = BTreeSet::new();
        names.insert("default".to_string());
        for k in pol.queues.keys() {
            names.insert(k.clone());
        }
        for k in st.runtime_queues.keys() {
            names.insert(k.clone());
        }
        for k in st.queues.keys() {
            names.insert(k.clone());
        }

        let _ = writeln!(
            out_w,
            "{:<16} {:<6} {:<8} {:<8} {:<8} {:<6} SOURCE",
            "QUEUE", "SLOTS", "STATE", "RUNNING", "QUEUED", "HELD"
        );
        for qname in names {
            let in_cfg = pol.queues.contains_key(&qname);
            let in_rt = st.runtime_queues.contains_key(&qname);
            let slots = st
                .runtime_queues
                .get(&qname)
                .copied()
                .unwrap_or_else(|| pol.queue_slots(&qname));
            let source = match (qname == "default", in_cfg, in_rt) {
                (true, false, false) => "builtin",
                (true, true, false) => "builtin+config",
                (true, false, true) => "builtin+runtime",
                (true, true, true) => "builtin+runtime",
                (false, true, true) => "config+runtime",
                (false, true, false) => "config",
                (false, false, true) => "runtime",
                (false, false, false) => "active",
            };
            let (paused, running, queued, held) = match st.queues.get(&qname) {
                Some(q) => {
                    let mut h = 0usize;
                    for pid in &q.pending {
                        if let Some(e) = st.detached.get(pid) {
                            if e.lock()
                                .map(|g| !g.finished && g.status_label.starts_with("held("))
                                .unwrap_or(false)
                            {
                                h += 1;
                            }
                        }
                    }
                    (
                        q.paused,
                        q.running.len(),
                        q.pending.len().saturating_sub(h),
                        h,
                    )
                }
                None => (false, 0, 0, 0),
            };
            let qstate = if paused { "paused" } else { "active" };
            let _ = writeln!(
                out_w,
                "{:<16} {:<6} {:<8} {:<8} {:<8} {:<6} {source}",
                qname, slots, qstate, running, queued, held
            );
        }
    }
    drop(out_w);
    drop(err_w);
    let _ = ctl_w.write_all(&StatusFrame::ok(0).encode());
}

fn wait_entries_finished(
    notifier: &Arc<(Mutex<u64>, Condvar)>,
    targets: &[Arc<Mutex<DetachedSessionEntry>>],
) {
    if targets.is_empty() {
        return;
    }
    let deadline = Instant::now() + KILL_GRACE_PERIOD + Duration::from_millis(500);
    let mut seen_seq = notifier.0.lock().map(|g| *g).unwrap_or(0);
    loop {
        let all_done = targets
            .iter()
            .all(|e| e.lock().map(|g| g.finished).unwrap_or(true));
        if all_done || Instant::now() >= deadline {
            break;
        }
        let rem = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(50));
        if let Ok(guard) = notifier.0.lock() {
            if *guard == seen_seq {
                let (g, _) = notifier
                    .1
                    .wait_timeout(guard, rem)
                    .unwrap_or_else(|e| e.into_inner());
                seen_seq = *g;
            } else {
                seen_seq = *guard;
            }
        }
    }
}

fn handle_kill(
    cfg: &Arc<DaemonConfig>,
    state: &Arc<Mutex<SharedState>>,
    shutdown_flag: &Arc<AtomicBool>,
    selector: &str,
    mut out_w: File,
    mut err_w: File,
    mut ctl_w: File,
) {
    let sel = selector.trim();
    let mut killed = Vec::new();
    let mut wait_targets: Vec<Arc<Mutex<DetachedSessionEntry>>> = Vec::new();
    let mut notifier_opt = None;
    if let Ok(st) = state.lock() {
        notifier_opt = Some(Arc::clone(&st.notifier));
        let has_exact_active = sel != "all"
            && (st.fg_jobs.contains_key(sel)
                || st.detached.values().any(|e| {
                    e.lock()
                        .map(|g| {
                            !g.finished
                                && (g.job_id == sel || (!g.name.is_empty() && g.name == sel))
                        })
                        .unwrap_or(false)
                }));
        for (id, fg) in &st.fg_jobs {
            let matched = sel == "all" || id == sel || (!has_exact_active && id.starts_with(sel));
            if matched {
                fg.cancel_flag.store(true, Ordering::Relaxed);
                if fg.pgid > 0 {
                    unsafe {
                        libc::kill(-fg.pgid, libc::SIGTERM);
                    }
                }
                wait_targets.push(Arc::clone(&fg.log_entry));
                killed.push(format!("fg:{id}"));
            }
        }
        for (id, entry) in &st.detached {
            if let Ok(g) = entry.lock() {
                let matched = !g.finished
                    && (sel == "all"
                        || id == sel
                        || (!g.name.is_empty() && g.name == sel)
                        || (!has_exact_active && id.starts_with(sel)));
                if matched {
                    g.cancel_flag.store(true, Ordering::Relaxed);
                    if g.pgid > 0 {
                        unsafe {
                            libc::kill(-g.pgid, libc::SIGTERM);
                        }
                    }
                    wait_targets.push(Arc::clone(entry));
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

    dispatch_queues(cfg, state, shutdown_flag);
    if let Some(notifier) = notifier_opt {
        wait_entries_finished(&notifier, &wait_targets);
    }
    dispatch_queues(cfg, state, shutdown_flag);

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
            if fg.pgid > 0 {
                unsafe {
                    libc::kill(-fg.pgid, libc::SIGTERM);
                }
            }
        }
        for entry in st.detached.values() {
            if let Ok(mut g) = entry.lock() {
                if !g.finished {
                    g.cancel_flag.store(true, Ordering::Relaxed);
                    if g.pgid > 0 {
                        unsafe {
                            libc::kill(-g.pgid, libc::SIGTERM);
                        }
                    } else {
                        g.mark_finished(137, "killed");
                    }
                }
            }
        }
        st.notify_change();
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
                on_dep_fail: String::new(),
                queue: String::new(),
                slot: 0,
                insert: String::new(),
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
                on_dep_fail: String::new(),
                queue: String::new(),
                slot: 0,
                insert: String::new(),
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
                &RequestFrame::Jobs {
                    all: false,
                    width: 0,
                    color: false,
                },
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
                on_dep_fail: String::new(),
                queue: String::new(),
                slot: 0,
                insert: String::new(),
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
                on_dep_fail: String::new(),
                queue: String::new(),
                slot: 0,
                insert: String::new(),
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
                on_dep_fail: String::new(),
                queue: String::new(),
                slot: 0,
                insert: String::new(),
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
    fn named_queue_work_steals_skips_after_inserts_and_handles_cancel_vs_hold() {
        let toml_cfg = r#"
allowed_dirs = ["~/Workspaces"]
[queues.cpu]
slots = 2
[hosts.local]
inherit_defaults = false
allow = [
  { cmd = "sh", timeout = "15s" },
]
"#;
        let td = TestDaemon::start(toml_cfg, |_| {});

        let submit =
            |name: &str, after: &str, on_dep_fail: &str, slot: u32, insert: &str, cmd: &str| {
                let mut out = Vec::new();
                let mut err = Vec::new();
                let st = execute_request(
                    &td.ipc_dir,
                    &RequestFrame::ExecDetach {
                        name: name.to_string(),
                        after: after.to_string(),
                        on_dep_fail: on_dep_fail.to_string(),
                        queue: "cpu".to_string(),
                        slot,
                        insert: insert.to_string(),
                        service: false,
                        target: String::new(),
                        cwd: td.ws_dir.display().to_string(),
                        timeout: String::new(),
                        env: Vec::new(),
                        argv: vec!["sh".to_string(), "-c".to_string(), cmd.to_string()],
                    },
                    None,
                    &mut out,
                    &mut err,
                )
                .expect("submit queued job");
                (
                    st,
                    String::from_utf8_lossy(&out).into_owned(),
                    String::from_utf8_lossy(&err).into_owned(),
                )
            };

        let log_file = td.ws_dir.join("order.log");
        let lf = log_file.display();

        // Fill slot 0 (a) and slot 1 (b_s1) while queuing c_after_a, d_normal, e_low(slot=1000)
        assert_eq!(
            submit("a", "", "", 0, "", &format!("echo a >> '{lf}'; sleep 0.25"))
                .0
                .exit_code,
            0
        );
        assert_eq!(
            submit("b", "", "", 1, "", &format!("echo b >> '{lf}'; sleep 0.08"))
                .0
                .exit_code,
            0
        );
        assert_eq!(
            submit("c", "a", "", 0, "", &format!("echo c >> '{lf}'"))
                .0
                .exit_code,
            0
        );
        assert_eq!(
            submit("d", "", "", 0, "", &format!("echo d >> '{lf}'; sleep 0.30"))
                .0
                .exit_code,
            0
        );
        assert_eq!(
            submit("e_low", "", "", 1000, "", &format!("echo e_low >> '{lf}'"))
                .0
                .exit_code,
            0
        );
        // Invalid --insert position must fail fast (exit 126)
        assert_eq!(
            submit("bad_ins", "", "", 0, "99", "echo x").0.exit_code,
            126
        );

        let mut w_out = Vec::new();
        let mut w_err = Vec::new();
        let w_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::Wait {
                selector: "all".to_string(),
                timeout: "10s".to_string(),
                tail_lines: 10,
            },
            None,
            &mut w_out,
            &mut w_err,
        )
        .expect("wait all 1");
        assert_eq!(w_st.exit_code, 0);

        let order: Vec<String> = fs::read_to_string(&log_file)
            .expect("order.log")
            .lines()
            .map(str::to_string)
            .collect();
        // d skipped over c (blocked on a) and ran before e_low (slot 1000)
        let pos_d = order.iter().position(|x| x == "d").expect("d ran");
        let pos_c = order.iter().position(|x| x == "c").expect("c ran");
        let pos_e = order.iter().position(|x| x == "e_low").expect("e_low ran");
        assert!(pos_d < pos_c, "expected d before c, got {order:?}");
        assert!(
            pos_c < pos_e,
            "expected c before e_low(1000), got {order:?}"
        );

        // Test cascade cancel vs hold+rebind
        assert_eq!(submit("up_cancel", "", "", 0, "", "sleep 5").0.exit_code, 0);
        assert_eq!(
            submit("down_cancel", "up_cancel", "cancel", 0, "", "echo never")
                .0
                .exit_code,
            0
        );
        assert_eq!(submit("up_hold", "", "", 0, "", "sleep 5").0.exit_code, 0);
        assert_eq!(
            submit("down_hold", "up_hold", "hold", 0, "", "echo REBOUND-OK")
                .0
                .exit_code,
            0
        );

        // Kill both upstream jobs
        for tgt in ["up_cancel", "up_hold"] {
            let mut ko = Vec::new();
            let mut ke = Vec::new();
            let _ = execute_request(
                &td.ipc_dir,
                &RequestFrame::Kill {
                    selector: tgt.to_string(),
                },
                None,
                &mut ko,
                &mut ke,
            );
        }

        // down_cancel must be cancelled(125) immediately
        let mut wc_out = Vec::new();
        let mut wc_err = Vec::new();
        let wc_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::Wait {
                selector: "down_cancel".to_string(),
                timeout: "3s".to_string(),
                tail_lines: 5,
            },
            None,
            &mut wc_out,
            &mut wc_err,
        )
        .expect("wait down_cancel");
        assert_eq!(wc_st.exit_code, 125);
        assert!(String::from_utf8_lossy(&wc_out).contains("STATE: cancelled"));

        // Immediately re-add up_hold with exit 0 (zero race after Kill) -> down_hold must rebind and run!
        assert_eq!(
            submit("up_hold", "", "", 0, "", "echo NEW-UP").0.exit_code,
            0
        );
        let mut wh_out = Vec::new();
        let mut wh_err = Vec::new();
        let wh_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::Wait {
                selector: "down_hold".to_string(),
                timeout: "5s".to_string(),
                tail_lines: 10,
            },
            None,
            &mut wh_out,
            &mut wh_err,
        )
        .expect("wait down_hold");
        assert_eq!(wh_st.exit_code, 0);
        assert!(String::from_utf8_lossy(&wh_out).contains("REBOUND-OK"));
    }

    #[test]
    fn default_queue_create_pause_resume_and_destroy_work_end_to_end() {
        let toml_cfg = r#"
allowed_dirs = ["~/Workspaces"]
[hosts.local]
inherit_defaults = false
allow = [
  { cmd = "sh", timeout = "15s" },
]
"#;
        let td = TestDaemon::start(toml_cfg, |_| {});

        let submit_q = |q: &str, name: &str, cmd: &str| {
            let mut out = Vec::new();
            let mut err = Vec::new();
            execute_request(
                &td.ipc_dir,
                &RequestFrame::ExecDetach {
                    name: name.to_string(),
                    after: String::new(),
                    on_dep_fail: String::new(),
                    queue: q.to_string(),
                    slot: 0,
                    insert: String::new(),
                    service: false,
                    target: String::new(),
                    cwd: td.ws_dir.display().to_string(),
                    timeout: String::new(),
                    env: Vec::new(),
                    argv: vec!["sh".to_string(), "-c".to_string(), cmd.to_string()],
                },
                None,
                &mut out,
                &mut err,
            )
            .expect("submit")
        };

        // Built-in 'default' works with zero config
        assert_eq!(submit_q("default", "def1", "echo DEF-OK").exit_code, 0);

        // Unknown queue must fail fast (exit 126)
        assert_eq!(submit_q("abcwork", "bad1", "echo nope").exit_code, 126);

        // --queue-create abcwork --slots 1
        let mut co = Vec::new();
        let mut ce = Vec::new();
        assert_eq!(
            execute_request(
                &td.ipc_dir,
                &RequestFrame::QueueCreate {
                    name: "abcwork".to_string(),
                    slots: 1,
                },
                None,
                &mut co,
                &mut ce,
            )
            .expect("queue create")
            .exit_code,
            0
        );

        // Pause abcwork -> new job stays queued and does not start
        let mut po = Vec::new();
        let mut pe = Vec::new();
        assert_eq!(
            execute_request(
                &td.ipc_dir,
                &RequestFrame::QueuePause {
                    name: "abcwork".to_string(),
                },
                None,
                &mut po,
                &mut pe,
            )
            .expect("queue pause")
            .exit_code,
            0
        );
        assert_eq!(submit_q("abcwork", "p1", "echo AFTER-RESUME").exit_code, 0);
        let mut j_out = Vec::new();
        let mut j_err = Vec::new();
        let _ = execute_request(
            &td.ipc_dir,
            &RequestFrame::Jobs {
                all: false,
                width: 0,
                color: false,
            },
            None,
            &mut j_out,
            &mut j_err,
        );
        let j_str = String::from_utf8_lossy(&j_out);
        assert!(j_str.contains("PAUSED: abcwork"), "got: {j_str}");
        assert!(j_str.contains("queued"), "got: {j_str}");

        let mut ql_out = Vec::new();
        let mut ql_err = Vec::new();
        assert_eq!(
            execute_request(
                &td.ipc_dir,
                &RequestFrame::QueueList,
                None,
                &mut ql_out,
                &mut ql_err,
            )
            .expect("queue list")
            .exit_code,
            0
        );
        let ql_str = String::from_utf8_lossy(&ql_out);
        assert!(ql_str.contains("default"), "got: {ql_str}");
        assert!(
            ql_str.contains("abcwork") && ql_str.contains("paused"),
            "got: {ql_str}"
        );

        // Resume abcwork -> p1 starts and exits 0
        let mut ro = Vec::new();
        let mut re = Vec::new();
        assert_eq!(
            execute_request(
                &td.ipc_dir,
                &RequestFrame::QueueResume {
                    name: "abcwork".to_string(),
                },
                None,
                &mut ro,
                &mut re,
            )
            .expect("queue resume")
            .exit_code,
            0
        );
        let mut wp_out = Vec::new();
        let mut wp_err = Vec::new();
        let wp_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::Wait {
                selector: "p1".to_string(),
                timeout: "5s".to_string(),
                tail_lines: 5,
            },
            None,
            &mut wp_out,
            &mut wp_err,
        )
        .expect("wait p1");
        assert_eq!(wp_st.exit_code, 0);
        assert!(String::from_utf8_lossy(&wp_out).contains("AFTER-RESUME"));

        // Enqueue 1 running + 2 pending jobs, then destroy abcwork -> kills all 3
        assert_eq!(submit_q("abcwork", "w1", "sleep 10").exit_code, 0);
        assert_eq!(submit_q("abcwork", "w2", "sleep 10").exit_code, 0);
        assert_eq!(submit_q("abcwork", "w3", "sleep 10").exit_code, 0);

        // Cannot destroy built-in 'default'
        let mut ddo = Vec::new();
        let mut dde = Vec::new();
        assert_eq!(
            execute_request(
                &td.ipc_dir,
                &RequestFrame::QueueDestroy {
                    name: "default".to_string(),
                },
                None,
                &mut ddo,
                &mut dde,
            )
            .expect("destroy default")
            .exit_code,
            126
        );

        let mut dao = Vec::new();
        let mut dae = Vec::new();
        let das = execute_request(
            &td.ipc_dir,
            &RequestFrame::QueueDestroy {
                name: "abcwork".to_string(),
            },
            None,
            &mut dao,
            &mut dae,
        )
        .expect("destroy abcwork");
        assert_eq!(das.exit_code, 0);
        assert!(String::from_utf8_lossy(&dao).contains("killed=3"));

        // Submitting to destroyed queue fails again (exit 126)
        assert_eq!(submit_q("abcwork", "w4", "echo nope").exit_code, 126);
    }

    #[test]
    fn kill_resubmit_latest_name_lookup_and_transitive_hold_and_paused_wait_all() {
        let toml_cfg = r#"
allowed_dirs = ["~/Workspaces"]
[hosts.local]
inherit_defaults = false
allow = [
  { cmd = "sh", timeout = "15s" },
]
"#;
        let td = TestDaemon::start(toml_cfg, |_| {});

        let submit = |name: &str, after: &str, on_dep_fail: &str, cmd: &str| {
            let mut out = Vec::new();
            let mut err = Vec::new();
            execute_request(
                &td.ipc_dir,
                &RequestFrame::ExecDetach {
                    name: name.to_string(),
                    after: after.to_string(),
                    on_dep_fail: on_dep_fail.to_string(),
                    queue: "default".to_string(),
                    slot: 0,
                    insert: String::new(),
                    service: false,
                    target: String::new(),
                    cwd: td.ws_dir.display().to_string(),
                    timeout: String::new(),
                    env: Vec::new(),
                    argv: vec!["sh".to_string(), "-c".to_string(), cmd.to_string()],
                },
                None,
                &mut out,
                &mut err,
            )
            .expect("submit")
        };

        // Transitive hold: a -> b (hold) -> c (cancel, waiting on b)
        assert_eq!(submit("a", "", "", "echo A-FAIL; exit 1").exit_code, 0);
        assert_eq!(submit("b", "a", "hold", "echo B-OK").exit_code, 0);
        assert_eq!(submit("c", "b", "cancel", "echo C-OK").exit_code, 0);

        // --wait all must NOT deadlock on b (held(a)) or c (held(after=b))!
        let mut wa_out = Vec::new();
        let mut wa_err = Vec::new();
        let wa_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::Wait {
                selector: "all".to_string(),
                timeout: "3s".to_string(),
                tail_lines: 0,
            },
            None,
            &mut wa_out,
            &mut wa_err,
        )
        .expect("wait all on held chain");
        assert_eq!(wa_st.exit_code, 0);
        assert!(String::from_utf8_lossy(&wa_out).contains("IDLE: true"));

        // --ps must show RUNNING: 0  QUEUED: 0  HELD: 2  IDLE: true
        let mut ps_out = Vec::new();
        let mut ps_err = Vec::new();
        let _ = execute_request(
            &td.ipc_dir,
            &RequestFrame::Jobs {
                all: false,
                width: 0,
                color: false,
            },
            None,
            &mut ps_out,
            &mut ps_err,
        );
        let ps_str = String::from_utf8_lossy(&ps_out);
        assert!(
            ps_str.contains("RUNNING: 0  QUEUED: 0  HELD: 2") && ps_str.contains("IDLE: true"),
            "got: {ps_str}"
        );

        // Re-submit 'a' with exit 0 -> b and c unhold, and --wait a / --logs a resolve to NEW 'a'
        assert_eq!(submit("a", "", "", "echo A-SECOND-OK").exit_code, 0);
        let mut wa2_out = Vec::new();
        let mut wa2_err = Vec::new();
        let wa2_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::Wait {
                selector: "a".to_string(),
                timeout: "5s".to_string(),
                tail_lines: 10,
            },
            None,
            &mut wa2_out,
            &mut wa2_err,
        )
        .expect("wait new a");
        assert_eq!(wa2_st.exit_code, 0);
        assert!(String::from_utf8_lossy(&wa2_out).contains("A-SECOND-OK"));

        let mut wc_out = Vec::new();
        let mut wc_err = Vec::new();
        let wc_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::Wait {
                selector: "c".to_string(),
                timeout: "5s".to_string(),
                tail_lines: 10,
            },
            None,
            &mut wc_out,
            &mut wc_err,
        )
        .expect("wait c");
        assert_eq!(wc_st.exit_code, 0);
        assert!(String::from_utf8_lossy(&wc_out).contains("C-OK"));

        // Paused queue with pending job must NOT hang --wait all
        let mut po = Vec::new();
        let mut pe = Vec::new();
        let _ = execute_request(
            &td.ipc_dir,
            &RequestFrame::QueuePause {
                name: "default".to_string(),
            },
            None,
            &mut po,
            &mut pe,
        );
        assert_eq!(submit("paused_job", "", "", "echo LATER").exit_code, 0);
        let mut wp_out = Vec::new();
        let mut wp_err = Vec::new();
        let wp_st = execute_request(
            &td.ipc_dir,
            &RequestFrame::Wait {
                selector: "all".to_string(),
                timeout: "2s".to_string(),
                tail_lines: 0,
            },
            None,
            &mut wp_out,
            &mut wp_err,
        )
        .expect("wait all while paused");
        assert_eq!(wp_st.exit_code, 0);
        assert!(String::from_utf8_lossy(&wp_out).contains("IDLE: true"));
    }

    #[test]
    fn ps_hides_finished_by_default_aligns_columns_and_truncates_single_line_on_tty() {
        let toml_cfg = r#"
allowed_dirs = ["~/Workspaces"]
[hosts.local]
inherit_defaults = false
allow = [
  { cmd = "sh", timeout = "15s" },
]
"#;
        let td = TestDaemon::start(toml_cfg, |_| {});

        // Finished job with a very long 20-char name + multi-line command
        let mut o1 = Vec::new();
        let mut e1 = Vec::new();
        assert_eq!(
            execute_request(
                &td.ipc_dir,
                &RequestFrame::ExecDetach {
                    name: "laksap-build-4f2b841".to_string(),
                    after: String::new(),
                    on_dep_fail: String::new(),
                    queue: "default".to_string(),
                    slot: 0,
                    insert: String::new(),
                    service: false,
                    target: String::new(),
                    cwd: td.ws_dir.display().to_string(),
                    timeout: String::new(),
                    env: Vec::new(),
                    argv: vec![
                        "sh".to_string(),
                        "-c".to_string(),
                        "printf 'ok\n';\necho very-long-command-tail-that-used-to-wrap-across-two-lines-in-ghostty-terminal".to_string(),
                    ],
                },
                None,
                &mut o1,
                &mut e1,
            )
            .unwrap()
            .exit_code,
            0
        );
        let mut w1o = Vec::new();
        let mut w1e = Vec::new();
        let _ = execute_request(
            &td.ipc_dir,
            &RequestFrame::Wait {
                selector: "laksap-build-4f2b841".to_string(),
                timeout: "5s".to_string(),
                tail_lines: 0,
            },
            None,
            &mut w1o,
            &mut w1e,
        );

        // Active running job
        let mut o2 = Vec::new();
        let mut e2 = Vec::new();
        assert_eq!(
            execute_request(
                &td.ipc_dir,
                &RequestFrame::ExecDetach {
                    name: "usdjpy-exp-ab-p2".to_string(),
                    after: String::new(),
                    on_dep_fail: String::new(),
                    queue: "default".to_string(),
                    slot: 0,
                    insert: String::new(),
                    service: false,
                    target: String::new(),
                    cwd: td.ws_dir.display().to_string(),
                    timeout: String::new(),
                    env: Vec::new(),
                    argv: vec![
                        "sh".to_string(),
                        "-c".to_string(),
                        "sleep 10 && echo another-super-long-simulation-command-line-with-many-flags-and-paths".to_string(),
                    ],
                },
                None,
                &mut o2,
                &mut e2,
            )
            .unwrap()
            .exit_code,
            0
        );

        // Default `--ps` (`all: false`) hides finished laksap-build-4f2b841 and shows DONE: 1 (-a)
        let mut pso = Vec::new();
        let mut pse = Vec::new();
        let _ = execute_request(
            &td.ipc_dir,
            &RequestFrame::Jobs {
                all: false,
                width: 110,
                color: false,
            },
            None,
            &mut pso,
            &mut pse,
        );
        let ps_default = String::from_utf8_lossy(&pso);
        assert!(
            !ps_default.contains("laksap-build-4f2b841"),
            "got:
{ps_default}"
        );
        assert!(
            ps_default.contains("usdjpy-exp-ab-p2"),
            "got:
{ps_default}"
        );
        assert!(
            ps_default.contains("DONE: 1 (-a)"),
            "got:
{ps_default}"
        );
        for line in ps_default.lines() {
            assert!(
                line.chars().count() <= 110,
                "line exceeded 110 cols ({}): {line}",
                line.chars().count()
            );
        }

        // `--ps -a` (`all: true`) shows both rows, dynamically aligns columns, and truncates each row to <= 110 chars
        let mut psao = Vec::new();
        let mut psae = Vec::new();
        let _ = execute_request(
            &td.ipc_dir,
            &RequestFrame::Jobs {
                all: true,
                width: 110,
                color: false,
            },
            None,
            &mut psao,
            &mut psae,
        );
        let ps_all = String::from_utf8_lossy(&psao);
        assert!(
            ps_all.contains("laksap-build-4f2b841"),
            "got:
{ps_all}"
        );
        assert!(
            ps_all.contains("usdjpy-exp-ab-p2"),
            "got:
{ps_all}"
        );
        let lines: Vec<&str> = ps_all.lines().collect();
        // Header + 2 single-line job rows + 1 summary line = 4 lines exact (zero multi-line wrap!)
        assert_eq!(
            lines.len(),
            4,
            "got:
{ps_all}"
        );
        let hdr_mode_col = lines[0].find("MODE").unwrap();
        let row1_mode_col = lines[1].find("q:default").unwrap();
        let row2_mode_col = lines[2].find("q:default").unwrap();
        assert_eq!(
            hdr_mode_col, row1_mode_col,
            "misaligned MODE col:
{ps_all}"
        );
        assert_eq!(
            hdr_mode_col, row2_mode_col,
            "misaligned MODE col:
{ps_all}"
        );
        for line in &lines {
            assert!(
                line.chars().count() <= 110,
                "line overflowed 110 cols: {line}"
            );
        }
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
