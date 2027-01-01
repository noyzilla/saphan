use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{FromRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const REQ_MAGIC: &[u8; 4] = b"SAPH";
const RES_MAGIC: &[u8; 4] = b"SRES";
const PROTO_VERSION: u8 = 4;
const MAX_FRAME_BYTES: usize = 1024 * 1024;
const MAX_VEC_ITEMS: usize = 4096;

pub const CTL_PING_BYTE: u8 = 0x00;

static JOB_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestFrame {
    ExecFg {
        target: String,
        cwd: String,
        timeout: String,
        env: Vec<(String, String)>,
        argv: Vec<String>,
    },
    ExecDetach {
        name: String,
        after: String,
        on_dep_fail: String,
        queue: String,
        slot: u32,
        insert: String,
        service: bool,
        target: String,
        cwd: String,
        timeout: String,
        env: Vec<(String, String)>,
        argv: Vec<String>,
    },
    Status,
    Rules {
        target: String,
    },
    Jobs {
        all: bool,
        width: u16,
        color: bool,
    },
    Logs {
        selector: String,
        tail_lines: u32,
    },
    LogsFollow {
        selector: String,
        tail_lines: u32,
    },
    Attach {
        selector: String,
    },
    Kill {
        selector: String,
    },
    Wait {
        selector: String,
        timeout: String,
        tail_lines: u32,
    },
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
    QueueList,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StatusTag {
    Ok = 0,
    Rejected = 1,
    TimedOut = 2,
    Killed = 3,
    Failed = 4,
}

impl StatusTag {
    fn from_u8(v: u8) -> io::Result<Self> {
        match v {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Rejected),
            2 => Ok(Self::TimedOut),
            3 => Ok(Self::Killed),
            4 => Ok(Self::Failed),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown StatusTag {other}"),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusFrame {
    pub exit_code: i32,
    pub tag: StatusTag,
    pub message: String,
}

impl RequestFrame {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(REQ_MAGIC);
        buf.push(PROTO_VERSION);
        match self {
            Self::ExecFg {
                target,
                cwd,
                timeout,
                env,
                argv,
            } => {
                buf.push(0x01);
                put_str(&mut buf, target);
                put_str(&mut buf, cwd);
                put_str(&mut buf, timeout);
                put_pairs(&mut buf, env);
                put_vec_str(&mut buf, argv);
            }
            Self::ExecDetach {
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
                buf.push(0x02);
                put_str(&mut buf, name);
                put_str(&mut buf, after);
                put_str(&mut buf, on_dep_fail);
                put_str(&mut buf, queue);
                buf.extend_from_slice(&slot.to_le_bytes());
                put_str(&mut buf, insert);
                buf.push(u8::from(*service));
                put_str(&mut buf, target);
                put_str(&mut buf, cwd);
                put_str(&mut buf, timeout);
                put_pairs(&mut buf, env);
                put_vec_str(&mut buf, argv);
            }
            Self::Status => {
                buf.push(0x03);
            }
            Self::Rules { target } => {
                buf.push(0x04);
                put_str(&mut buf, target);
            }
            Self::Jobs { all, width, color } => {
                buf.push(0x05);
                buf.push(u8::from(*all));
                buf.extend_from_slice(&width.to_le_bytes());
                buf.push(u8::from(*color));
            }
            Self::Logs {
                selector,
                tail_lines,
            } => {
                buf.push(0x06);
                put_str(&mut buf, selector);
                buf.extend_from_slice(&tail_lines.to_le_bytes());
            }
            Self::Attach { selector } => {
                buf.push(0x07);
                put_str(&mut buf, selector);
            }
            Self::Kill { selector } => {
                buf.push(0x08);
                put_str(&mut buf, selector);
            }
            Self::LogsFollow {
                selector,
                tail_lines,
            } => {
                buf.push(0x09);
                put_str(&mut buf, selector);
                buf.extend_from_slice(&tail_lines.to_le_bytes());
            }
            Self::Wait {
                selector,
                timeout,
                tail_lines,
            } => {
                buf.push(0x0A);
                put_str(&mut buf, selector);
                put_str(&mut buf, timeout);
                buf.extend_from_slice(&tail_lines.to_le_bytes());
            }
            Self::QueueCreate { name, slots } => {
                buf.push(0x0B);
                put_str(&mut buf, name);
                buf.extend_from_slice(&slots.to_le_bytes());
            }
            Self::QueueDestroy { name } => {
                buf.push(0x0C);
                put_str(&mut buf, name);
            }
            Self::QueuePause { name } => {
                buf.push(0x0D);
                put_str(&mut buf, name);
            }
            Self::QueueResume { name } => {
                buf.push(0x0E);
                put_str(&mut buf, name);
            }
            Self::QueueList => {
                buf.push(0x0F);
            }
        }
        buf
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request frame exceeds maximum size",
            ));
        }
        if bytes.len() < 6 || &bytes[0..4] != REQ_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid request frame magic",
            ));
        }
        if bytes[4] != PROTO_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported protocol version {}", bytes[4]),
            ));
        }
        let opcode = bytes[5];
        let mut cur = &bytes[6..];
        match opcode {
            0x01 => {
                let target = read_str(&mut cur)?;
                let cwd = read_str(&mut cur)?;
                let timeout = read_str(&mut cur)?;
                let env = read_pairs(&mut cur)?;
                let argv = read_vec_str(&mut cur)?;
                Ok(Self::ExecFg {
                    target,
                    cwd,
                    timeout,
                    env,
                    argv,
                })
            }
            0x02 => {
                let name = read_str(&mut cur)?;
                let after = read_str(&mut cur)?;
                let on_dep_fail = read_str(&mut cur)?;
                let queue = read_str(&mut cur)?;
                let slot = read_u32(&mut cur)?;
                let insert = read_str(&mut cur)?;
                let service = read_bool(&mut cur)?;
                let target = read_str(&mut cur)?;
                let cwd = read_str(&mut cur)?;
                let timeout = read_str(&mut cur)?;
                let env = read_pairs(&mut cur)?;
                let argv = read_vec_str(&mut cur)?;
                Ok(Self::ExecDetach {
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
                })
            }
            0x03 => Ok(Self::Status),
            0x04 => {
                let target = read_str(&mut cur)?;
                Ok(Self::Rules { target })
            }
            0x05 => {
                let all = read_bool(&mut cur)?;
                let width = read_u16(&mut cur)?;
                let color = read_bool(&mut cur)?;
                Ok(Self::Jobs { all, width, color })
            }
            0x06 => {
                let selector = read_str(&mut cur)?;
                let tail_lines = read_u32(&mut cur)?;
                Ok(Self::Logs {
                    selector,
                    tail_lines,
                })
            }
            0x07 => {
                let selector = read_str(&mut cur)?;
                Ok(Self::Attach { selector })
            }
            0x08 => {
                let selector = read_str(&mut cur)?;
                Ok(Self::Kill { selector })
            }
            0x09 => {
                let selector = read_str(&mut cur)?;
                let tail_lines = read_u32(&mut cur)?;
                Ok(Self::LogsFollow {
                    selector,
                    tail_lines,
                })
            }
            0x0A => {
                let selector = read_str(&mut cur)?;
                let timeout = read_str(&mut cur)?;
                let tail_lines = read_u32(&mut cur)?;
                Ok(Self::Wait {
                    selector,
                    timeout,
                    tail_lines,
                })
            }
            0x0B => {
                let name = read_str(&mut cur)?;
                let slots = read_u32(&mut cur)?;
                Ok(Self::QueueCreate { name, slots })
            }
            0x0C => {
                let name = read_str(&mut cur)?;
                Ok(Self::QueueDestroy { name })
            }
            0x0D => {
                let name = read_str(&mut cur)?;
                Ok(Self::QueuePause { name })
            }
            0x0E => {
                let name = read_str(&mut cur)?;
                Ok(Self::QueueResume { name })
            }
            0x0F => Ok(Self::QueueList),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown request opcode {other:#x}"),
            )),
        }
    }
}

impl StatusFrame {
    pub fn ok(exit_code: i32) -> Self {
        Self {
            exit_code,
            tag: StatusTag::Ok,
            message: String::new(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(16 + self.message.len());
        buf.extend_from_slice(RES_MAGIC);
        buf.extend_from_slice(&self.exit_code.to_le_bytes());
        buf.push(self.tag as u8);
        put_str(&mut buf, &self.message);
        buf
    }

    pub fn try_decode_complete(bytes: &[u8]) -> io::Result<Option<Self>> {
        let start = bytes
            .iter()
            .position(|&b| b != CTL_PING_BYTE)
            .unwrap_or(bytes.len());
        let trimmed = &bytes[start..];
        if trimmed.len() < 4 {
            return Ok(None);
        }
        if &trimmed[0..4] != RES_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid status frame magic",
            ));
        }
        if trimmed.len() < 13 {
            return Ok(None);
        }
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(&trimmed[9..13]);
        let msg_len = u32::from_le_bytes(len_bytes) as usize;
        if msg_len > MAX_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "status frame message exceeds maximum size",
            ));
        }
        if trimmed.len() < 13 + msg_len {
            return Ok(None);
        }
        Self::decode(trimmed).map(Some)
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let start = bytes
            .iter()
            .position(|&b| b != CTL_PING_BYTE)
            .unwrap_or(bytes.len());
        let trimmed = &bytes[start..];
        if trimmed.len() < 13 || &trimmed[0..4] != RES_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid or missing status frame",
            ));
        }
        let mut code_bytes = [0u8; 4];
        code_bytes.copy_from_slice(&trimmed[4..8]);
        let exit_code = i32::from_le_bytes(code_bytes);
        let tag = StatusTag::from_u8(trimmed[8])?;
        let mut cur = &trimmed[9..];
        let message = read_str(&mut cur)?;
        Ok(Self {
            exit_code,
            tag,
            message,
        })
    }
}

fn put_str(buf: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
    buf.extend_from_slice(b);
}

fn put_vec_str(buf: &mut Vec<u8>, items: &[String]) {
    buf.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for s in items {
        put_str(buf, s);
    }
}

fn put_pairs(buf: &mut Vec<u8>, items: &[(String, String)]) {
    buf.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for (k, v) in items {
        put_str(buf, k);
        put_str(buf, v);
    }
}

fn read_bool(cur: &mut &[u8]) -> io::Result<bool> {
    if cur.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated bool in binary frame",
        ));
    }
    let val = cur[0];
    *cur = &cur[1..];
    match val {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid bool byte {other} in binary frame"),
        )),
    }
}

fn read_u16(cur: &mut &[u8]) -> io::Result<u16> {
    if cur.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated u16 in binary frame",
        ));
    }
    let mut arr = [0u8; 2];
    arr.copy_from_slice(&cur[..2]);
    *cur = &cur[2..];
    Ok(u16::from_le_bytes(arr))
}

fn read_u32(cur: &mut &[u8]) -> io::Result<u32> {
    if cur.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated u32 in binary frame",
        ));
    }
    let mut arr = [0u8; 4];
    arr.copy_from_slice(&cur[..4]);
    *cur = &cur[4..];
    Ok(u32::from_le_bytes(arr))
}

fn read_str(cur: &mut &[u8]) -> io::Result<String> {
    let len = read_u32(cur)? as usize;
    if len > MAX_FRAME_BYTES || cur.len() < len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated string in binary frame",
        ));
    }
    let slice = &cur[..len];
    *cur = &cur[len..];
    std::str::from_utf8(slice)
        .map(str::to_string)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn read_vec_str(cur: &mut &[u8]) -> io::Result<Vec<String>> {
    let count = read_u32(cur)? as usize;
    if count > MAX_VEC_ITEMS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "too many items in binary frame vector",
        ));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(read_str(cur)?);
    }
    Ok(out)
}

fn read_pairs(cur: &mut &[u8]) -> io::Result<Vec<(String, String)>> {
    let count = read_u32(cur)? as usize;
    if count > MAX_VEC_ITEMS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "too many env pairs in binary frame",
        ));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let k = read_str(cur)?;
        let v = read_str(cur)?;
        out.push((k, v));
    }
    Ok(out)
}

pub fn ignore_sigpipe() {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

pub fn current_euid() -> u32 {
    unsafe { libc::geteuid() }
}

pub fn default_ipc_dir() -> PathBuf {
    PathBuf::from(format!("/tmp/saphan-{}", current_euid()))
}

pub fn verify_secure_dir(dir: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("IPC path {} must not be a symlink", dir.display()),
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("IPC path {} is not a directory", dir.display()),
        ));
    }
    let euid = current_euid();
    if meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "IPC directory {} is owned by uid {}, expected uid {}",
                dir.display(),
                meta.uid(),
                euid
            ),
        ));
    }
    let perm = meta.mode() & 0o777;
    if perm & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "IPC directory {} has insecure mode {:04o} (expected 0700)",
                dir.display(),
                perm
            ),
        ));
    }
    Ok(())
}

pub fn ensure_secure_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(_) => verify_secure_dir(dir),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            verify_secure_dir(dir)
        }
        Err(e) => Err(e),
    }
}

pub fn ensure_ipc_tree(ipc_dir: &Path) -> io::Result<()> {
    ensure_secure_dir(ipc_dir)?;
    ensure_secure_dir(&ipc_dir.join("jobs"))?;
    ensure_secure_dir(&ipc_dir.join("watch"))?;
    Ok(())
}

pub fn create_fifo(path: &Path, mode: libc::mode_t) -> io::Result<()> {
    if fs::symlink_metadata(path).is_ok() {
        let _ = fs::remove_file(path);
    }
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), mode) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    fs::set_permissions(path, fs::Permissions::from_mode(u32::from(mode)))?;
    Ok(())
}

pub fn open_fifo_raw(path: &Path, flags: libc::c_int) -> io::Result<RawFd> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("FIFO {} must not be a symlink", path.display()),
        ));
    }
    if meta.uid() != current_euid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("FIFO {} is owned by a different user", path.display()),
        ));
    }
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let fd = unsafe { libc::open(c_path.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

pub fn set_fd_blocking(fd: RawFd, blocking: bool) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let new_flags = if blocking {
        flags & !libc::O_NONBLOCK
    } else {
        flags | libc::O_NONBLOCK
    };
    if unsafe { libc::fcntl(fd, libc::F_SETFL, new_flags) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Probes `alive.fifo` using `O_WRONLY | O_NONBLOCK`.
/// Returns `true` only when a live daemon holds the read end open (`ENXIO` when stopped).
pub fn is_daemon_alive(ipc_dir: &Path) -> bool {
    if verify_secure_dir(ipc_dir).is_err() {
        return false;
    }
    let alive_path = ipc_dir.join("alive.fifo");
    match open_fifo_raw(&alive_path, libc::O_WRONLY | libc::O_NONBLOCK) {
        Ok(fd) => {
            unsafe {
                libc::close(fd);
            }
            true
        }
        Err(_) => false,
    }
}

pub fn write_atomic_0600(dir: &Path, final_path: &Path, content: &[u8]) -> io::Result<()> {
    let tmp_path = dir.join(format!(
        ".tmp-{}-{}",
        std::process::id(),
        JOB_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(content)?;
        f.flush()?;
    }
    if let Err(e) = fs::rename(&tmp_path, final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

pub fn next_job_id() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let seq = JOB_SEQ.fetch_add(1, Ordering::Relaxed) & 0xffff;
    format!("{ms:x}-{:x}-{seq:x}", std::process::id())
}

struct DirCleanupGuard(PathBuf);
impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct FileCleanupGuard(PathBuf);
impl Drop for FileCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub struct RawFdGuard(Option<RawFd>);
impl RawFdGuard {
    pub fn new(fd: RawFd) -> Self {
        Self(Some(fd))
    }
    pub fn as_raw(&self) -> Option<RawFd> {
        self.0
    }
    pub fn into_file(mut self) -> Option<File> {
        self.0.take().map(|fd| unsafe { File::from_raw_fd(fd) })
    }
    pub fn close_now(&mut self) {
        if let Some(fd) = self.0.take() {
            unsafe {
                libc::close(fd);
            }
        }
    }
}
impl Drop for RawFdGuard {
    fn drop(&mut self) {
        self.close_now();
    }
}

/// Submits a `RequestFrame` over `/tmp/saphan-<uid>/` Named Pipes, streaming `out.fifo` and `err.fifo`
/// concurrently without temporary output files or JSON serialization.
pub fn execute_request(
    ipc_dir: &Path,
    req: &RequestFrame,
    abort_flag: Option<&AtomicBool>,
    stdout_sink: &mut dyn Write,
    stderr_sink: &mut dyn Write,
) -> io::Result<StatusFrame> {
    ignore_sigpipe();
    if !is_daemon_alive(ipc_dir) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "saphan daemon is not running (run 'saphan --enable' on your Mac)",
        ));
    }

    let job_id = next_job_id();
    let job_dir = ipc_dir.join("jobs").join(&job_id);
    fs::create_dir(&job_dir)?;
    fs::set_permissions(&job_dir, fs::Permissions::from_mode(0o700))?;
    let _cleanup = DirCleanupGuard(job_dir.clone());

    let req_bytes = req.encode();
    write_atomic_0600(&job_dir, &job_dir.join("req.bin"), &req_bytes)?;

    let out_fifo = job_dir.join("out.fifo");
    let err_fifo = job_dir.join("err.fifo");
    let ctl_fifo = job_dir.join("ctl.fifo");
    create_fifo(&out_fifo, 0o600)?;
    create_fifo(&err_fifo, 0o600)?;
    create_fifo(&ctl_fifo, 0o600)?;

    // Open all read ends with O_NONBLOCK BEFORE waking the daemon to guarantee deadlock-free open().
    let mut out_fd = RawFdGuard::new(open_fifo_raw(&out_fifo, libc::O_RDONLY | libc::O_NONBLOCK)?);
    let mut err_fd = RawFdGuard::new(open_fifo_raw(&err_fifo, libc::O_RDONLY | libc::O_NONBLOCK)?);
    let mut ctl_fd = RawFdGuard::new(open_fifo_raw(&ctl_fifo, libc::O_RDONLY | libc::O_NONBLOCK)?);

    // Push `<job_id>\n` (< PIPE_BUF 512 bytes -> guaranteed atomic POSIX FIFO write).
    let submit_path = ipc_dir.join("submit.fifo");
    let line = format!("{job_id}\n");
    write_submit_line(&submit_path, line.as_bytes())?;

    let mut ctl_buf = Vec::with_capacity(64);
    let mut scratch = [0u8; 16 * 1024];

    while out_fd.as_raw().is_some() || err_fd.as_raw().is_some() || ctl_fd.as_raw().is_some() {
        if abort_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            // Closing our read fds causes the daemon's ctl_w ping to receive EPIPE immediately.
            out_fd.close_now();
            err_fd.close_now();
            ctl_fd.close_now();
            return Ok(StatusFrame {
                exit_code: 130,
                tag: StatusTag::Killed,
                message: String::new(),
            });
        }

        let mut pfds = Vec::with_capacity(3);
        let mut tags = Vec::with_capacity(3);
        if let Some(fd) = out_fd.as_raw() {
            pfds.push(libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            tags.push(0u8);
        }
        if let Some(fd) = err_fd.as_raw() {
            pfds.push(libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            tags.push(1u8);
        }
        if let Some(fd) = ctl_fd.as_raw() {
            pfds.push(libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            tags.push(2u8);
        }

        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 50) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }

        // Always opportunistically drain open non-blocking FIFOs even when rc == 0:
        // on macOS XNU fifofs, closing a writer on an already-drained FIFO does not wake poll(POLLIN),
        // whereas non-blocking read() immediately observes 0-byte EOF.
        for (pfd, tag) in pfds.iter().zip(tags.iter()) {
            if rc > 0 && pfd.revents == 0 {
                continue;
            }
            match *tag {
                0 => {
                    if drain_nonblocking_fd(pfd.fd, &mut scratch, |chunk| {
                        stdout_sink.write_all(chunk)?;
                        stdout_sink.flush()
                    })? {
                        out_fd.close_now();
                    }
                }
                1 => {
                    if drain_nonblocking_fd(pfd.fd, &mut scratch, |chunk| {
                        stderr_sink.write_all(chunk)?;
                        stderr_sink.flush()
                    })? {
                        err_fd.close_now();
                    }
                }
                _ => {
                    if drain_nonblocking_fd(pfd.fd, &mut scratch, |chunk| {
                        for &b in chunk {
                            if !ctl_buf.is_empty() || b != CTL_PING_BYTE {
                                ctl_buf.push(b);
                            }
                        }
                        Ok(())
                    })? {
                        ctl_fd.close_now();
                    }
                }
            }
        }

        if let Some(frame) = StatusFrame::try_decode_complete(&ctl_buf)? {
            if let Some(ofd) = out_fd.as_raw() {
                let _ = drain_nonblocking_fd(ofd, &mut scratch, |chunk| {
                    stdout_sink.write_all(chunk)?;
                    stdout_sink.flush()
                });
                out_fd.close_now();
            }
            if let Some(efd) = err_fd.as_raw() {
                let _ = drain_nonblocking_fd(efd, &mut scratch, |chunk| {
                    stderr_sink.write_all(chunk)?;
                    stderr_sink.flush()
                });
                err_fd.close_now();
            }
            ctl_fd.close_now();
            return Ok(frame);
        }

        if rc == 0 && !is_daemon_alive(ipc_dir) && ctl_buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "saphan daemon stopped while handling request",
            ));
        }
    }

    StatusFrame::decode(&ctl_buf)
}

fn drain_nonblocking_fd<F>(fd: RawFd, scratch: &mut [u8], mut on_chunk: F) -> io::Result<bool>
where
    F: FnMut(&[u8]) -> io::Result<()>,
{
    loop {
        let n = unsafe { libc::read(fd, scratch.as_mut_ptr() as *mut libc::c_void, scratch.len()) };
        if n > 0 {
            on_chunk(&scratch[..n as usize])?;
        } else if n == 0 {
            return Ok(true);
        } else {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(false);
            }
            return Err(err);
        }
    }
}

fn write_submit_line(submit_path: &Path, line: &[u8]) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match open_fifo_raw(submit_path, libc::O_WRONLY | libc::O_NONBLOCK) {
            Ok(fd) => {
                let mut f = unsafe { File::from_raw_fd(fd) };
                return f.write_all(line);
            }
            Err(e)
                if (e.raw_os_error() == Some(libc::ENXIO)
                    || e.kind() == io::ErrorKind::WouldBlock)
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Streams live daemon execution events from `/tmp/saphan-<uid>/watch/<id>.fifo` until `stop_flag` is set.
pub fn watch_events(ipc_dir: &Path, stop_flag: &AtomicBool, out: &mut dyn Write) -> io::Result<()> {
    ignore_sigpipe();
    if !is_daemon_alive(ipc_dir) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "saphan daemon is not running (run 'saphan --enable' on your Mac)",
        ));
    }
    let watch_dir = ipc_dir.join("watch");
    verify_secure_dir(&watch_dir)?;
    let fifo_path = watch_dir.join(format!("watch-{}.fifo", next_job_id()));
    create_fifo(&fifo_path, 0o600)?;
    let _cleanup = FileCleanupGuard(fifo_path.clone());

    let fd_guard = RawFdGuard::new(open_fifo_raw(&fifo_path, libc::O_RDWR | libc::O_NONBLOCK)?);
    let fd = fd_guard.as_raw().unwrap_or(-1);
    let mut scratch = [0u8; 8192];

    writeln!(
        out,
        "Watching live saphan bridge events in {} (press Ctrl+C to stop)...",
        ipc_dir.display()
    )?;
    out.flush()?;

    while !stop_flag.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 250) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            if !is_daemon_alive(ipc_dir) {
                writeln!(out, "[daemon stopped]")?;
                out.flush()?;
                break;
            }
            continue;
        }
        let _ = drain_nonblocking_fd(fd, &mut scratch, |chunk| {
            out.write_all(chunk)?;
            out.flush()
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_frames_roundtrip_without_json() {
        let frames = vec![
            RequestFrame::ExecFg {
                target: "@prod-01".to_string(),
                cwd: "/Users/demo/Workspaces/app".to_string(),
                timeout: "30s".to_string(),
                env: vec![("RUST_LOG".to_string(), "debug".to_string())],
                argv: vec!["ls".to_string(), "-la".to_string(), "a b\nc".to_string()],
            },
            RequestFrame::ExecDetach {
                name: "dev-api".to_string(),
                after: "build".to_string(),
                on_dep_fail: "hold".to_string(),
                queue: "cpu".to_string(),
                slot: 1,
                insert: "2".to_string(),
                service: true,
                target: String::new(),
                cwd: "/tmp".to_string(),
                timeout: "0".to_string(),
                env: Vec::new(),
                argv: vec!["cargo".to_string(), "run".to_string()],
            },
            RequestFrame::Status,
            RequestFrame::Rules {
                target: "@prod-01".to_string(),
            },
            RequestFrame::Jobs {
                all: true,
                width: 160,
                color: true,
            },
            RequestFrame::Logs {
                selector: "dev-api".to_string(),
                tail_lines: 100,
            },
            RequestFrame::LogsFollow {
                selector: "dev-api".to_string(),
                tail_lines: 20,
            },
            RequestFrame::Attach {
                selector: "dev-api".to_string(),
            },
            RequestFrame::Kill {
                selector: "all".to_string(),
            },
            RequestFrame::Wait {
                selector: "any".to_string(),
                timeout: "50s".to_string(),
                tail_lines: 40,
            },
            RequestFrame::QueueCreate {
                name: "abcwork".to_string(),
                slots: 2,
            },
            RequestFrame::QueueDestroy {
                name: "abcwork".to_string(),
            },
            RequestFrame::QueuePause {
                name: "abcwork".to_string(),
            },
            RequestFrame::QueueResume {
                name: "abcwork".to_string(),
            },
            RequestFrame::QueueList,
        ];

        for frame in frames {
            let enc = frame.encode();
            let dec = RequestFrame::decode(&enc).expect("decode request");
            assert_eq!(dec, frame);
        }

        let mut wire = vec![CTL_PING_BYTE, CTL_PING_BYTE];
        let st = StatusFrame {
            exit_code: 126,
            tag: StatusTag::Rejected,
            message: "denied by policy".to_string(),
        };
        wire.extend_from_slice(&st.encode());
        let st_dec = StatusFrame::decode(&wire).expect("decode status after ping bytes");
        assert_eq!(st_dec, st);
    }

    #[test]
    fn try_decode_complete_handles_streaming_chunks_and_pings() {
        let st = StatusFrame {
            exit_code: 42,
            tag: StatusTag::Rejected,
            message: "blocked".to_string(),
        };
        let mut wire = vec![CTL_PING_BYTE, CTL_PING_BYTE, CTL_PING_BYTE];
        assert_eq!(StatusFrame::try_decode_complete(&wire).unwrap(), None);

        let encoded = st.encode();
        wire.extend_from_slice(&encoded[..6]);
        assert_eq!(StatusFrame::try_decode_complete(&wire).unwrap(), None);

        wire.extend_from_slice(&encoded[6..14]);
        assert_eq!(StatusFrame::try_decode_complete(&wire).unwrap(), None);

        wire.extend_from_slice(&encoded[14..]);
        assert_eq!(StatusFrame::try_decode_complete(&wire).unwrap(), Some(st));
    }

    #[test]
    fn alive_fifo_enxio_reflects_reader_lifecycle() {
        let dir = std::env::temp_dir().join(format!("saphan-ipc-alive-{}", next_job_id()));
        ensure_ipc_tree(&dir).unwrap();
        let alive = dir.join("alive.fifo");
        create_fifo(&alive, 0o600).unwrap();

        assert!(!is_daemon_alive(&dir));
        let rfd = open_fifo_raw(&alive, libc::O_RDONLY | libc::O_NONBLOCK).unwrap();
        assert!(is_daemon_alive(&dir));
        unsafe {
            libc::close(rfd);
        }
        assert!(!is_daemon_alive(&dir));

        let _ = fs::remove_dir_all(&dir);
    }
}
