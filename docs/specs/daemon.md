---
title: "Pure Named-Pipe (mkfifo) Stream IPC, Detached Sessions & LaunchAgent"
status: active
owner: "daemon"
tags: [spec, daemon, ipc, mkfifo, stream, sessions, watch, macos, launchd, pgid]
synapses: ["ARCHITECTURE.md", "CONTEXT.md", "docs/specs/policy.md", "docs/specs/cli.md"]
---

# Spec: Pure Named-Pipe (`mkfifo`) Stream IPC, Detached Sessions & LaunchAgent [ข้อกำหนดระบบท่อสตรีม FIFO เซสชันเบื้องหลัง และ Daemon บน macOS]

- **Last Verified**: 2026-12-21

## Domain Vocabulary
- **Canonical Terms**:
  - **FIFO Runtime Dir**: The per-user `0700` runtime directory at `/tmp/saphan-<uid>/` containing `daemon.lock`, `alive.fifo`, `submit.fifo`, `jobs/<job_id>/`, and `watch/` — zero Unix sockets and zero JSON files.
  - **Detached Session (`DetachedSession`)**: A background `-pgid` process started with `-d`/`--detach` (optional `--name <label>`, `--after <id|name>`, `--service`) supervised across turns by the daemon with a `512 KiB` in-memory output ring buffer for `--logs`, `--logs -f` (`LogsFollow`), `--wait` (`Wait`), and live `--attach` streaming.
  - **Service Session (`service: true`)**: A detached session tagged `--service` indicating it is intentionally long-running (e.g. dev server). Excluded from `--wait all` and `IDLE` calculation so finite job orchestration never hangs on servers.
  - **Queued Session (`state: Queued`)**: A detached session started with `--after <id|name>` waiting for its dependency job to complete with exit code `0` before spawning.
  - **Watch Stream (`WatchSubscriber`)**: An operator FIFO at `/tmp/saphan-<uid>/watch/<watch_id>.fifo` receiving live execution and policy-rejection events for `saphan --watch`.
- **Forbidden Synonyms**: Do not use Unix domain sockets (`AF_UNIX`), JSON request/response polling (`serde_json`), periodic `.hb` heartbeat touch loops, or global `std::env::set_var` mutations.

## Ownership Matrix & Blast Radius (Swarm Contract)
- **`write_scope`**: `src/ipc.rs`, `src/daemon.rs`, `src/launchd.rs`, `docs/specs/daemon.md`
- **`read_only`**: `CONTEXT.md`, `ARCHITECTURE.md`, `docs/specs/policy.md`, `src/policy.rs`, `src/ssh.rs`
- **Inbound Callers**: `src/cli.rs` (`is_daemon_alive`, `execute_request`, `watch_events`, `run_daemon`, `enable_launchd`, `disable_launchd`).
- **Outbound Dependencies**: Rust standard library (`std::process::Command`, `std::os::unix::process::CommandExt`, `std::thread`, `std::fs`, `std::collections::VecDeque`), `libc` (`mkfifo`, `open`, `poll`, `flock`, `kill`, `geteuid`, `O_NONBLOCK`, `ENXIO`, `SIGTERM`, `SIGKILL`), OpenSSH (`ssh`), macOS `launchctl`.
- **`interface_contract`**: `/tmp/saphan-<uid>/` FIFO & binary-frame protocol (`RequestFrame`, `StatusFrame`, `Opcode`), `run_daemon`, `execute_request`, `watch_events`, and `com.noyzilla.saphan` LaunchAgent lifecycle.
- **`verify_cmd`**: `cargo test ipc:: && cargo test daemon:: && cargo test launchd::`

## Scope & Domain Rules
- **Purpose**: Bridges structured requests, real-time separated `stdout`/`stderr` byte streams, detachable `tmux`-style background sessions, and live operator `--watch` feeds across `/tmp/saphan-<uid>/` using kernel Named Pipes (`mkfifo`) with zero `socket()` syscalls, `0%` idle CPU, and zombie-free `-pgid` reaping.
- **Invariants**:
  - **Runtime Directory & FIFO Integrity (`/tmp/saphan-<uid>/`)**:
    - Verified via `symlink_metadata` before daemon startup and every client request: real directory (never a symlink), owned by `geteuid()`, mode `0700` (`mode & 0o077 == 0`).
    - Single-instance lock via `flock(LOCK_EX | LOCK_NB)` on `daemon.lock` (`0600`).
    - Liveness probe via `alive.fifo` (`0600`): daemon holds `alive.fifo` open with `O_RDONLY | O_NONBLOCK`. Clients probe liveness with `open("alive.fifo", O_WRONLY | O_NONBLOCK)` — returning `true` immediately on open, or `false` on `ENXIO`/`ENOENT` (zero stale PID files).
    - Wakeup queue via `submit.fifo` (`0600`): daemon opens `submit.fifo` with `O_RDWR` and blocks at `0%` idle CPU on `read()`. Clients write `<job_id>\n` (`<= 48` bytes `< PIPE_BUF` `512` bytes, guaranteeing atomic non-interleaved POSIX FIFO writes).
  - **Deadlock-Free Per-Job FIFO Handshake (`jobs/<job_id>/`, mode `0700`)**:
    - Client creates `jobs/<job_id>/`, atomically writes `req.bin` (`0600`), creates `out.fifo`, `err.fifo`, and `ctl.fifo` (`0600`), and opens all three read ends with `O_RDONLY | O_NONBLOCK` **before** writing `<job_id>\n` to `submit.fifo`.
    - Client uses `libc::poll` across `out.fifo`, `err.fifo`, and `ctl.fifo` concurrently to stream `out.fifo` -> `stdout`, `err.fifo` -> `stderr`, and read the final `StatusFrame` from `ctl.fifo`, removing `jobs/<job_id>/` on return.
    - Because client read ends are already open when `<job_id>\n` arrives, daemon `open(..., O_WRONLY | O_NONBLOCK)` on `out.fifo`, `err.fifo`, and `ctl.fifo` succeeds immediately without blocking the accept loop.
  - **Zero-Copy Foreground Streaming & `EPIPE` Disconnect Reaper**:
    - For `Opcode::ExecFg`, daemon passes `out.fifo` and `err.fifo` write-fds directly to `Command::stdout` and `Command::stderr` (`Stdio::from(File)`), streaming bytes directly through kernel pipe buffers with zero disk writes.
    - Daemon holds `ctl.fifo` write-fd open while waiting for child exit, timeout, cancel signal, or periodic `0x00` keepalive ping failure (`EPIPE`, since macOS XNU `fifofs` does not wake `poll(write_fd, POLLHUP)` on reader close). If the foreground client dies or receives `Ctrl+C`, `ctl.fifo` returns `EPIPE` and the daemon terminates `-pgid`. On completion, clients decode `StatusFrame` via `StatusFrame::try_decode_complete` and opportunistically drain non-blocking FIFOs without blocking on XNU empty-close `poll(POLLIN)` timeouts.
  - **`tmux`-Style Detached Background Sessions (`Opcode::ExecDetach`, `Logs`, `LogsFollow`, `Wait`, `Attach`, `Kill`)**:
    - `Opcode::ExecDetach` validates the command against `~/.saphan/config.toml` (enforcing unique `--name <label>` among active/queued detached sessions if supplied). When `after` is non-empty, it resolves the dependency job/session (failing immediately with `Rejected` if not found, or if the dependency already finished non-zero) and enters `Queued` state until the dependency exits `0`, at which point the daemon spawns it automatically (or marks it `Cancelled` if the dependency fails, times out, or is killed). When spawned, the child runs with `process_group(0)` and internal OS pipes, bounded by `detached_timeout` (default `2h`, or unlimited when `None`). Sessions tagged `service: true` are excluded from `--wait all` and `IDLE` calculation.
    - Background reader threads capture child `stdout`/`stderr` into a bounded `512 KiB` ring buffer (`VecDeque<u8>`) and fan out live chunks to any attached `Opcode::Attach` or `Opcode::LogsFollow` viewers (`out.fifo`). Retained finished session buffers stay inspectable via `--logs` and `--wait` (up to `32` recent finished sessions) before eviction.
    - `Opcode::LogsFollow` atomically slices the last `tail_lines` lines from the session ring buffer (`0` = full buffer) while subscribing the viewer channel under the same mutex lock so zero bytes are lost or duplicated between the tail snapshot and live stream. If the session is already finished, it flushes the tail slice and returns `StatusFrame::ok(exit_code)` immediately.
    - `Opcode::Wait` blocks on a daemon `Condvar` (`0%` idle CPU, zero polling) notified on every session state transition (and checks `ctl.fifo` `EPIPE` periodically so client `Ctrl+C` detaches safely without killing any session):
      - Single `<id|name>`: waits until that session finishes (or timeout expires); returns child exit code when finished, or `124` on timeout.
      - `any`: returns immediately if any non-service session has already finished since wait start or finishes during the wait (or immediately with `IDLE: true` if zero non-service sessions are active/queued); returns `0` on match or `124` on timeout.
      - `all`: waits until zero non-service sessions are active/queued (ignores `service: true` sessions); returns `0` on completion or `124` on timeout.
      - Writes a compact summary to `out.fifo`: `STATE`, `JOB`, `NAME`, `EXIT`, `ELAPSED`, `RUNNING` (non-service active/queued count), `IDLE` (`true|false`), and optional `TAIL` block (`tail_lines > 0`).
    - Pressing `Ctrl+C` during `saphan --attach`, `saphan --logs -f`, or `saphan --wait` closes the viewer's read fds (`EPIPE` on `out.fifo`/`ctl.fifo`) and detaches ONLY that viewer without killing the background session; `saphan --kill <id|name|all>` (or `--disable`) terminates the session's `-pgid` (and cancels matching `Queued` sessions).
  - **Thread-Safe Environment & `-pgid` Anti-Zombie Reaper**:
    - Worker threads never call `std::env::set_var`. Executables resolve explicitly against a deterministic host `PATH` (`/opt/homebrew/bin`, `/opt/homebrew/opt/rustup/bin`, `~/.cargo/bin`, `/usr/local/bin`, `~/.local/bin`, `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`) with `Stdin::null()`, `GIT_TERMINAL_PROMPT=0`, `SAPHAN_INTERNAL=1`, and validated `-e KEY=VAL` pairs.
    - Termination always signals `-pgid` (`SIGTERM` -> `3s` grace -> `SIGKILL`) followed by `child.wait()` so zero `<defunct>` zombies remain.
  - **Live Operator Monitor (`watch/<watch_id>.fifo`)**:
    - `saphan --watch` creates `watch/<watch_id>.fifo` (`0600`, opened `O_RDWR | O_NONBLOCK`) and prints live timestamped daemon events (`DENY`, `START`, `DETACH`, `QUEUE`, `EXIT`, `KILL`) until `Ctrl+C`, cleaning up its FIFO on exit; daemon writes with `O_WRONLY | O_NONBLOCK` and prunes stale `ENXIO` watcher FIFOs automatically.

## State Machine / Flow
- **Foreground Job**: `Submitted` (`req.bin` + open read FIFOs + `<job_id>\n`) -> `Validating` (TOML policy check; denied -> write error to `err.fifo` + `StatusFrame(126)`) -> `Running` (`process_group(0)`, direct `out.fifo`/`err.fifo` fds, `ctl.fifo` `0x00` `EPIPE` watch) -> `Terminating` (`-pgid` `SIGTERM` -> `3s` -> `SIGKILL` -> `wait()`) -> `Done` (`StatusFrame` on `ctl.fifo`).
- **Detached Session**: `Submitted` -> `Validating` -> (`Queued` if `after` is running ->) `DetachedRunning` (ring buffer + live `Attach`/`LogsFollow` fan-out; caller receives session ID and exits `0`) -> `Completed` | `TimedOut` | `Killed` | `Cancelled` (ring buffer retained for `--logs`/`--wait`; `Condvar::notify_all()` wakes `--wait` callers and triggers `--after` dependents).

## Interface & Data Contracts (Data-First — Lock Before Coding)

### Binary Frame Format (`src/ipc.rs`, Little-Endian, Zero JSON)
- **Primitives**: `u8`, `u32` (LE), `i32` (LE), `bool` (`0u8`/`1u8`), `str`/`bytes` encoded as `[u32 byte_len][utf8_bytes]`, `Vec<T>` encoded as `[u32 count][items...]`.
- **`req.bin` (`RequestFrame`)**:
  - Magic: `b"SAPH"` (`4` bytes) + Version: `3u8` + `Opcode` (`u8`):
    - `0x01` `ExecFg { target: String, cwd: String, timeout: String, env: Vec<(String, String)>, argv: Vec<String> }`
    - `0x02` `ExecDetach { name: String, after: String, service: bool, target: String, cwd: String, timeout: String, env: Vec<(String, String)>, argv: Vec<String> }`
    - `0x03` `Status`
    - `0x04` `Rules { target: String }`
    - `0x05` `Jobs`
    - `0x06` `Logs { selector: String, tail_lines: u32 }`
    - `0x07` `Attach { selector: String }`
    - `0x08` `Kill { selector: String }`
    - `0x09` `LogsFollow { selector: String, tail_lines: u32 }`
    - `0x0A` `Wait { selector: String, timeout: String, tail_lines: u32 }`
- **`ctl.fifo` (`StatusFrame`)**:
  - Magic: `b"SRES"` (`4` bytes) + `exit_code: i32` + `status_tag: u8` (`0=Ok`, `1=Rejected`, `2=TimedOut`, `3=Killed`, `4=Failed`) + `message: String`.
- **Exit Codes**: `124` `--wait` timeout; `126` policy/cwd/env/target rejection; `127` executable not found; `130` client interrupted; `137` command timeout, kill, or client-disconnect termination.

## Acceptance & Verification
- **Happy Path**: Concurrent `ExecFg` calls stream separated `stdout` and `stderr` with zero disk output files and exact exit codes; `ExecDetach` survives client exit, streams full backlog + live output to `Attach`, streams last `tail_lines` + live output to `LogsFollow`, chains `--after` jobs on exit `0`, excludes `--service` sessions from `--wait all` and `IDLE`, wakes `Wait` immediately on completion via `Condvar` (returning `STATE`/`EXIT`/`ELAPSED`/`RUNNING`/`IDLE`/`TAIL`), and stops cleanly on `Kill`; `alive.fifo` returns `false` (`ENXIO`) immediately after daemon stop.
- **Edge / Error Path**: Client crash/drop mid-`ExecFg` triggers `EPIPE` on `ctl.fifo` ping and reaps the child + background `sleep` grandchildren via `-pgid` within `< 3.5s` leaving zero survivors (`ESRCH`); `Ctrl+C` during `Attach`, `LogsFollow`, or `Wait` leaves detached sessions alive; failing `--after` dependency cancels queued dependent without spawning it; `--wait` timeout returns exit code `124` with current `RUNNING`/`IDLE` state.
- **Automated Command**: Run `cargo test ipc:: && cargo test daemon:: && cargo test launchd::`; MUST exit `0`.
