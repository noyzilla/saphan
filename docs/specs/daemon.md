---
title: "Pure Named-Pipe (mkfifo) Stream IPC, Detached Sessions, Slot Queues & LaunchAgent"
status: active
owner: "daemon"
tags: [spec, daemon, ipc, mkfifo, stream, sessions, queues, watch, macos, launchd, pgid]
synapses: ["ARCHITECTURE.md", "CONTEXT.md", "docs/specs/policy.md", "docs/specs/cli.md"]
---

# Spec: Pure Named-Pipe (`mkfifo`) Stream IPC, Detached Sessions, Slot Queues & LaunchAgent [ข้อกำหนดระบบท่อสตรีม FIFO เซสชันเบื้องหลัง ระบบคิว และ Daemon บน macOS]

- **Last Verified**: 2027-01-01

## Domain Vocabulary
- **Canonical Terms**:
  - **FIFO Runtime Dir**: The per-user `0700` runtime directory at `/tmp/saphan-<uid>/` containing `daemon.lock`, `alive.fifo`, `submit.fifo`, `jobs/<job_id>/`, and `watch/` — zero Unix sockets and zero JSON files.
  - **Detached Session (`DetachedSessionEntry`)**: A background `-pgid` process started via `-d`/`--detach` or `saphan queue run` supervised across turns by the daemon with a `512 KiB` in-memory output ring buffer for `--logs`, `--logs -f` (`LogsFollow`), `--wait` (`Wait`), and live `--attach` streaming.
  - **Execution Queue (`QueueState`)**: A slot-bounded work-stealing queue (`default` built-in with `1` slot, plus `[queues.<name>]` from `config.toml` or runtime `QueueCreate` overrides) managing `pending: VecDeque<String>`, `running: BTreeMap<u32, String>`, and `paused: bool`.
  - **Dependency Failure Policy (`DepFailPolicy`)**: `Cancel` (cascade-cancels `--after` dependents with exit code `125` when upstream fails/is killed) or `Hold` (requires `--after <name>`; holds downstream jobs as `held(<name>)` / transitive `held(after=<dep>)` without blocking ready siblings and auto-rebinds when a new session with `--name <name>` is submitted).
  - **Service Session (`service: true`)**: A detached session tagged `--service` indicating it is intentionally long-running (e.g. dev server). Excluded from `--wait all` and `IDLE` calculation.
  - **Watch Stream (`WatchSubscriber`)**: An operator FIFO at `/tmp/saphan-<uid>/watch/<watch_id>.fifo` receiving live execution, queue, and policy-rejection events for `saphan --watch`.
- **Forbidden Synonyms**: Do not use Unix domain sockets (`AF_UNIX`), JSON request/response polling (`serde_json`), periodic `.hb` heartbeat touch loops, or global `std::env::set_var` mutations.

## Ownership Matrix & Blast Radius (Swarm Contract)
- **`write_scope`**: `src/ipc.rs`, `src/daemon.rs`, `src/launchd.rs`, `docs/specs/daemon.md`
- **`read_only`**: `CONTEXT.md`, `ARCHITECTURE.md`, `docs/specs/policy.md`, `src/policy.rs`, `src/ssh.rs`
- **Inbound Callers**: `src/cli.rs` (`is_daemon_alive`, `execute_request`, `watch_events`, `run_daemon`, `enable_launchd`, `disable_launchd`).
- **Outbound Dependencies**: Rust standard library (`std::process::Command`, `std::os::unix::process::CommandExt`, `std::thread`, `std::fs`, `std::collections::VecDeque`), `libc` (`mkfifo`, `open`, `poll`, `flock`, `kill`, `geteuid`, `O_NONBLOCK`, `ENXIO`, `SIGTERM`, `SIGKILL`), OpenSSH (`ssh`), macOS `launchctl`.
- **`interface_contract`**: `/tmp/saphan-<uid>/` FIFO & binary-frame protocol v4 (`RequestFrame`, `StatusFrame`), `run_daemon`, `execute_request`, `watch_events`, and `com.noyzilla.saphan` LaunchAgent lifecycle.
- **`verify_cmd`**: `cargo test ipc:: && cargo test daemon:: && cargo test launchd::`

## Scope & Domain Rules
- **Purpose**: Bridges structured requests, real-time separated `stdout`/`stderr` byte streams, detachable `tmux`-style background sessions, slot-managed work-stealing queues, and live operator `--watch` feeds across `/tmp/saphan-<uid>/` using kernel Named Pipes (`mkfifo`) with zero `socket()` syscalls, `0%` idle CPU, and zombie-free `-pgid` reaping.
- **Invariants**:
  - **Runtime Directory & FIFO Integrity (`/tmp/saphan-<uid>/`)**:
    - Verified via `symlink_metadata` before daemon startup and every client request: real directory (never a symlink), owned by `geteuid()`, mode `0700` (`mode & 0o077 == 0`).
    - Single-instance lock via `flock(LOCK_EX | LOCK_NB)` on `daemon.lock` (`0600`).
    - Liveness probe via `alive.fifo` (`0600`): daemon holds `alive.fifo` open with `O_RDONLY | O_NONBLOCK`. Clients probe liveness with `open("alive.fifo", O_WRONLY | O_NONBLOCK)` — returning `true` immediately on open, or `false` on `ENXIO`/`ENOENT`.
    - Wakeup queue via `submit.fifo` (`0600`): daemon opens `submit.fifo` with `O_RDWR` and blocks at `0%` idle CPU on `poll`/`read`. Clients write `<job_id>\n` (`< PIPE_BUF` `512` bytes, atomic POSIX FIFO write).
  - **Deadlock-Free Per-Job FIFO Handshake (`jobs/<job_id>/`, mode `0700`)**:
    - Client creates `jobs/<job_id>/`, atomically writes `req.bin` (`0600`), creates `out.fifo`, `err.fifo`, and `ctl.fifo` (`0600`), and opens all three read ends with `O_RDONLY | O_NONBLOCK` **before** writing `<job_id>\n` to `submit.fifo`.
    - Client polls `out.fifo`, `err.fifo`, and `ctl.fifo` concurrently, streaming separated `stdout`/`stderr` and decoding the final `StatusFrame` from `ctl.fifo`, cleaning up `jobs/<job_id>/` on drop.
  - **Foreground Streaming, Tee Ring Buffer & `EPIPE` Disconnect Reaper (`ExecFg`)**:
    - `ExecFg` tees child `stdout`/`stderr` to both `out.fifo`/`err.fifo` and a read-only `log_entry` ring buffer so active foreground jobs are inspectable via `--ps`, `--logs`, and `--logs -f`.
    - Periodic `0x00` pings on `ctl.fifo` detect client disconnects (`EPIPE`) and reap `-pgid` immediately.
  - **Detached Sessions, Latest-Name Resolution & Synchronous Kill Drain**:
    - Session `--name` and queue names must match `[a-zA-Z0-9._-]` without a leading `-`, and `--name` must be unique among active (`!finished`) detached/queued/held sessions.
    - Session lookup (`find_detached`) searches `detached_order` **newest-first**, prioritizing exact `job_id`, then active exact `--name`, then newest finished exact `--name`, then `job_id` prefixes — ensuring `--logs <name>`, `--wait <name>`, and `--after <name>` always resolve to the latest run after a job name is re-submitted, without colliding with hex `job_id` prefixes.
    - `Kill` and `QueueDestroy` immediately signal `SIGTERM` to `-pgid` (`only when pgid > 0` — never calling `kill(0, SIGTERM)` on unspawned `pgid == 0` queued entries) and wait on the state `Condvar` (bounded by `KILL_GRACE_PERIOD + 500ms`) until targeted entries finish before returning, eliminating `--name` reuse races on consecutive commands.
  - **Two-Pass Slot-Centric Work-Stealing Queue Scheduler (`dispatch_queues`)**:
    - Queue existence: `"default"` always exists (`slots = 1` default, resizable via `[queues.default]` or `QueueCreate`); any other queue name must exist in `PolicyConfig.queues` or `SharedState.runtime_queues`, else fail-fast (`exit 126`).
    - Queue insertion (`insert`): empty appends to back; `1..=pending.len()+1` inserts at 1-based position; `before:<sel>` / `after:<sel>` inserts relative to a pending entry in the same queue (exact ID/name before prefix; out-of-range/missing fails fast `exit 126`).
    - Dependency cycle guard: rejects self or transitive `--after` cycles at submit time (`exit 126`).
    - **Pass 1 (Fixed-Point Sweep Across All Queues, Including Full or Paused)**:
      - Removes killed/cancelled pending entries (`exit 137`).
      - Resolves finished `--after` dependencies: `exit == 0` clears `dep` (`queued`); `exit != 0` either cascade-cancels (`DepFailPolicy::Cancel`, `exit 125`) or transitions to `held(<after_name>)` (`DepFailPolicy::Hold`), propagating transitive `held(after=<dep>)` to downstream waiters and restoring `queued(after=<dep>)` automatically when `<after_name>` is re-submitted (`rebind_held_dependents`).
    - **Pass 2 (Per Non-Paused Queue, `cap = runtime_queues[q] ?? policy.queue_slots(q)`)**:
      1. **Exact slot match first**: across free slots `s` in `0..cap` (ascending), dispatch the first ready pending job (`!finished && dep.is_none() && !held`) with `requested_slot == s` (skipping over `--after`-blocked jobs without head-of-line blocking).
      2. **Work-steal fallback**: for remaining free slots, dispatch the ready pending job minimizing `(requested_slot, pending_idx)` (allowing idle slot `1` to steal default `slot 0` work, shrinking `slots` gracefully without killing running higher slots, and treating high numbers like `slot = 1000` as low-priority background work).
    - **Queue Lifecycle (`QueueList`, `QueueCreate`, `QueuePause`, `QueueResume`, `QueueDestroy`)**:
      - `QueueCreate { name, slots }` (`slots >= 1`) creates or resizes runtime capacity and triggers `dispatch_queues`.
      - `QueuePause` / `QueueResume` toggles `paused` (`paused` queues let currently running jobs finish while holding new dispatches; `--ps` appends `PAUSED: <names>`).
      - `QueueDestroy` rejects `"default"` (`exit 126`), kills all running and pending jobs in `<name>`, removes runtime/queue state, notes if `[queues.<name>]` remains in `config.toml`, and triggers `dispatch_queues`.
  - **Progress-Aware `IDLE` & Deadlock-Free `--wait`**:
    - `--ps` reports mutually exclusive non-service `RUNNING`, `QUEUED`, and `HELD` counts plus `SERVICES` and `IDLE`.
    - `IDLE` (`non_service_progressing_count() == 0`) and `--wait all` ignore `--service` sessions, `held(...)` chains, and pending jobs sitting in `paused` queues (while still waiting for any job already `"running"` inside a paused queue to finish), preventing infinite deadlocks on non-runnable state.

## Interface & Data Contracts (Data-First — Lock Before Coding)

### Binary Frame Format (`src/ipc.rs`, Protocol v4, Little-Endian, Zero JSON)
- **Primitives**: `u8`, `u32` (LE), `i32` (LE), `bool` (`0u8`/`1u8`), `str`/`bytes` (`[u32 byte_len][utf8_bytes]`), `Vec<T>` (`[u32 count][items...]`).
- **`req.bin` (`RequestFrame`)**:
  - Magic: `b"SAPH"` (`4` bytes) + Version: `4u8` + `Opcode` (`u8`):
    - `0x01` `ExecFg { target, cwd, timeout, env, argv }`
    - `0x02` `ExecDetach { name, after, on_dep_fail, queue, slot: u32, insert, service: bool, target, cwd, timeout, env, argv }`
    - `0x03` `Status`
    - `0x04` `Rules { target }`
    - `0x05` `Jobs { all: bool, width: u16, color: bool }`
    - `0x06` `Logs { selector, tail_lines: u32 }`
    - `0x07` `Attach { selector }`
    - `0x08` `Kill { selector }`
    - `0x09` `LogsFollow { selector, tail_lines: u32 }`
    - `0x0A` `Wait { selector, timeout, tail_lines: u32 }`
    - `0x0B` `QueueCreate { name, slots: u32 }`
    - `0x0C` `QueueDestroy { name }`
    - `0x0D` `QueuePause { name }`
    - `0x0E` `QueueResume { name }`
    - `0x0F` `QueueList`
- **`ctl.fifo` (`StatusFrame`)**:
  - Magic: `b"SRES"` (`4` bytes) + `exit_code: i32` + `status_tag: u8` (`0=Ok`, `1=Rejected`, `2=TimedOut`, `3=Killed`, `4=Failed`) + `message: String`.
- **Exit Codes**: `124` `--wait` timeout; `125` `--after` dependency failed (`--on-dep-fail cancel`); `126` policy/cwd/env/target/queue/cycle/insert rejection; `127` executable not found; `130` client interrupted; `137` command timeout, kill, queue destroy, or client-disconnect termination.

## Acceptance & Verification
- **Happy Path**: `ExecFg` streams separated `stdout`/`stderr` and supports read-only `--logs`; `ExecDetach` and `saphan queue` enforce slot concurrency, exact-slot preference + `(slot, pos)` work-stealing, non-blocking `--after` skip, `--insert` positioning, `--on-dep-fail cancel|hold` with transitive hold and `--name` auto-rebinding, `QueueList`/`QueueCreate`/`QueuePause`/`QueueResume`/`QueueDestroy`, and race-free `--name` reuse right after `Kill`.
- **Edge / Error Path**: Unknown queues, `slots = 0`, `QueueDestroy("default")`, out-of-range `--insert`, `--after` cycles, and `-`-prefixed names reject fast; `terminate_all_jobs`, `Kill`, and `QueueDestroy` guard `pgid > 0` before `-pgid` signaling; `--wait all` completes cleanly without hanging on `--service`, `held(...)`, or paused pending queues.
- **Automated Command**: Run `cargo test ipc:: && cargo test daemon:: && cargo test launchd::`; MUST exit `0`.
