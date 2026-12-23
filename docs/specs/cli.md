---
title: "CLI Dispatcher, Session/Monitor Flags & Gemini App Skill"
status: active
owner: "cli"
tags: [spec, cli, sessions, watch, skill, sandbox]
synapses: ["ARCHITECTURE.md", "CONTEXT.md", "docs/specs/policy.md", "docs/specs/daemon.md"]
---

# Spec: CLI Dispatcher, Session/Monitor Flags & Gemini App Skill [ข้อกำหนดคำสั่ง CLI โหมดเซสชัน/มอนิเตอร์ และสกิลสำหรับ Gemini App]

- **Last Verified**: 2026-12-21

## Domain Vocabulary
- **Canonical Terms**:
  - **Direct Execution Mode**: `saphan [-d [--name <label>] [--after <id|name>] [--service]] [-t <dur>] [-C <dir>] [-e KEY=VAL]... [@<remote>] <cmd> [args...]` where all tokens starting at `<cmd>` pass verbatim without `saphan` flag interception.
  - **Operator Flag Mode**: Management and session flags (`--status`, `--enable`, `--disable`, `--ps`, `--logs`, `--wait`, `--attach`, `--kill`, `--watch`, `--rules`, `--init-config`, `--skill`, `--daemon`, `--version`, `--help`) parsed strictly before the first non-flag token or `--`.
  - **Single-Name Contract (No Aliases)**: Every flag has one canonical long name matching `oops` / Docker conventions (`--ps`, `--logs --tail`, `--wait`, `--attach`, `--kill`, `-C`/`--dir`). Legacy aliases (`--jobs`, `--cwd`, `--pwd`, `-n`) are removed.
- **Forbidden Synonyms**: Do not require a `run` subcommand (`saphan run ...`), never default an omitted `@<remote>` to a remote host, and never reuse `--daemon` for long-lived user services (`--daemon` is reserved for LaunchAgent; use `--service`).

## Ownership Matrix & Blast Radius (Swarm Contract)
- **`write_scope`**: `Cargo.toml`, `src/lib.rs`, `src/main.rs`, `src/cli.rs`, `tests/**`, `docs/howto/gemini-skill/SKILL.md`, `docs/howto/saphan-orchestrator-skill/SKILL.md`, `docs/specs/cli.md`
- **`read_only`**: `CONTEXT.md`, `ARCHITECTURE.md`, `docs/specs/policy.md`, `docs/specs/daemon.md`, `src/policy.rs`, `src/ipc.rs`, `src/daemon.rs`, `src/launchd.rs`
- **Inbound Callers**: Sandboxed AI agents (Gemini App) and macOS operators invoking `saphan` from terminal/`tmux` shells or `launchd`.
- **Outbound Dependencies**: `src/policy.rs`, `src/ipc.rs`, `src/daemon.rs`, `src/launchd.rs`.
- **`interface_contract`**: `saphan` CLI argument grammar (single-name flags, zero aliases), separated `stdout`/`stderr` streaming, live table refresh (`--ps -f`), tail-follow log streaming (`--logs -f`), zero-token blocking wait (`--wait`), dependency chaining (`--after`), service tagging (`--service`), exit status relay, concise agent-friendly `-h`, and `SKILL.md` assets.
- **`verify_cmd`**: `cargo test && cargo clippy --all-targets -- -D warnings`

## Scope & Domain Rules
- **Purpose**: Parses `std::env::args_os()` without mangling wrapped command flags, dispatches foreground or detached execution requests and operator actions over `/tmp/saphan-<uid>/` FIFOs, relays separated `stdout`/`stderr` streams and exact child exit codes, and provides the `saphan` skill assets for Gemini App's Skills Manager.
- **Invariants**:
  - **Stop-at-First-Positional Parsing**:
    - Leading flags beginning with `-` are interpreted by `saphan` ONLY before the first positional token (`@<remote>` or `<cmd>`) or `--`.
    - Once `<cmd>` is reached (or after `@<remote>`), every remaining argument (such as `-l`, `-i`, `-d`, `-f`, `--force`, `--help`) belongs strictly to `<cmd>`.
    - Execution modifiers `-d`/`--detach`, `--name <label>`, `--after <id|name>`, `--service` (all valid only with `-d`), `-t`/`--timeout <dur>`, `-C`/`--dir <dir>`, and repeatable `-e KEY=VAL`/`--env KEY=VAL` may appear before `@<remote>` / `<cmd>`.
    - Unknown leading flags or removed aliases (`--jobs`, `--cwd`, `--pwd`) before `<cmd>` fail fast with exit code `2` and a one-line usage hint showing the canonical flag.
  - **Default Local Target Guarantee**: Omitting `@<remote>` (`saphan ls -l`, `saphan oops ps -a`) ALWAYS sets `target = ""` (`hosts.local` on the workstation Mac) and never routes to any remote server.
  - **Daemon-Backed `--status`, `--rules`, `--ps`, `--logs`, `--wait`, `--attach`, `--kill`**:
    - When `is_daemon_alive(ipc_dir)` is true (`alive.fifo` probe), all inspection and session commands query the live daemon directly via FIFO opcodes (`Status`, `Rules`, `Jobs`, `Logs`, `LogsFollow`, `Wait`, `Attach`, `Kill`), working seamlessly inside `$HOME`-remapped sandboxes without reading `~/.saphan/config.toml` from the client.
    - `saphan --ps -f` (`--follow`) runs a client-side `1s` live refresh loop over `RequestFrame::Jobs`: on an interactive TTY (`isatty(STDOUT_FILENO)`), it redraws the table flicker-free in place using ANSI cursor-home and line-clear sequences (`\x1b[H`, `\x1b[K`, `\x1b[J`) with a live header timestamp and `IDLE` / `RUNNING` summary, automatically surviving daemon restarts (`[daemon stopped — waiting for saphan --enable...]`) and exiting `0` within `50ms` on `Ctrl+C` without killing active jobs; on non-TTY stdout, it prints plain timestamped snapshots without ANSI cursor escapes.
    - `saphan --logs` accepts `<id|name>`, `--tail <lines>` / `--tail=<lines>` (default `100`, `0` = full buffer), and `-f` / `--follow` in any order after `--logs`. With `-f`/`--follow`, it dispatches `RequestFrame::LogsFollow` to stream the last `N` buffered lines followed by live output until the session exits or `Ctrl+C` detaches the viewer safely.
    - `saphan --wait <id|name|any|all> [-t <dur>] [--tail <lines>]` blocks inside the daemon via `Condvar` (`0%` idle CPU, zero polling) until the matching session(s) terminate or `<dur>` expires (default unlimited / `0`). It prints a compact single-turn summary (`STATE`, `JOB`, `NAME`, `EXIT`, `ELAPSED`, `RUNNING`, `IDLE`, and optional `TAIL` block defaulting to `40` lines when `--tail` is omitted; `0` omits tail). `RUNNING` and `IDLE` exclude `--service` sessions so long-lived dev servers never block `--wait all` or falsely keep `IDLE=false`.
    - When the daemon is stopped, `--status` reports `stopped` (exit `0`) and `--rules` falls back to loading `~/.saphan/config.toml` directly on the host when accessible.
  - **Agent-Friendly `-h` Layout**:
    - `saphan -h` / `--help` stays concise and scannable with sections: `USAGE`, `EXECUTION MODIFIERS`, `SESSION & MONITOR FLAGS`, `DAEMON & POLICY FLAGS`, `EXIT CODES`, `GOTCHAS`, and `EXAMPLES`.
    - CLI parse errors emit the exact one-line syntax hint for the misused flag to `stderr` with exit code `2` so agents self-correct without an extra `--help` turn.
  - **Gemini App Skill (`docs/howto/gemini-skill/SKILL.md` & `docs/howto/saphan-orchestrator-skill/SKILL.md`)**: Keep workflow strategy (when to wait inline `<= 55s` via `saphan --wait any -t 50s`, `75%` `create_one_off` scheduling, `RequiresNetworkAccess: false`, `Cwd` in `allowed_dirs`) in `SKILL.md` rather than bloating `-h`.

## Interface & Data Contracts (Data-First — Lock Before Coding)

### CLI Grammar (`saphan`)
- `saphan [-t <dur>] [-C <dir>] [-e KEY=VAL]... <cmd> [args...]` — Foreground execution on `hosts.local` (streams `stdout` & `stderr` separately, relays exit code).
- `saphan [-t <dur>] [-C <dir>] [-e KEY=VAL]... @<remote> <cmd> [args...]` — Foreground execution on `hosts.<remote>` over multiplexed SSH.
- `saphan -d [--name <label>] [--after <id|name>] [--service] [-t <dur>] [-C <dir>] [-e KEY=VAL]... [@<remote>] <cmd> [args...]` — Start a `tmux`-style detached background session in the daemon and print `<job_id>` (`<label>`).
  - `-t, --timeout <dur>` (or `--timeout=<dur>`): Override command timeout (`30s`, `10m`, `6h`, or `0` for unlimited when permitted by policy `max`/`detached_max`).
  - `-C, --dir <dir>` (or `--dir=<dir>`): Override working directory instead of `current_dir()` (validated against policy `allowed_dirs`).
  - `--after <id|name>` (or `--after=<id|name>`): Queue behind an existing job; daemon starts this job only if the dependency exits `0`, otherwise marks it `cancelled`.
  - `--service`: Tag session as long-running service (excluded from `--wait all` and `IDLE` calculation).
- `saphan --logs [-f|--follow] [--tail <lines>] <id|name>` (flags accepted before or after `<id|name>`) — Print buffered output from a running or recently finished detached session (default `100` lines; `0` prints the full `512 KiB` ring buffer), optionally following live output like `tail -f` (`Ctrl+C` detaches without killing the session).
- `saphan --wait [-t <dur>] [--tail <lines>] <id|name|any|all>` (flags accepted before or after selector) — Block until target job(s) finish or timeout expires (prints `STATE`, `JOB`, `NAME`, `EXIT`, `ELAPSED`, `RUNNING`, `IDLE`, and `TAIL`; `Ctrl+C` detaches without killing any job).
  - Exit codes: single target returns child exit code when completed; `any`/`all` returns `0` when matched target(s) finish; timeout returns `124`.
- `saphan --attach <id|name>` — Stream full `512 KiB` buffered backlog + live output of a running detached session (`Ctrl+C` detaches without killing the session).
- `saphan --ps [-f|--follow]` — List active foreground jobs, queued jobs, detached sessions, and services (`JOB ID`, `NAME`, `MODE`, `PID`, `TARGET`, `STATE`, `ELAPSED`, `COMMAND`, plus `RUNNING`/`IDLE` summary), or refresh the table live in place every `1s` when `-f`/`--follow` is passed.
- `saphan --kill <id|name|all>` (or `--kill=...`) — Terminate matching active job(s), queued job(s), or detached session(s) via `-pgid`.
- `saphan --watch` — Stream live command execution and policy rejection events in real time (ideal for a dedicated host `tmux` pane).
- `saphan [--status]` — Print daemon status (`running`/`stopped`), PID, version, policy path/source/validity, and active fg/detached counts.
- `saphan --rules [@<remote>]` — Display effective resolved rules for all hosts or one target (`local` or `@<remote>`).
- `saphan --enable` — Write `~/Library/LaunchAgents/com.noyzilla.saphan.plist` and start daemon via `launchctl`.
- `saphan --disable` — Terminate active jobs/sessions, bootout/remove LaunchAgent plist, and clean `/tmp/saphan-<uid>/`.
- `saphan --init-config [--force|-f]` — Write starter `~/.saphan/config.toml` with mode `0600`.
- `saphan --skill [saphan|saphan-orchestrator|--list]` — Print the embedded `SKILL.md` (`include_str!`) to `stdout` (`saphan` by default, or `saphan-orchestrator`, or `--list`) and exit `0`.
- `saphan --daemon` — Foreground daemon loop invoked by `launchd`.
- `saphan -V | --version` — Print `saphan <version>`.
- `saphan -h | --help` — Print concise, agent-friendly CLI reference, exit codes, gotchas, and examples.
- `saphan -- [@<remote>] <cmd> [args...]` — Explicit end-of-flags delimiter.

### Exit Codes
- `0` — Success (or `--wait any`/`--wait all` matched completion, or `Ctrl+C` detached from `--ps -f`, `--logs -f`, `--attach`).
- `2` — CLI usage error (unknown flag, removed alias, missing argument).
- `124` — `--wait` timeout elapsed before target completed.
- `126` — Policy/cwd/env/target rejection.
- `127` — Executable not found.
- `130` — Client interrupted (`Ctrl+C`).
- `137` — Killed or command timeout termination.

## Acceptance & Verification
- **Happy Path**: `saphan curl -i https://myapp.web.oops/health` passes `-i` to `curl`; `saphan -d --name build cargo build` and `saphan -d --name test --after build cargo test` chain cleanly; `saphan -d --service --name web python3 -m http.server` is excluded from `--wait all` and `IDLE`; `saphan --ps -f` refreshes in place; `saphan --logs api --tail 20 -f` streams last `20` lines followed by live chunks; `saphan --wait any -t 50s --tail 30` returns compact summary with `IDLE`/`RUNNING`.
- **Edge / Error Path**: `saphan --bogus ls`, `saphan --jobs`, `saphan --pwd /tmp ls`, `saphan --logs -f` (missing selector), `saphan --wait` (missing selector), `saphan --name foo ls`, `saphan --after foo ls`, and `saphan --service ls` (without `-d`) all exit `2` with one-line usage hints; `Ctrl+C` during `--ps -f`, `--logs <name> -f`, `--attach <name>`, or `--wait` leaves underlying detached sessions alive.
- **Automated Command**: Run `cargo test && cargo clippy --all-targets -- -D warnings`; MUST exit `0`.
