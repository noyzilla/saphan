---
title: "CLI Dispatcher, Session/Monitor Flags & Gemini App Skill"
status: active
owner: "cli"
tags: [spec, cli, sessions, watch, skill, sandbox]
synapses: ["ARCHITECTURE.md", "CONTEXT.md", "docs/specs/policy.md", "docs/specs/daemon.md"]
---

# Spec: CLI Dispatcher, Session/Monitor Flags & Gemini App Skill [ข้อกำหนดคำสั่ง CLI โหมดเซสชัน/มอนิเตอร์ และสกิลสำหรับ Gemini App]

- **Last Verified**: 2026-12-14

## Domain Vocabulary
- **Canonical Terms**:
  - **Direct Execution Mode**: `saphan [-d [--name <label>]] [-e KEY=VAL]... [@<remote>] <cmd> [args...]` where all tokens starting at `<cmd>` pass verbatim without `saphan` flag interception.
  - **Operator Flag Mode**: Management and session flags (`--status`, `--enable`, `--disable`, `--jobs`/`--ps`, `--logs`, `--attach`, `--kill`, `--watch`, `--rules`, `--init-config`, `--skill`, `--daemon`, `--version`, `--help`) parsed strictly before the first non-flag token or `--`.
- **Forbidden Synonyms**: Do not require a `run` subcommand (`saphan run ...`) and never default an omitted `@<remote>` to a remote host.

## Ownership Matrix & Blast Radius (Swarm Contract)
- **`write_scope`**: `Cargo.toml`, `src/lib.rs`, `src/main.rs`, `src/cli.rs`, `tests/**`, `docs/howto/gemini-skill/SKILL.md`, `docs/specs/cli.md`
- **`read_only`**: `CONTEXT.md`, `ARCHITECTURE.md`, `docs/specs/policy.md`, `docs/specs/daemon.md`, `src/policy.rs`, `src/ipc.rs`, `src/daemon.rs`, `src/launchd.rs`
- **Inbound Callers**: Sandboxed AI agents (Gemini App) and macOS operators invoking `saphan` from terminal/`tmux` shells or `launchd`.
- **Outbound Dependencies**: `src/policy.rs`, `src/ipc.rs`, `src/daemon.rs`, `src/launchd.rs`.
- **`interface_contract`**: `saphan` CLI argument grammar, separated `stdout`/`stderr` streaming, live table refresh (`--jobs -f`), tail-follow log streaming (`--logs -f`), exit status relay, and `docs/howto/gemini-skill/SKILL.md`.
- **`verify_cmd`**: `cargo test && cargo clippy --all-targets -- -D warnings`

## Scope & Domain Rules
- **Purpose**: Parses `std::env::args_os()` without mangling wrapped command flags, dispatches foreground or detached execution requests and operator actions over `/tmp/saphan-<uid>/` FIFOs, relays separated `stdout`/`stderr` streams and exact child exit codes, and provides the `saphan` skill asset for Gemini App's Skills Manager.
- **Invariants**:
  - **Stop-at-First-Positional Parsing**:
    - Leading flags beginning with `-` are interpreted by `saphan` ONLY before the first positional token (`@<remote>` or `<cmd>`) or `--`.
    - Once `<cmd>` is reached (or after `@<remote>`), every remaining argument (such as `-l`, `-i`, `-d`, `-f`, `--force`, `--help`) belongs strictly to `<cmd>`.
    - Execution modifiers `-d`/`--detach`, `--name <label>` (valid with `-d`), `-t`/`--timeout <dur>`, `-C`/`--cwd`/`--pwd <dir>`, and repeatable `-e KEY=VAL`/`--env KEY=VAL` may appear before `@<remote>` / `<cmd>`.
    - Unknown leading flags before `<cmd>` fail fast with exit code `2` and a usage hint.
  - **Default Local Target Guarantee**: Omitting `@<remote>` (`saphan ls -l`, `saphan oops ps -a`) ALWAYS sets `target = ""` (`hosts.local` on the workstation Mac) and never routes to any remote server.
  - **Daemon-Backed `--status`, `--rules`, `--jobs`, `--logs`, `--attach`, `--kill`**:
    - When `is_daemon_alive(ipc_dir)` is true (`alive.fifo` probe), all inspection and session commands query the live daemon directly via FIFO opcodes (`Status`, `Rules`, `Jobs`, `Logs`, `LogsFollow`, `Attach`, `Kill`), working seamlessly inside `$HOME`-remapped sandboxes without reading `~/.saphan/config.toml` from the client.
    - `saphan --jobs -f` (`--follow`, or `--ps -f` / `--ps --follow`) runs a client-side `1s` live refresh loop over `RequestFrame::Jobs`: on an interactive TTY (`isatty(STDOUT_FILENO)`), it redraws the table flicker-free in place using ANSI cursor-home and line-clear sequences (`\x1b[H`, `\x1b[K`, `\x1b[J`) with a live header timestamp, automatically surviving daemon restarts (`[daemon stopped — waiting for saphan --enable...]`) and exiting `0` within `50ms` on `Ctrl+C` without killing active jobs; on non-TTY stdout, it prints plain timestamped snapshots without ANSI cursor escapes.
    - `saphan --logs` accepts `<id|name>`, `-n <lines>` / `--lines=<lines>` (default `100`, `0` = full buffer), and `-f` / `--follow` in any order after `--logs`. With `-f`/`--follow`, it dispatches `RequestFrame::LogsFollow` to stream the last `N` buffered lines followed by live output until the session exits or `Ctrl+C` detaches the viewer safely.
    - When the daemon is stopped, `--status` reports `stopped` (exit `0`) and `--rules` falls back to loading `~/.saphan/config.toml` directly on the host when accessible.
  - **Gemini App Skill (`docs/howto/gemini-skill/SKILL.md`)**: Concise portable skill designed for Gemini App Skills Manager instructing sandboxed macOS turns to route host toolchain/build/test/script/network/SSH commands (`go`, `cargo`, `npm`, `pnpm`, `bun`, `python`, `uv`, `make`, `bash`/`sh` scripts, `git`, `gh`, `curl`, `ssh`, `oops`, detached sessions `-d --name`, and `@<remote>`) through `saphan` with `RequiresNetworkAccess: false`, explicit workspace `Cwd` in `allowed_dirs`, interpreter invocation for repo scripts (no `./scripts/...`), and pre-command `--timeout` / `--cwd` overrides.

## Interface & Data Contracts (Data-First — Lock Before Coding)

### CLI Grammar (`saphan`)
- `saphan [-t <dur>] [-C <dir>] [-e KEY=VAL]... <cmd> [args...]` — Foreground execution on `hosts.local` (streams `stdout` & `stderr` separately, relays exit code).
- `saphan [-t <dur>] [-C <dir>] [-e KEY=VAL]... @<remote> <cmd> [args...]` — Foreground execution on `hosts.<remote>` over multiplexed SSH.
- `saphan -d [--name <label>] [-t <dur>] [-C <dir>] [-e KEY=VAL]... [@<remote>] <cmd> [args...]` — Start a `tmux`-style detached background session in the daemon and print `<job_id>` (`<label>`).
  - `-t, --timeout <dur>` (or `--timeout=<dur>`): Override command timeout (`30s`, `10m`, `6h`, or `0` for unlimited when permitted by policy `max`/`detached_max`).
  - `-C, --cwd, --pwd <dir>` (or `--cwd=<dir>`, `--pwd=<dir>`): Override working directory instead of `current_dir()` (validated against policy `allowed_dirs`).
- `saphan --logs [-f|--follow] [-n <lines>] <id|name>` (flags accepted before or after `<id|name>`) — Print buffered output from a running or recently finished detached session (default `100` lines), optionally following live output like `tail -n N -f` (`Ctrl+C` detaches without killing the session).
- `saphan --attach <id|name>` — Stream full `512 KiB` buffered backlog + live output of a running detached session (`Ctrl+C` detaches without killing the session).
- `saphan --jobs [-f|--follow]` (alias `--ps [-f|--follow]`) — List active foreground jobs and detached sessions (`JOB ID`, `NAME`, `MODE`, `PID`, `TARGET`, `STATE`, `ELAPSED`, `COMMAND`), or refresh the table live in place every `1s` when `-f`/`--follow` is passed.
- `saphan --kill <id|name|all>` (or `--kill=...`) — Terminate matching active job(s) or detached session(s) via `-pgid`.
- `saphan --watch` — Stream live command execution and policy rejection events in real time (ideal for a dedicated host `tmux` pane).
- `saphan [--status]` — Print daemon status (`running`/`stopped`), PID, version, policy path/source/validity, and active fg/detached counts.
- `saphan --rules [@<remote>]` — Display effective resolved rules for all hosts or one target (`local` or `@<remote>`).
- `saphan --enable` — Write `~/Library/LaunchAgents/com.noyzilla.saphan.plist` and start daemon via `launchctl`.
- `saphan --disable` — Terminate active jobs/sessions, bootout/remove LaunchAgent plist, and clean `/tmp/saphan-<uid>/`.
- `saphan --init-config [--force|-f]` — Write starter `~/.saphan/config.toml` with mode `0600`.
- `saphan --skill [saphan|saphan-orchestrator|--list]` — Print the embedded `SKILL.md` (`include_str!`) to `stdout` (`saphan` by default, or `saphan-orchestrator`, or `--list`) and exit `0` so machines with only `/usr/local/bin/saphan` installed can register Gemini App skills offline without cloning the repository.
- `saphan --daemon` — Foreground daemon loop invoked by `launchd`.
- `saphan -V | --version` — Print `saphan <version>`.
- `saphan -h | --help` — Print comprehensive CLI reference and TOML examples.
- `saphan -- [@<remote>] <cmd> [args...]` — Explicit end-of-flags delimiter.

## Acceptance & Verification
- **Happy Path**: `saphan curl -i https://myapp.web.oops/health` passes `-i` to `curl`; `saphan -d --name web python3 -m http.server` detaches cleanly while `saphan oops up -d` passes `-d` verbatim to `oops`; `saphan --jobs -f` and `saphan --ps --follow` parse into live table refresh mode; `saphan --logs api -f -n 20` and `saphan --logs -f api` both stream the last `20` lines followed by live chunks.
- **Edge / Error Path**: `saphan --bogus ls` exits `2`; `saphan --jobs --bogus` exits `2`; `saphan --logs -f` without `<id|name>` exits `2`; `saphan --name foo ls` without `-d` exits `2`; pressing `Ctrl+C` during `--jobs -f` or `--logs <name> -f` exits cleanly without terminating the underlying detached session.
- **Automated Command**: Run `cargo test && cargo clippy --all-targets -- -D warnings`; MUST exit `0`.
