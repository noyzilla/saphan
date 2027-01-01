---
title: "CLI Dispatcher, Queue Subcommands, Session/Monitor Flags & Gemini App Skill"
status: active
owner: "cli"
tags: [spec, cli, queues, sessions, watch, skill, sandbox]
synapses: ["ARCHITECTURE.md", "CONTEXT.md", "docs/specs/policy.md", "docs/specs/daemon.md"]
---

# Spec: CLI Dispatcher, Queue Subcommands, Session/Monitor Flags & Gemini App Skill [ข้อกำหนดคำสั่ง CLI ซับคอมมานด์คิว โหมดเซสชัน/มอนิเตอร์ และสกิลสำหรับ Gemini App]

- **Last Verified**: 2027-01-01

## Domain Vocabulary
- **Canonical Terms**:
  - **Direct Execution Mode**: `saphan [-d [--name <label>] [--after <id|name>] [--service]] [-t <dur>] [-C <dir>] [-e KEY=VAL]... [@<remote>] <cmd> [args...]` where all tokens starting at `<cmd>` pass verbatim without `saphan` flag interception.
  - **Queue Subcommand Mode (`saphan queue`)**: Dedicated subcommand family (`saphan queue <ls|create|pause|resume|destroy|run>`) for all queue lifecycle operations and queued job submission (`queue run` always executes detached in the daemon without `-d`).
  - **Operator Flag Mode**: Management and session flags (`--status`, `--enable`, `--disable`, `--ps`, `--logs`, `--wait`, `--attach`, `--kill`, `--watch`, `--rules`, `--init-config`, `--skill`, `--daemon`, `--version`, `--help`) parsed strictly before the first non-flag token or `--`.
  - **Single-Name Contract (No Aliases)**: Every flag and subcommand has one canonical form (`saphan queue ...`, `--ps`, `--logs --tail`, `--wait`, `--attach`, `--kill`, `-C`/`--dir`). Removed top-level flags (`--jobs`, `--cwd`, `--pwd`, `-n`, top-level `-q`/`--queue*`/`--slot`/`--insert`/`--on-dep-fail`) fail fast with exit code `2` and canonical guidance.
- **Forbidden Synonyms**: Do not require a top-level `run` subcommand for foreground commands (`saphan <cmd>`), do not pass `-d` to `saphan queue run`, never default an omitted `@<remote>` to a remote host, and never reuse `--daemon` for user services (use `--service`).

## Ownership Matrix & Blast Radius (Swarm Contract)
- **`write_scope`**: `Cargo.toml`, `src/lib.rs`, `src/main.rs`, `src/cli.rs`, `tests/**`, `docs/howto/gemini-skill/SKILL.md`, `docs/howto/saphan-orchestrator-skill/SKILL.md`, `docs/specs/cli.md`
- **`read_only`**: `CONTEXT.md`, `ARCHITECTURE.md`, `docs/specs/policy.md`, `docs/specs/daemon.md`, `src/policy.rs`, `src/ipc.rs`, `src/daemon.rs`, `src/launchd.rs`
- **Inbound Callers**: Sandboxed AI agents (Gemini App) and macOS operators invoking `saphan` from terminal/`tmux` shells or `launchd`.
- **Outbound Dependencies**: `src/policy.rs`, `src/ipc.rs`, `src/daemon.rs`, `src/launchd.rs`.
- **`interface_contract`**: `saphan` CLI argument grammar, `saphan queue` subcommand grammar, separated `stdout`/`stderr` streaming, live table refresh (`--ps -f`), tail-follow log streaming (`--logs -f`), zero-token blocking wait (`--wait`), dependency chaining (`--after`), service tagging (`--service`), exit status relay, concise agent-friendly `-h`, and embedded `SKILL.md` assets.
- **`verify_cmd`**: `cargo test && cargo clippy --all-targets -- -D warnings`

## Scope & Domain Rules
- **Purpose**: Parses `std::env::args_os()` without mangling wrapped command flags, dispatches foreground, detached, and `saphan queue` requests over `/tmp/saphan-<uid>/` FIFOs, relays separated `stdout`/`stderr` streams and exact child exit codes, and embeds the `saphan` and `saphan-orchestrator` skill assets.
- **Invariants**:
  - **Stop-at-First-Positional Parsing & `saphan queue` Routing**:
    - When `args[0] == "queue"`, `parse_queue_subcommand` handles `ls`, `create`, `pause`, `resume`, `destroy`, and `run` (plus `-h`/`--help`).
    - Otherwise, leading flags beginning with `-` are interpreted by `saphan` ONLY before the first positional token (`@<remote>` or `<cmd>`) or `--`; once `<cmd>` is reached, all remaining tokens belong strictly to `<cmd>`.
    - `saphan queue run` sets `detach = true` and `queue = "default"` automatically; passing `-d`/`--detach` to `saphan queue run` is rejected with exit code `2` explaining that queued jobs always run detached.
    - Inside `saphan queue run`, leading modifiers `-q <name>` / `--queue <name>` (or `-q=<name>` / `--queue=<name>`), `--slot <u32>` (default `0`), `--insert <1..=N+1|before:sel|after:sel>`, `--name <label>`, `--after <id|name>`, `--on-dep-fail <cancel|hold>` (requires `--after`), `--service`, `-t`/`--timeout <dur>`, `-C`/`--dir <dir>`, and repeatable `-e KEY=VAL` are parsed strictly before `@<remote>`, `<cmd>`, or `--`.
  - **Default Local Target Guarantee**: Omitting `@<remote>` ALWAYS sets `target = ""` (`hosts.local` on the workstation Mac) in both direct execution and `saphan queue run`.
  - **Daemon-Backed Inspection, Queue Management & Monitoring**:
    - `--ps` displays queue membership and slot/pending position in the `MODE` column (`q:<name>[s<slot>]` when running, `q:<name>#<pos>[s<req_slot>]` while pending) and shows `RUNNING`, `QUEUED`, `HELD`, `SERVICES`, `IDLE`, and `PAUSED` in the summary line.
    - `--logs`, `--wait`, `--attach`, and `--kill` work seamlessly across foreground, detached (`-d`), and queued (`saphan queue run`) jobs.

## Interface & Data Contracts (Data-First — Lock Before Coding)

### CLI Grammar (`saphan`)
- `saphan [-t <dur>] [-C <dir>] [-e KEY=VAL]... [@<remote>] <cmd> [args...]` — Foreground execution.
- `saphan -d [--name <label>] [--after <id|name>] [--service] [-t <dur>] [-C <dir>] [-e KEY=VAL]... [@<remote>] <cmd> [args...]` — Immediate unqueued detached session.
- `saphan queue ls` — List all built-in, configured, and runtime queues (`QUEUE`, `SLOTS`, `STATE`, `RUNNING`, `QUEUED`, `HELD`, `SOURCE`).
- `saphan queue create <name> [--slots <n>]` — Create a runtime queue or resize an existing queue (`slots >= 1`, default `1`; works on `default` too).
- `saphan queue pause <name>` — Pause dispatching new jobs in `<name>` (currently running jobs finish normally).
- `saphan queue resume <name>` — Resume dispatching pending jobs in `<name>`.
- `saphan queue destroy <name>` — Kill all running and pending jobs in `<name>` and remove the queue (`default` cannot be destroyed).
- `saphan queue run [-q <name>] [--slot <n>] [--insert <spec>] [--name <label>] [--after <id|name>] [--on-dep-fail <cancel|hold>] [--service] [-t <dur>] [-C <dir>] [-e KEY=VAL]... [--] [@<remote>] <cmd> [args...]` — Enqueue a detached job into `default` or `<name>`.
- `saphan --ps [-a|--all] [-w|--wide] [-f|--follow]` — List active (`running`/`queued`/`held`/`service`) jobs with dynamically aligned columns, single-line TTY terminal-width truncation, and TTY state colors (`-a`/`--all` includes retained finished jobs; `-w`/`--wide` prints untruncated commands; `-f`/`--follow` refreshes live every `1s`; short clusters like `-af` / `-aw` / `-afw` supported).
- `saphan --logs [-f|--follow] [--tail <lines>] <id|name>` — Read or follow buffered output (`0` = full `512 KiB` buffer).
- `saphan --wait [-t <dur>] [--tail <lines>] <id|name|any|all>` — Block on daemon `Condvar` until completion or timeout (`124`).
- `saphan --attach <id|name>` — Stream full `512 KiB` backlog + live output.
- `saphan --kill <id|name|all>` — Terminate matching running or queued job(s) (`-pgid`, synchronous drain).
- `saphan --watch` — Stream live daemon execution, queue, and policy events.
- `saphan [--status]` | `saphan --rules [@<remote>]` | `saphan --init-config [--force]` | `saphan --skill [saphan|saphan-orchestrator|--list]` | `saphan --enable` | `saphan --disable` | `saphan -V` | `saphan -h`.

### Exit Codes
- `0` — Success (or `--wait any`/`--wait all` matched completion, or `Ctrl+C` detached viewer).
- `2` — CLI usage error (unknown flag, removed alias, `-d` passed to `queue run`, `slots = 0`, missing arg).
- `124` — `--wait` timeout elapsed before target completed.
- `125` — `--after` dependency failed (`--on-dep-fail cancel`).
- `126` — Policy/cwd/env/target/unknown-queue/cycle/insert rejection.
- `127` — Executable not found.
- `130` — Client interrupted (`Ctrl+C`).
- `137` — Killed, queue-destroyed, or command timeout termination.

## Acceptance & Verification
- **Happy Path**: `saphan queue ls`, `saphan queue create abcwork --slots 2`, `saphan queue pause/resume/destroy abcwork`, and `saphan queue run [-q abcwork] [--slot N] [--insert ...] [--after ... --on-dep-fail hold] -- <cmd...>` parse and execute cleanly; trailing command flags pass verbatim to `<cmd>`.
- **Edge / Error Path**: `saphan queue`, `saphan queue bogus`, `saphan queue create abcwork --slots 0`, `saphan queue run -d ls`, `saphan queue run --on-dep-fail hold ls` (without `--after`), and removed top-level queue flags (`saphan -d -q ls`, `saphan --queue-create x`) all fail fast with exit code `2`.
- **Automated Command**: Run `cargo test && cargo clippy --all-targets -- -D warnings`; MUST exit `0`.
