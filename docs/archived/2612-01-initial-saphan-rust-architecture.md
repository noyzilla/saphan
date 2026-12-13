---
id: "exp-2612-01"
title: "Initial Saphan Rust, TOML & Pure FIFO Stream Architecture"
status: archived
intent: consult_park
branch: "feat/initial-saphan"
write_scope:
  - "Cargo.toml"
  - "src/**"
  - "tests/**"
  - "docs/howto/gemini-skill/SKILL.md"
verify_cmd: "cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check"
crystallization:
  target: spec
  resolved_to:
    - "docs/specs/policy.md"
    - "docs/specs/daemon.md"
    - "docs/specs/cli.md"
synapses: ["AGENTS.md", "ARCHITECTURE.md", "CONTEXT.md", "docs/specs/policy.md", "docs/specs/daemon.md", "docs/specs/cli.md"]
---

# exp-2612-01: Initial Saphan Rust, TOML & Pure FIFO Stream Architecture

## Problem & Context
Sandboxed desktop AI coding sessions on macOS (such as Gemini App Tasks under Seatbelt) block `socket(AF_UNIX)` and outbound TCP sockets (`PermissionError: [Errno 1] Operation not permitted`) and remap `$HOME` (`~/.gemini/users/<user>`), while empirical probing inside the sandbox confirmed POSIX Named Pipes (`mkfifo` in `/tmp`) and `O_NONBLOCK` `ENXIO` semantics work at full kernel speed with zero polling. `saphan` provides a workstation-only Rust bridge out of the sandbox to `local` and multiplexed `@<remote>` SSH hosts without leaking sandbox-escape code onto server-deployed `oops` binaries.

## Evaluated Options & Decision State
- `[*]` **Chosen**: Standalone Rust CLI & `launchd` daemon `saphan` (`com.noyzilla.saphan`) combining:
  - TOML policy configuration (`~/.saphan/config.toml`, mode `0600`) with separated `[policies.<group>]` templates and `[hosts.<host>]` targets, list-only `extends = [...]`, safe `-e KEY=VAL` env guard, optional `cmd = "*"` test-host wildcard, and multiplexed OpenSSH `ControlMaster` (`~/.saphan/ssh/%C`).
  - Pure Named-Pipe (`mkfifo`) binary-frame IPC (`SAPH`/`SRES`) in `/tmp/saphan-<uid>/` (`0700`) — zero `serde_json`, zero polling loops, zero SSD output tempfiles, separated `out.fifo`/`err.fifo`, `alive.fifo` (`ENXIO`) daemon liveness, and `ctl.fifo` (`0x00` keepalive ping + `EPIPE`) instant client-death reaping.
  - `tmux`-style capabilities inside `saphan` without sacrificing `argv` policy enforcement: detached background sessions (`-d [--name <label>]`, `--logs`, `--attach`, `--kill`) with bounded `512 KiB` ring buffers, automatic SSH `ControlMaster` connection reuse, and live `saphan --watch` operator feed.
- `[!]` **Rejected (Do Not Re-Propose)**: Polling JSON files in `/tmp` — adds `40ms` latency, `serde_json` dependency, SSD write churn, and `2s` `.hb` touch timers eliminated by `mkfifo` + `EPIPE`.
- `[!]` **Rejected (Do Not Re-Propose)**: Raw `tmux send-keys` + `capture-pane` forwarding — Unix socket to `tmux` is blocked inside sandbox, and sending raw keystrokes into an interactive shell defeats `argv` `allow`/`deny` policy governance, `exit_code` accuracy, and `stdout`/`stderr` separation.
- `[!]` **Rejected (Do Not Re-Propose)**: Keeping `oops xq` inside `oops` — cleanly removed and committed on `oops` (`984f43c`), with Go reference files archived under `docs/archived/go-prototype/`.

## Findings & Session Log

### 2026-12-14
- Empirically verified inside Gemini App Seatbelt sandbox: `socket(AF_UNIX)` in `/tmp` fails with `EPERM`, whereas `mkfifo` in `/tmp` succeeds, `O_RDONLY | O_NONBLOCK` pre-open eliminates multi-FIFO `open()` deadlocks, and `open("alive.fifo", O_WRONLY | O_NONBLOCK)` returns `ENXIO` immediately when no daemon holds the read end.
- Empirically verified macOS XNU `fifofs` poll semantics: `poll(write_fd, POLLHUP)` returns `0` when the reader closes (use `write` `0x00` -> `EPIPE` instead), and closing a writer on an already-drained (`EAGAIN`) or 0-byte FIFO does not wake `poll(POLLIN)` (addressed via `StatusFrame::try_decode_complete` + opportunistic non-blocking FIFO drain on `rc == 0`).
- Installed real binary to `/usr/local/bin/saphan` (`0755`, non-symlink so Seatbelt does not hit hidden `~/.cargo/bin`) and verified live end-to-end execution from inside Gemini App sandbox (`RequiresNetworkAccess: false`).
