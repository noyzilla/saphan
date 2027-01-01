# System Architecture

## Overview
`saphan` (สะพาน) is a workstation-only macOS execution bridge written in Rust. It enables processes inside socket-restricted sandboxes (such as desktop AI coding assistants blocked by macOS Seatbelt from `socket(AF_UNIX)` and outbound TCP) to execute policy-approved commands outside the sandbox on `local` or across OpenSSH on configured `@<remote>` hosts, using pure POSIX Named Pipes (`mkfifo`) and binary frames with zero JSON serialization, zero polling loops, `tmux`-style detachable background sessions, and slot-managed work-stealing execution queues.

## Architectural Principles
- **Workstation-Only Isolation**: `saphan` runs exclusively as a macOS workstation bridge (`com.noyzilla.saphan`) and is never deployed onto production Linux servers.
- **Pure Named-Pipe (`mkfifo`) Binary Stream IPC**: Sandboxed clients and the host daemon communicate strictly over POSIX FIFOs in `/tmp/saphan-<uid>/` (`0700`) using compact binary frames (`req.bin` + `submit.fifo`, `out.fifo`, `err.fifo`, `ctl.fifo`, `alive.fifo`) — zero `socket()` syscalls, zero `serde_json`, zero SSD log churn, `0%` idle CPU, and clean `stdout`/`stderr` stream separation.
- **Kernel-Driven Liveness (`ENXIO` & `POLLHUP`)**: Daemon health is detected instantaneously via `open("alive.fifo", O_WRONLY | O_NONBLOCK)` (`ENXIO` when stopped), and foreground client disconnects (`Ctrl+C`/crash) trigger immediate `EPIPE` on `ctl.fifo` without periodic heartbeat files.
- **`tmux`-Style Detachable Sessions, Slot-Managed Queues, Live `--watch` & SSH Multiplexing**: Supports detached background sessions (`-d`/`--detach`, `--name`, `--after`, `--service`, `--logs`, `--wait`, `--attach`, `--kill`) and slot-managed work-stealing queues (`saphan queue <ls|create|pause|resume|destroy|run>` with built-in `default` queue, numeric slots `0..slots-1`, non-blocking `--after` skip, `--insert`, and `--on-dep-fail cancel|hold` auto-rebinding) backed by bounded `512 KiB` in-memory ring buffers in the daemon, live operator monitoring (`saphan --watch`), and automatic OpenSSH `ControlMaster` connection reuse (`~/.saphan/ssh/%C`) outside the sandbox.
- **Out-of-Sandbox TOML Policy Governance & `-pgid` Reaping**: Execution rules live in `~/.saphan/config.toml` (`0600`, non-symlink, owned by current UID) with `[queues.<name>]` slot declarations, separated `[policies.<group>]` templates, and `[hosts.<host>]` targets (`deny` > `allow` > default-deny). Every child runs in an isolated process group (`CommandExt::process_group(0)`) reaped via `-pgid` (`SIGTERM` -> `3s` -> `SIGKILL` -> `wait()`).

## Subsystems
Mirror the Subsystem Ownership Registry in [AGENTS.md](AGENTS.md):
- `policy`: TOML policy parsing (`~/.saphan/config.toml`), `[queues.<name>]` slot config, `[policies]`/`[hosts]` `extends` resolution, `-e KEY=VAL` env guard, flag/URL/CIDR guards, and single-quoted OpenSSH `ControlMaster` argument construction — see [docs/specs/policy.md](docs/specs/policy.md).
- `daemon`: Pure `mkfifo` binary-frame IPC (`/tmp/saphan-<uid>/`), `-pgid` foreground & detached session supervisor, two-pass work-stealing queue scheduler (`dispatch_queues`), `512 KiB` in-memory log ring buffer, `--watch` event broadcaster, and macOS `launchd` service management — see [docs/specs/daemon.md](docs/specs/daemon.md).
- `cli`: Stop-at-first-positional CLI dispatcher (`saphan [flags] [@<remote>] <cmd> [args...]`), `saphan queue` subcommand family, operator/session flags, integration tests, and Gemini App skill documentation — see [docs/specs/cli.md](docs/specs/cli.md).

## Deep-Dive Documentation
See [docs/README.md](docs/README.md):
- `docs/specs/` — Scoped Subsystem Specs & Ownership/Blast-Radius Matrix
- `docs/adr/` — Lightweight ADRs (`Do-Not-Undo Invariants`)
- `docs/howto/` — Setup guides and Gemini App skill asset
- `docs/exp/` & `docs/archived/` — Active explorations (`,,e`) and archived reference prototypes
