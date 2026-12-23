# Changelog

All notable changes to `saphan` are documented in this file.

## [Unreleased]

## [0.3.1] - 2026-12-23

### Changed
- **Clarify Full Ring-Buffer Log Retrieval (`cli`, `docs`)**: Documented `--tail 0` (`512 KiB` ring buffer) across `saphan --help`, `docs/specs/cli.md`, `README.md`, and both embedded Gemini App skills (`docs/howto/gemini-skill/SKILL.md`, `docs/howto/saphan-orchestrator-skill/SKILL.md`), and replaced remaining legacy `--jobs` / `-n` examples in `README.md` (`src/cli.rs`, `docs/specs/cli.md`, `README.md`).

## [0.3.0] - 2026-12-21

### Added
- **Wait, Dependency Chaining & Service Tagging (`cli`, `daemon`, `ipc`)**: Added `--wait <id|name|any|all> [-t <dur>] [--tail <lines>]` (`Opcode 0x0A`), `--after <id|name>` for detached job chaining, and `--service` to tag long-lived background services so `--wait all` and `IDLE`/`RUNNING` summaries ignore them (`src/cli.rs`, `src/daemon.rs`, `src/ipc.rs`, `docs/specs/cli.md`, `docs/specs/daemon.md`).
- **MIT License & Skill Docs (`docs`)**: Added MIT `LICENSE` and GitHub AI self-install option for Gemini App skills (`LICENSE`, `README.md`, `docs/howto/gemini-skill/SKILL.md`, `docs/howto/saphan-orchestrator-skill/SKILL.md`).

### Changed
- **Single-Name CLI Flag Contract (`cli`)**: Standardized flags to single canonical names (`--ps`, `--logs --tail`, `--wait`, `--attach`, `--kill`, `-C`/`--dir`) and removed legacy aliases (`--jobs`, `--cwd`, `--pwd`, `-n`); bumped IPC `PROTO_VERSION` from `2` to `3` (`src/cli.rs`, `src/ipc.rs`, `docs/specs/cli.md`).

## [0.2.0] - 2026-12-16

### Added
- **Embedded `saphan-orchestrator` Skill (`cli`)**: Added `docs/howto/saphan-orchestrator-skill/SKILL.md` and extended `saphan --skill [saphan|saphan-orchestrator|--list]` (`--skill=saphan-orchestrator`) so Gemini App accounts can install/export both `saphan` and `saphan-orchestrator` offline from `/usr/local/bin/saphan` (`src/cli.rs`, `README.md`, `docs/specs/cli.md`).

## [0.1.0] - 2026-12-16

### Added
- **Read-Only Foreground Job Logs & Human-Readable Duration (`daemon`)**: Added `pump_pipe_tee` and `find_log_session` so `--logs`, `--logs -f`, and `--attach` work as read-only viewers on active foreground (`fg`) jobs without disrupting the caller's separated `stdout`/`stderr` streams, and formatted `--ps` `ELAPSED` and `--status` `uptime` as `1d·4h·3m·1s` (`src/daemon.rs`).
- **Pre-Command Timeout & Working-Directory Overrides (`cli`, `policy`)**: Added `-t`/`--timeout <dur>` and `-C`/`--cwd`/`--pwd <dir>` flags before `@<remote>`/`<cmd>` with actionable policy hints (`src/cli.rs`, `src/policy.rs`).
- **Embedded Skill Flag (`cli`)**: Added `saphan --skill` (`include_str!("../docs/howto/gemini-skill/SKILL.md")`) so machines with only `/usr/local/bin/saphan` installed can register the Gemini App skill offline in a single prompt without cloning the repository (`src/cli.rs`, `README.md`).
- **Live Job Table Refresh & Tail-Follow Session Logs (`cli`, `daemon`)**: Added `saphan --jobs -f` (`--ps -f` / `--follow`) flicker-free `1s` ANSI live table refresh (with automatic daemon-restart resilience and non-TTY plain-text fallback) and `saphan --logs [-f|--follow] [-n <lines>] <id|name>` (`Opcode 0x09` `LogsFollow`) atomic tail-slice + live output streaming (`src/cli.rs`, `src/ipc.rs`, `src/daemon.rs`).
- **TOML Policy & Multiplexed SSH Engine (`policy`)**: Added `~/.saphan/config.toml` (`0600`, symlink-guarded) parser with separated `[policies.<group>]` templates and `[hosts.<host>]` targets, list-only `extends = [...]`, `cmd = "*"` test-host wildcard, `-e KEY=VAL` dangerous-env guard, CIDR/domain/wildcard/regex `curl` URL target matcher, and single-quoted OpenSSH `ControlMaster` builder (`src/policy.rs`, `src/target.rs`, `src/ssh.rs`).
- **Pure Named-Pipe (`mkfifo`) Stream Daemon & Detached Sessions (`daemon`)**: Added zero-JSON binary-frame IPC over `/tmp/saphan-<uid>/` (`alive.fifo` `ENXIO` probe, atomic `submit.fifo`, separated `out.fifo`/`err.fifo`, `ctl.fifo` `EPIPE` client-disconnect reaper), `-pgid` process-group termination, `512 KiB` ring-buffered detached background sessions, live `--watch` broadcaster, and `com.noyzilla.saphan` macOS LaunchAgent manager (`src/ipc.rs`, `src/daemon.rs`, `src/launchd.rs`).
- **CLI Dispatcher & Gemini App Skill (`cli`)**: Added stop-at-first-positional `saphan` CLI (`-d/--detach`, `--name`, `-e/--env`, `--jobs`/`--ps`, `--logs`, `--attach`, `--kill`, `--watch`, `--status`, `--rules`, `--init-config`, `--enable`, `--disable`) and `docs/howto/gemini-skill/SKILL.md` (`src/cli.rs`, `src/main.rs`).
