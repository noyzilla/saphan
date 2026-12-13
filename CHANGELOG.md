# Changelog

All notable changes to `saphan` are documented in this file.

## [Unreleased]

### Added
- **TOML Policy & Multiplexed SSH Engine (`policy`)**: Added `~/.saphan/config.toml` (`0600`, symlink-guarded) parser with separated `[policies.<group>]` templates and `[hosts.<host>]` targets, list-only `extends = [...]`, `cmd = "*"` test-host wildcard, `-e KEY=VAL` dangerous-env guard, CIDR/domain/wildcard/regex `curl` URL target matcher, and single-quoted OpenSSH `ControlMaster` builder (`src/policy.rs`, `src/target.rs`, `src/ssh.rs`).
- **Pure Named-Pipe (`mkfifo`) Stream Daemon & Detached Sessions (`daemon`)**: Added zero-JSON binary-frame IPC over `/tmp/saphan-<uid>/` (`alive.fifo` `ENXIO` probe, atomic `submit.fifo`, separated `out.fifo`/`err.fifo`, `ctl.fifo` `EPIPE` client-disconnect reaper), `-pgid` process-group termination, `512 KiB` ring-buffered detached background sessions, live `--watch` broadcaster, and `com.noyzilla.saphan` macOS LaunchAgent manager (`src/ipc.rs`, `src/daemon.rs`, `src/launchd.rs`).
- **CLI Dispatcher & Gemini App Skill (`cli`)**: Added stop-at-first-positional `saphan` CLI (`-d/--detach`, `--name`, `-e/--env`, `--jobs`/`--ps`, `--logs`, `--attach`, `--kill`, `--watch`, `--status`, `--rules`, `--init-config`, `--enable`, `--disable`) and `docs/howto/gemini-skill/SKILL.md` (`src/cli.rs`, `src/main.rs`).
