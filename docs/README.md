# Documentation Index

## Subsystem Specifications (`docs/specs/`)
- [docs/specs/policy.md](specs/policy.md) — TOML policy schema (`~/.saphan/config.toml`), `[policies]`/`[hosts]` `extends` resolution, URL/CIDR target matchers, and single-quoted OpenSSH `ControlMaster` construction
- [docs/specs/daemon.md](specs/daemon.md) — Pure `mkfifo` binary-frame IPC in `/tmp/saphan-<uid>/`, `-pgid` process-group worker execution, `EPIPE` client-disconnect reaper, `512 KiB` detached sessions, `--watch` feed, and macOS `launchd` integration
- [docs/specs/cli.md](specs/cli.md) — Stop-at-first-positional `saphan` CLI parser, detached session & operator flags, exit code mapping, and Gemini App skill guide

## Archived Explorations & Prototypes (`docs/archived/`)
- [docs/archived/2612-01-initial-saphan-rust-architecture.md](archived/2612-01-initial-saphan-rust-architecture.md) — Crystallized architecture record covering Rust/TOML decisions, empirical macOS Seatbelt + XNU `fifofs` findings, and decoupling from `oops`
- `docs/archived/go-prototype/` — Preserved Go reference prototype (`internal/xq/*.go` and `xq-spec.md`) kept as fallback reference

## How-To Guides (`docs/howto/`)
- [docs/howto/README.md](howto/README.md) — Build, `/usr/local/bin/saphan` installation, `tmux` `--watch` setup, and Gemini App skill instructions
