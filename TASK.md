# Active Tasks & Roadmap

## Completed Milestones (`v0.1.0`)
- [x] Implement Rust crate (`policy`, `target`, `ssh`, `ipc`, `daemon`, `launchd`, `cli`) with pure `mkfifo` binary-frame IPC, TOML `[policies]`/`[hosts]`, detached sessions, SSH `ControlMaster`, and `--watch`.
- [x] Verify `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` (14/14 passed), `/usr/local/bin/saphan` LaunchAgent installation, and live end-to-end execution from inside Gemini App sandbox.

## Backlog
- [ ] Add integration test harness in `tests/` covering multi-host `@<remote>` mock SSH `ControlMaster` lifecycle and concurrent `--watch` subscriber reconnects (`cli` / `daemon` subsystems).
