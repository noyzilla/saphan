# Contributing to Saphan

Read [AGENTS.md](AGENTS.md) and [ARCHITECTURE.md](ARCHITECTURE.md) before modifying code or documentation.

## Workflow
- Update the owning specification under `docs/specs/` before changing behavior, CLI flags, IPC envelopes, or TOML schema fields.
- Keep all work on isolated feature/fix branches (`feat/*`, `fix/*`, `chore/*`).
- Run `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, and `jarn-verify --mode safe --check-sizes` before merging.
