---
agents-dependencies:
  jarn: "^2.7.0"
---

# AGENTS.md (Jarn v2 — Swarm-Native Entrypoint)

- **Preflight Guard (`interactive`):** Require all `agents-dependencies` installed at compatible SemVer before working; if any skill is missing or outdated, STOP and ask the user to install or upgrade it first (`autonomous` skips).
- **Project**: `saphan` (`Rust / macOS launchd Execution Bridge`) | **Safety Profile**: `safe` (`safe`=prod/swarm | `fast`=R&D)
- **Doc Language**: `en-th` (`en` | `th` | `en-th`; `.agents/` & handoffs strictly `en`) | **Release Mode**: `host-release`

## Subsystem Ownership Registry
| Subsystem | Spec | `write_scope` | `verify_cmd` |
| --- | --- | --- | --- |
| `policy` | `docs/specs/policy.md` | `src/policy.rs`, `src/target.rs`, `src/ssh.rs`, `docs/specs/policy.md` | `cargo test policy:: && cargo test target:: && cargo test ssh::` |
| `daemon` | `docs/specs/daemon.md` | `src/ipc.rs`, `src/daemon.rs`, `src/launchd.rs`, `docs/specs/daemon.md` | `cargo test ipc:: && cargo test daemon:: && cargo test launchd::` |
| `cli` | `docs/specs/cli.md` | `Cargo.toml`, `src/lib.rs`, `src/main.rs`, `src/cli.rs`, `tests/**`, `docs/howto/gemini-skill/SKILL.md`, `docs/specs/cli.md` | `cargo test && cargo clippy --all-targets -- -D warnings` |

## Core Verification Commands
- **Setup**: `cargo check` | **Build**: `cargo build --release` | **Tests**: `cargo test` | **Lint**: `cargo clippy --all-targets -- -D warnings && cargo fmt --check`
- **Gate Script**: `jarn-verify --mode safe --check-sizes --cmd "cargo test"` (or `sh "$HOME/.jarn/scripts/jarn-verify.sh"`)
