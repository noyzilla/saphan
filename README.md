# Saphan (สะพาน)

Workstation-only macOS execution bridge written in Rust for running policy-approved commands outside socket-restricted sandboxes on `local` or `@<remote>` hosts over multiplexed OpenSSH, powered by pure POSIX Named Pipes (`mkfifo`), `tmux`-style detachable sessions, and slot-managed work-stealing queues.

## Build & Install (macOS)

Compile the release binary and install it directly to `/usr/local/bin/saphan` (a real binary rather than a symlink into `~/.cargo/bin`, since macOS desktop sandboxes hide `~/.cargo`). Running `saphan --enable` installs or restarts the LaunchAgent onto the updated binary and IPC protocol:

```sh
cargo test
cargo build --release
sudo install -m 755 target/release/saphan /usr/local/bin/saphan
saphan --init-config
saphan --enable
saphan --status
```

## Gemini App Skill Setup

Install the `saphan` and `saphan-orchestrator` skills into each Google account's Gemini App Skills once:

- **Via AI from GitHub (Recommended — no repo clone or binary needed):** Paste into a **Gemini App** chat:
  ```text
  Fetch docs/howto/gemini-skill/SKILL.md and docs/howto/saphan-orchestrator-skill/SKILL.md from GitHub repo noyzilla/saphan (main branch) and set up "saphan" and "saphan-orchestrator" in Gemini Skills (update if they already exist, and ensure both are enabled). Verify the saved skill contents match the source files.
  ```
- **Via AI from Installed Binary (Offline / Version-Locked):** Paste into a **Gemini App** chat:
  ```text
  Run `/usr/local/bin/saphan --skill` and `/usr/local/bin/saphan --skill saphan-orchestrator`, and set up both "saphan" and "saphan-orchestrator" in Gemini Skills using their exact outputs (update if they already exist, and ensure both are enabled).
  ```
- **Manual UI:** Copy to your macOS clipboard and paste into Gemini App **Skills Manager**:
  ```sh
  saphan --skill | pbcopy
  saphan --skill saphan-orchestrator | pbcopy
  ```
  Or export as files (or list embedded skills with `saphan --skill --list`):
  ```sh
  saphan --skill > /tmp/saphan-SKILL.md
  saphan --skill saphan-orchestrator > /tmp/saphan-orchestrator-SKILL.md
  ```

## Quick Usage

```sh
# Run foreground commands on the local Mac outside the sandbox (clean stdout/stderr separation)
saphan ls -l
saphan git push
saphan -e RUST_LOG=debug cargo test
saphan oops ps -a
saphan curl -s https://myapp.web.oops/health | jq .

# Run commands on a configured remote host over multiplexed SSH (ControlMaster)
saphan @prod-01 ls -l

# tmux-style detached background sessions & live operator monitors
saphan -d --service --name api cargo run
saphan --ps -f
saphan --ps -a
saphan --logs api --tail 50 -f
saphan --logs api --tail 0
saphan --attach api
saphan --kill api
saphan --watch

# Slot-managed work-stealing queues (always detached — no -d needed)
saphan queue ls
saphan queue run --name build cargo build --release
saphan queue run --name test --after build --on-dep-fail hold cargo test
saphan queue create abcwork --slots 2
saphan queue run -q abcwork --slot 1 cargo test --all
saphan queue pause abcwork
saphan queue resume abcwork
saphan queue destroy abcwork
```

## Documentation
- [ARCHITECTURE.md](ARCHITECTURE.md) — System topology and security invariants
- [CONTEXT.md](CONTEXT.md) — Domain glossary
- [docs/README.md](docs/README.md) — Subsystem specifications and operational guides
