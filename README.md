# Saphan (สะพาน)

Workstation-only macOS execution bridge written in Rust for running policy-approved commands outside socket-restricted sandboxes on `local` or `@<remote>` hosts over multiplexed OpenSSH, powered by pure POSIX Named Pipes (`mkfifo`) and `tmux`-style detachable sessions.

## Build & Install (macOS)

Compile the release binary and install it directly to `/usr/local/bin/saphan` (a real binary rather than a symlink into `~/.cargo/bin`, since macOS desktop sandboxes hide `~/.cargo`):

```sh
cargo test
cargo build --release
sudo install -m 755 target/release/saphan /usr/local/bin/saphan
saphan --init-config
saphan --enable
saphan --status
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
saphan -d --name api cargo run
saphan --jobs -f
saphan --logs api -n 50 -f
saphan --attach api
saphan --kill api
saphan --watch
```

## Documentation
- [ARCHITECTURE.md](ARCHITECTURE.md) — System topology and security invariants
- [CONTEXT.md](CONTEXT.md) — Domain glossary
- [docs/README.md](docs/README.md) — Subsystem specifications and operational guides
