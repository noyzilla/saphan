# Operational Guides (`docs/howto/`)

## Installing Rust Toolchain & Building `saphan`
When `rustup` is installed via Homebrew (`brew install rustup`), initialize the default stable compiler and add it to `~/.zshrc`:

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
rustup default stable
```

Build the release binary and install `saphan` directly into `/usr/local/bin/saphan` (copying the compiled binary rather than symlinking `~/.cargo/bin`, which is hidden inside macOS desktop sandboxes):

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
sudo install -m 755 target/release/saphan /usr/local/bin/saphan
saphan --init-config
saphan --enable
saphan --status
```

## Live Operator Monitoring in `tmux`
Open a pane in `tmux` on your Mac and run:

```sh
saphan --watch
```

Every command submitted, detached, completed, or rejected across `/tmp/saphan-<uid>/` streams to your terminal in real time.

## Gemini App Skill Setup
Save [docs/howto/gemini-skill/SKILL.md](gemini-skill/SKILL.md) into Gemini App's **Skills Manager** (`saphan`) so sandboxed sessions route blocked network, socket, SSH, Docker, and host toolchain commands (`git`, `gh`, `curl`, `ssh`, `cargo`, `oops`, and `@<remote>`) through `saphan`.
