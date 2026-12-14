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
Install [docs/howto/gemini-skill/SKILL.md](gemini-skill/SKILL.md) into each Google account's Gemini App **Skills Manager** (`saphan`):

- **Via AI (Recommended):** Connect any folder under `~/Workspaces` in **Gemini App** and paste:
  ```text
  Read docs/howto/gemini-skill/SKILL.md (or fetch it from inside a connected ~/Workspaces folder via: /usr/local/bin/saphan gh api repos/noyzilla/saphan/contents/docs/howto/gemini-skill/SKILL.md -H "Accept: application/vnd.github.raw") and set up "saphan" in Gemini Skills (update if it already exists, and ensure it is enabled). Verify the saved skill content matches the source file.
  ```
- **Manual UI:** Open **Skills Manager** in Gemini App and upload `docs/howto/gemini-skill/SKILL.md`.
