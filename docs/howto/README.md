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
Install the `saphan` and `saphan-orchestrator` skills into each Google account's Gemini App **Skills Manager** once:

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
