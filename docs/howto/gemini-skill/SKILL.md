---
name: saphan
description: Route socket, network, SSH, Docker, Git remote, GitHub CLI, HTTP, and host toolchain commands out of macOS desktop sandboxes via the saphan Named-Pipe execution bridge. Always trigger in sandboxed macOS sessions before setting RequiresNetworkAccess to true or when running git push/pull/fetch, gh, curl, ssh, cargo, docker, oops, detached background dev servers, or remote @host commands.
---

# Saphan Sandbox Execution Bridge

Routes allowlisted commands out of socket-restricted macOS sandboxes to the host Mac or configured `@<remote>` SSH targets over POSIX Named Pipes (`/tmp/saphan-<uid>/`), keeping `RequiresNetworkAccess: false` without repeated network approval prompts or `AF_UNIX` socket failures.

## When to Use

- Running commands inside a macOS sandbox that need network, Unix sockets, SSH, Docker, or host `$HOME` toolchains (`git push`, `git pull`, `git fetch`, `gh`, `curl`, `ssh`, `cargo`, `docker`, `oops`).
- Executing commands on configured remote servers (`saphan @<remote> <cmd> [args...]`).
- Starting or inspecting detached background processes across turns (`saphan -d --name <label> ...`, `saphan --logs <label>`, `saphan --kill <label>`).

## Steps

- Ensure `/opt/homebrew/bin` and `/usr/local/bin` are on `PATH` (`export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"`) and call `client:run_command` with `RequiresNetworkAccess: false`.
- Check bridge health or allowed host rules when unsure:

  ```sh
  saphan --status
  saphan --rules
  ```

- Run foreground local or `@<remote>` commands directly (`saphan` streams `stdout` and `stderr` separately so output pipes cleanly into tools such as `jq`):

  ```sh
  saphan git push
  saphan gh pr list
  saphan -e RUST_LOG=info cargo test
  saphan oops ps -a
  saphan curl -s https://myapp.web.oops/health
  saphan @prod-01 ls -l
  ```

- Use detached session flags before `<cmd>` for dev servers or long-running tasks that must survive across turns:

  ```sh
  saphan -d --name dev-api cargo run
  saphan --logs dev-api -n 50
  saphan --jobs
  saphan --kill dev-api
  ```

- When working on a repository that uses `oops` or `oopsbox` (`compose.<stack>.yaml`, `*.web.oops`, `oops push`, `oops deploy`, `oops db`, `oops tunnel`), read `$HOME/.gemini/skills/oops/SKILL.md` (or run `saphan oops --help`) for stack and deployment conventions, and invoke operational `oops` commands via `saphan oops ...`.

## Gotchas

- Place `saphan` modifiers (`-d`, `--name <label>`, `-e KEY=VAL`) strictly before `@<remote>` or `<cmd>`. Every flag after `<cmd>` (such as `saphan oops up -d` or `saphan ls -l`) passes verbatim to `<cmd>`.
- Use one-shot `saphan --jobs` and `saphan --logs <label> -n 50` inside non-interactive agent turns; reserve `-f` / `--follow`, `--attach`, and `--watch` for interactive human terminals.
- Omitting `@<remote>` always runs on the local Mac (`[hosts.local]`), never on a remote server.
- If `saphan --status` reports `stopped` or `command not found`, ask the user to install and enable `saphan` on their Mac (`cargo build --release && sudo install -m 755 target/release/saphan /usr/local/bin/saphan && saphan --enable`).
- If a command exits with code `126`, inspect `saphan --rules` and ask the user before adding new rules to `~/.saphan/config.toml` on their Mac.
