---
name: saphan
description: Route host toolchain, build/test/lint (go, cargo, npm, pnpm, bun, python, uv, make, bash/sh scripts), socket, network, SSH, Docker, Git remote, GitHub CLI, HTTP, and oops commands out of macOS sandboxes via the saphan Named-Pipe bridge. Always trigger in macOS sessions before using client:run_command—keep RequiresNetworkAccess set to false, set Cwd to the connected workspace, and never assume shell execution is blocked before routing through saphan.
---

# Saphan Sandbox Execution Bridge

Routes allowlisted commands out of socket- and `$HOME`-restricted macOS sandboxes to the host Mac or configured `@<remote>` SSH targets over POSIX Named Pipes (`/tmp/saphan-<uid>/`), keeping `RequiresNetworkAccess: false` without network approval denials (`POLICY_DECISION_DENY`), missing host toolchain caches, or `AF_UNIX` socket failures.

## When to Use

- Running host build, test, lint, or repo script commands (`go`, `cargo`, `npm`, `pnpm`, `bun`, `python`, `uv`, `pytest`, `make`, `bash scripts/...`, `sh scripts/...`) inside a macOS sandbox where sandbox `$HOME` hides host caches (`~/go/pkg/mod`, `~/Library/Caches/go-build`, `~/.cargo`, `~/.jarn`).
- Running commands that need network, Unix sockets, SSH, Docker, Git remotes, or CLIs (`git push`, `git pull`, `git fetch`, `gh`, `curl`, `ssh`, `docker`, `oops`).
- Executing commands on configured remote servers (`saphan @<remote> <cmd> [args...]`).
- Starting, waiting on, chaining, or inspecting detached background jobs or long-running services across turns (`saphan -d --name <label> ...`, `saphan -d --after <dep> ...`, `saphan -d --service ...`, `saphan --wait any -t 50s`, `saphan --ps`, `saphan --logs <label> --tail 50`, `saphan --logs <label> --tail 0`, `saphan --kill <label>`).

## Steps

- In every `client:run_command` call:
  - Always set `RequiresNetworkAccess: false` (setting `true` can trigger `POLICY_DECISION_DENY`; never assume `run_command` is blocked without running via `saphan` with `RequiresNetworkAccess: false`).
  - Always set `Cwd` explicitly to the connected project directory inside `saphan` `allowed_dirs` (or pass `-C <dir>` / `--dir=<dir>` before `<cmd>`). Omitting `Cwd` defaults to sandbox `$HOME`, which is outside `allowed_dirs`.
  - Prepend `export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"`.
- Check bridge health or allowed host rules when unsure:

  ```sh
  saphan --status
  saphan --rules
  ```

- Run foreground local or `@<remote>` commands directly (`saphan` execs `<cmd>` directly without a shell and streams `stdout` and `stderr` separately so output pipes cleanly into sandbox tools such as `jq`):

  ```sh
  saphan go test ./...
  saphan go vet ./...
  saphan bash scripts/test.sh
  saphan -t 10m -e RUST_LOG=info cargo test
  saphan -t 0 -d --name long-job cargo test --all
  saphan -C ~/Workspaces/app git status
  saphan git push
  saphan gh pr list
  saphan oops ps -a
  saphan curl -s https://myapp.web.oops/health
  saphan @prod-01 ls -l
  ```

- Use detached session flags before `<cmd>` for dev servers (`--service`), builds, chained pipelines (`--after`), or long-running tests that exceed `client:run_command`'s foreground limit or must survive across turns:

  ```sh
  saphan -d --name build cargo build --release
  saphan -d --name test --after build cargo test
  saphan -d --service --name dev-api cargo run
  saphan --wait any -t 50s --tail 40
  saphan --ps
  saphan --logs dev-api --tail 50
  saphan --logs build --tail 0
  saphan --kill dev-api
  ```

- When working on a repository that uses `oops` or `oopsbox` (`compose.<stack>.yaml`, `*.web.oops`, `oops push`, `oops deploy`, `oops db`, `oops tunnel`), read `$HOME/.gemini/skills/oops/SKILL.md` (or run `saphan oops --help`) for stack and deployment conventions, and invoke operational `oops` commands via `saphan oops ...`.

## Gotchas

- **No relative executable paths**: `saphan ./scripts/run.sh` fails with exit code `126` (`relative executable path is not permitted`). Always invoke repo scripts through an interpreter (`saphan bash scripts/run.sh ...` or `saphan sh scripts/run.sh ...`).
- **No implicit shell operators inside `saphan` args**: Because `saphan` execs `<cmd>` directly, run sequential commands on separate lines (`saphan go test ...` followed by `saphan go vet ...`) rather than passing `&&` or `;` inside a single `saphan` call.
- **Flag ordering**: Place `saphan` modifiers (`-d`, `--name <label>`, `--after <id|name>`, `--service`, `-t`/`--timeout <dur>`, `-C`/`--dir <dir>`, `-e KEY=VAL`) strictly before `@<remote>` or `<cmd>`. Every flag after `<cmd>` (such as `saphan oops up -d` or `saphan go test -v`) passes verbatim to `<cmd>`.
- **Unlimited timeout (`--timeout=0`)**: Passing `-t 0` / `--timeout=0` is governed by `timeout.max` (foreground) and `timeout.detached_max` (detached) in `~/.saphan/config.toml`; if denied, the policy requires setting `max = "0"` or `detached_max = "0"`.
- **Non-interactive monitoring & full log buffer (`--tail 0`)**: Use `saphan --wait <id|name|any|all> -t 50s --tail 40`, one-shot `saphan --ps`, and `saphan --logs <label> --tail 50` inside agent turns; reserve `-f` / `--follow`, `--attach`, and `--watch` for interactive human terminals. `saphan --logs` defaults to `--tail 100`, while `--tail 0` prints the entire `512 KiB` in-memory ring buffer (retained for up to `32` finished jobs) — pipe `saphan --logs <label> --tail 0 | grep ...` in the sandbox to extract earlier milestones without flooding context.
- **Local default**: Omitting `@<remote>` always runs on the local Mac (`[hosts.local]`), never on a remote server.
- **Troubleshooting**: If `saphan --status` reports `stopped` or `command not found`, ask the user to install and enable `saphan` on their Mac (`cargo build --release && sudo install -m 755 target/release/saphan /usr/local/bin/saphan && saphan --enable`). If a command exits with code `126`, inspect `saphan --rules` and check for relative path executables before asking the user to update `~/.saphan/config.toml`.
