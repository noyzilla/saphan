---
name: saphan
description: Route host toolchain, build/test/lint (go, cargo, npm, pnpm, bun, python, uv, make, bash/sh scripts), socket, network, SSH, Docker, Git remote, GitHub CLI, HTTP, queued background jobs, and oops commands out of macOS sandboxes via the saphan Named-Pipe bridge. Always trigger in macOS sessions before using client:run_command—keep RequiresNetworkAccess set to false, set Cwd to the connected workspace, and never assume shell execution is blocked before routing through saphan.
---

# Saphan Sandbox Execution Bridge

Routes allowlisted commands out of socket- and `$HOME`-restricted macOS sandboxes to the host Mac or configured `@<remote>` SSH targets over POSIX Named Pipes (`/tmp/saphan-<uid>/`), keeping `RequiresNetworkAccess: false` without network approval denials (`POLICY_DECISION_DENY`), missing host toolchain caches, or `AF_UNIX` socket failures.

## When to Use

- Running host build, test, lint, or repo script commands (`go`, `cargo`, `npm`, `pnpm`, `bun`, `python`, `uv`, `pytest`, `make`, `bash scripts/...`, `sh scripts/...`) inside a macOS sandbox where sandbox `$HOME` hides host caches (`~/go/pkg/mod`, `~/Library/Caches/go-build`, `~/.cargo`, `~/.jarn`).
- Running commands that need network, Unix sockets, SSH, Docker, Git remotes, or CLIs (`git push`, `git pull`, `git fetch`, `gh`, `curl`, `ssh`, `docker`, `oops`).
- Executing commands on configured remote servers (`saphan @<remote> <cmd> [args...]`).
- Starting, queueing, waiting on, chaining, or inspecting detached background jobs, slot-managed queues, or long-running services across turns (`saphan -d ...`, `saphan queue ...`, `saphan --wait any -t 50s`, `saphan --ps`, `saphan --logs <label> --tail 50`, `saphan --kill <label>`).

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
  saphan -C ~/Workspaces/app git status
  saphan git push
  saphan gh pr list
  saphan oops ps -a
  saphan curl -s https://myapp.web.oops/health
  saphan @prod-01 ls -l
  ```

- Use detached session flags (`-d`) for immediate background sessions or long-lived dev servers (`--service`), and monitor with `--wait`, `--ps`, `--logs`, and `--kill`:

  ```sh
  saphan -d --name build cargo build --release
  saphan -d --name test --after build cargo test
  saphan -d --service --name dev-api cargo run
  saphan --wait any -t 50s --tail 40
  saphan --ps
  saphan --ps -a
  saphan --logs dev-api --tail 50
  saphan --logs build --tail 0
  saphan --kill dev-api
  ```

- Use `saphan queue` (always detached automatically — never pass `-d`) to throttle CPU-heavy jobs across numeric slots (`0..slots-1`), steal idle slots, reorder pending items, or hold downstream chains until a failed named dependency is re-submitted:

  ```sh
  saphan queue ls
  saphan queue run --name step1 cargo build --release
  saphan queue run --name step2 --after step1 --on-dep-fail hold cargo test
  saphan queue create abcwork --slots 2
  saphan queue run -q abcwork --slot 1 --name heavy cargo test --all
  saphan queue run -q abcwork --slot 1000 --insert 1 cargo clippy
  saphan queue pause abcwork
  saphan queue resume abcwork
  saphan queue destroy abcwork
  ```

- When working on a repository that uses `oops` or `oopsbox` (`compose.<stack>.yaml`, `*.web.oops`, `oops push`, `oops deploy`, `oops db`, `oops tunnel`), read `$HOME/.gemini/skills/oops/SKILL.md` (or run `saphan oops --help`) for stack and deployment conventions, and invoke operational `oops` commands via `saphan oops ...`.

## Gotchas

- **No relative executable paths**: `saphan ./scripts/run.sh` fails with exit code `126` (`relative executable path is not permitted`). Always invoke repo scripts through an interpreter (`saphan bash scripts/run.sh ...` or `saphan sh scripts/run.sh ...`).
- **No implicit shell operators inside `saphan` args**: Because `saphan` execs `<cmd>` directly, run sequential commands on separate lines (`saphan go test ...` followed by `saphan go vet ...`) rather than passing `&&` or `;` inside a single `saphan` call.
- **Flag ordering & `saphan queue run`**: Place `saphan` modifiers (`-d`, `--name <label>`, `--after <id|name>`, `--service`, `-t`/`--timeout <dur>`, `-C`/`--dir <dir>`, `-e KEY=VAL`) strictly before `@<remote>` or `<cmd>`. For queued execution, use `saphan queue run [opts] [--] <cmd...>` without `-d`; built-in `default` (`slots = 1`) exists automatically, while named queues (`-q <name>`) must exist via `saphan queue create <name> [--slots N]` or `[queues.<name>]` in `~/.saphan/config.toml`.
- **Slot scheduling & `--on-dep-fail`**: Inside a queue, free slot `s` picks ready jobs with `--slot s` first (default `--slot 0`), then work-steals the ready job with the smallest `(slot, queue_pos)` (use high numbers like `--slot 1000` for low-priority background work, and note `--after` skips non-ready jobs without head-of-line blocking). `--on-dep-fail cancel` (default) cancels dependents (`exit 125`) when upstream fails; `--on-dep-fail hold` (requires `--after <name>`) holds the chain (`held(<name>)`) and auto-rebinds when a new job with `--name <name>` is submitted.
- **Unlimited timeout (`--timeout=0`)**: Passing `-t 0` / `--timeout=0` is governed by `timeout.max` (foreground) and `timeout.detached_max` (detached/queued) in `~/.saphan/config.toml`; if denied, the policy requires setting `max = "0"` or `detached_max = "0"`.
- **Non-interactive monitoring & full log buffer (`--tail 0`)**: Use `saphan --wait <id|name|any|all> -t 50s --tail 40`, one-shot `saphan --ps` (active jobs only; pass `saphan --ps -a` to include finished history), `saphan queue ls`, and `saphan --logs <label> --tail 50` inside agent turns; reserve `-f` / `--follow`, `--attach`, and `--watch` for interactive human terminals. `saphan --logs` defaults to `--tail 100`, while `--tail 0` prints the entire `512 KiB` in-memory ring buffer (retained for up to `32` finished jobs).
- **Local default**: Omitting `@<remote>` always runs on the local Mac (`[hosts.local]`), never on a remote server.
- **Troubleshooting**: If `saphan --status` reports `stopped` or `command not found`, ask the user to install and enable `saphan` on their Mac (`cargo build --release && sudo install -m 755 target/release/saphan /usr/local/bin/saphan && saphan --enable`). If a command exits with code `126`, inspect `saphan --rules` and `saphan queue ls` before asking the user to update `~/.saphan/config.toml`.
