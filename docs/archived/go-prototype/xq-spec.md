---
title: "Execution Queue (oops xq)"
status: active
owner: "xq"
tags: [spec, cli, xq, sandbox, security, macos, launchd, ipc, ssh, remote]
synapses: ["ARCHITECTURE.md", "CONTEXT.md", "docs/specs/cli.md", "docs/specs/remote.md", "docs/specs/dns.md", "docs/howto/ai-skill.md"]
---

# Spec: Execution Queue (`oops xq`) [ข้อกำหนดระบบคิวรันคำสั่งข้าม Sandbox และรีโมตโฮสต์]

- **Last Verified**: 2026-12-13

## Domain Vocabulary
- **Canonical Terms**:
  - **Execution Queue (`xq`)**: The macOS workstation daemon (`oops xq --daemon`) supervised by `launchd` (`com.noyzilla.oops.xq`) and CLI dispatcher (`oops xq [@<remote>] <cmd> [args...]`) that executes policy-approved commands outside socket-restricted sandboxes on the local host or on a registered `@<remote>` host over SSH.
  - **Execution Policy Manifest**: The host-user-owned policy file at `~/.oops/xq.yaml` (`0600`) defining `allowed_dirs`, `timeout`, reusable rule groups under `policies:` (`default`, `group_1`, ...), and runnable host targets under `hosts:` (`local`, `prod-01`, `sbx01`, `*`) with `extends` inheritance and optional `cmd: "*"` wildcard.
  - **Execution IPC Directory**: The per-user socket-free runtime directory at `/tmp/oops-xq-<uid>/` (`0700`) transporting atomic JSON job envelopes, output streams, heartbeat files, cancellation markers, and `state/daemon.json`.
- **Forbidden Synonyms**: Do not use `agent-runner` (collides with LLM sub-agent loops), `rx-bridge` (collides with `oops rx` default `@prod` routing), `oops exec` (collides with `docker compose exec`), or bare `oops bridge` (collides with Docker bridge networks).

## Ownership Matrix & Blast Radius (Swarm Contract)
- **`write_scope`**: `internal/xq/*`, `cmd/xq*.go`, `docs/specs/xq.md`
- **`read_only`**: `CONTEXT.md`, `ARCHITECTURE.md`, `docs/specs/cli.md`, `docs/specs/remote.md`, `docs/specs/dns.md`, `internal/remote/*`
- **Inbound Callers**:
  - Sandboxed desktop processes and AI coding agents running `oops xq [@<remote>] <cmd> [args...]` or triggering transparent macOS sandbox fallback on operational `oops` commands.
  - Workstation operators managing daemon lifecycle (`oops xq --enable|--disable|--status|--jobs|--kill|--rules|--init-config`) and `oops selfupdate` (`KickstartIfEnabled`).
- **Outbound Dependencies**:
  - Go standard library (`os`, `os/exec`, `syscall`, `net/url`, `net/netip`, `regexp`), `gopkg.in/yaml.v3`, `internal/remote` (remote capsule resolution), OpenSSH (`ssh`), and macOS `launchctl` (`gui/<uid>`).
- **`interface_contract`**: `oops xq` CLI interface, `~/.oops/xq.yaml` policy schema, `/tmp/oops-xq-<uid>/` JSON IPC envelopes (`JobRequest`, `JobResponse`, `ActiveJob`, `DaemonState`).
- **`verify_cmd`**: `go test -v -race ./internal/xq/... ./cmd/...`

## Scope & Domain Rules
- **Purpose**: Bridges structured `argv` command execution out of socket-restricted macOS sandboxes (zero `socket()` syscalls on client side) to the local workstation host or registered `@<remote>` servers under strict out-of-sandbox allowlist governance, anti-hang heartbeats, and process-group zombie prevention.
- **Invariants**:
  - **Platform Scoping**: Host daemon and `launchd` flags compile and run on macOS workstations (`//go:build darwin`). On Linux servers (`!darwin`), `oops xq` returns a deterministic unsupported-platform error and never listens on `/tmp`.
  - **Default Target Safety (Contrast with `oops rx`)**: When `@<remote>` is omitted (`oops xq ls -l`), execution ALWAYS targets the **Local Host** outside the sandbox and NEVER falls back to `@prod` or any remote server. Remote execution occurs strictly when an explicit `@<remote>` token is supplied (`oops xq @prod-01 ls -l`).
  - **Out-of-Sandbox Policy Integrity (`~/.oops/xq.yaml`)**: Inspected via `os.Lstat` on every load. Must not be a symlink, must be a regular file owned by `os.Getuid()`, and must have no group/world write bits (`mode.Perm() & 0022 == 0`, canonical `0600`). Missing file uses built-in local defaults; malformed or insecure existing file rejects execution without silent fallback.
  - **Unconditional Control-Plane Prohibition**: `oops xq`, `oops skill`, and `oops selfupdate` are unconditionally rejected over `/tmp/oops-xq-<uid>/` IPC regardless of user `allow` entries.
  - **Working Directory Containment (`allowed_dirs`)**: Canonical `filepath.EvalSymlinks(cwd)` must equal or reside inside at least one canonical `allowed_dirs` prefix (default: `~/Workspaces`, `~/oopsbox`).
  - **Separated `policies:` Templates & `hosts:` Targets (`default`, `extends`)**:
    - `policies:` defines reusable rule objects (`default` plus named groups like `group_1`, `group_2`, `dev_tools`). Blocks under `policies:` are never directly runnable as remote targets and cannot start with `@`.
    - `hosts:` defines runnable targets without requiring `@` quotes (`local` for the local Mac, and remote host names such as `prod-01`, `sbx01`, or wildcard `*`).
    - Any `hosts:` target or `policies:` group (except `default`) may specify `extends` as a YAML list (`- group_1`) to inherit rules from `policies:` groups in order (`policies.default` -> `extends[0]` -> `extends[1]` -> target block), with cycle detection. Because `extends` resolves exclusively against `policies:`, `hosts:` targets can never be extended by other hosts.
    - Local jobs (`target == ""`) merge `policies.default` + `hosts.local.extends` + `hosts.local` (+ built-in local defaults when `inherit_defaults` is not `false`).
    - Remote jobs (`target == "@<remote>"`) are **default-deny** unless `hosts.<remote>` (or `hosts."*"`) is explicitly configured; when configured, it merges `policies.default` + `extends` + `hosts.<remote>` (`deny` > `allow` > default-deny).
    - `cmd: "*"` acts as a lowest-precedence wildcard allow rule (useful for test hosts), while `deny`, `deny_flags`, `allowed_dirs`, and unconditional control-plane blocks (`oops xq`, `oops skill`, `oops selfupdate`) still apply; `allow_targets` only enforces URL filtering when non-empty.
  - **Zero-Shell Local Exec & Strict Single-Quoted SSH Remote Exec**:
    - Local jobs execute directly via `exec.Command(resolvedBinary, args...)` with zero `sh -c` invocation and race-free explicit `PATH` lookup (never mutating process-wide `os.Setenv` inside job goroutines).
    - Remote jobs validate `<remote>` against `^[a-zA-Z0-9._-]+$`, resolve `Host` and `Path` from the host Oopsbox `/@<remote>/remote.yaml` (rejecting leading `-` host strings), single-quote escape every validated `argv` token (`'` -> `'\''`), and invoke `ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -- <host> <quoted-script>` so shell metacharacters in arguments carry zero injection semantics.
  - **Ordered Prefix & Flag/Target Guards**:
    - `cmd: "git push"` requires exact positional prefix `argv[0] == "git"` and `argv[1] == "push"` (blocking leading option injection like `git -c core.sshCommand=... push`).
    - `deny_flags` checks exact flags (`--force`), `=` assignments (`--output=/etc/passwd`), and combined short clusters (`-vf` matching `-f`).
    - Built-in local `oops` rule normalizes non-interactive flags (`up` and `access-log` append `-d`; `stats` appends `--no-stream`; `logs -f` is rejected).
    - `curl` (and any rule with `allow_targets`/`deny_targets`) restricts schemes to `http`/`https`, blocks `-L`/`--location` unless `allow_redirects: true`, blocks `@file`/`<file` payloads on `-d`/`--data*`/`--json`, and requires every URL to match zero `deny_targets` and at least one `allow_targets` (Exact Host/IP, CIDR `netip.Prefix`, `.domain` apex+subdomains, `*.domain` subdomains, or `~<RE2-full-URL-regex>`).
  - **Process Group Termination & Anti-Zombie Lifecycle**:
    - Every child spawns with `Stdin = nil`, `GIT_TERMINAL_PROMPT=0`, `OOPS_XQ_INTERNAL=1`, and `SysProcAttr{Setpgid: true}`.
    - Client touches `jobs/<job-id>.hb` every `2s`. On timeout, `.cancel` marker, daemon shutdown, or stale `.hb` (`> 6s`), daemon sends `SIGTERM` to `-pgid`, waits up to `3s`, escalates to `SIGKILL` on `-pgid`, and always awaits `cmd.Wait()` so zero `<defunct>` zombies remain.
  - **Sandbox-Safe State Snapshot & Pre-WorkDir Auto-Fallback**:
    - Because sandboxed clients may remap `$HOME` (e.g. `~/.gemini/users/user2`) and cannot read `~/.oops/xq.yaml` or `~/.oops/active_box`, the daemon publishes read-only metadata to `/tmp/oops-xq-<uid>/state/daemon.json` (`0600`) for `oops xq --status` and `oops xq --rules`.
    - In `cmd/root.go`, `Execute()` checks `tryXqSandboxFallback` **before** `ResolveWorkDir` / `HandleDynamicRxCommands` when `IsSandboxSocketRestricted()` is true and `OOPS_XQ_INTERNAL != "1"`, so operational `oops` commands run on the host daemon with the real host `$HOME`.

## State Machine / Flow
- **States & Transitions**: `Submitted` (`.hb` + `.out` + atomic `.req.json`) -> `Validating` (policy + `cwd` + `target` + `argv`/URL guards; invalid -> `Rejected` exit `126`) -> `Running` (`Setpgid: true`, `state/active.json`, live `.out` tailing) -> `Terminating` (`-pgid` `SIGTERM` -> `3s` -> `SIGKILL` -> `cmd.Wait()`) -> `Completed` | `TimedOut` | `Killed` | `Rejected` (atomic `.res.json`).
- **Failure / Rollback**: Client removes its transient `jobs/<job-id>.*` artifacts on return; daemon sweeps orphaned completed artifacts older than `60s` and purges stale files on startup.

## Interface & Data Contracts (Data-First — Lock Before Coding)

### CLI Contract (`oops xq`)
Stop-at-first-positional argument parser (`HandleDynamicXqCommands` before Cobra flag parsing):
- `oops xq <cmd> [args...]` — Execute `<cmd> [args...]` on Local Host via `/tmp/oops-xq-<uid>/`.
- `oops xq @<remote> <cmd> [args...]` — Execute `<cmd> [args...]` on `@<remote>` over SSH via the host daemon.
- `oops xq [--status]` — Print daemon status, PID, policy source/health, and active jobs count.
- `oops xq --enable` — Install `~/Library/LaunchAgents/com.noyzilla.oops.xq.plist` and start daemon.
- `oops xq --disable` — Terminate active jobs, unload/remove plist, remove `/tmp/oops-xq-<uid>/`.
- `oops xq --jobs` (alias `--ps`) — Display active jobs table (`JOB ID`, `PID/PGID`, `TARGET`, `ELAPSED`, `TIMEOUT`, `CWD`, `COMMAND`).
- `oops xq --kill <job-id|all>` — Cancel matching active job(s).
- `oops xq --rules [@<remote>]` — Validate and display effective policy rules (or daemon snapshot inside sandbox).
- `oops xq --init-config [--force]` — Write default `~/.oops/xq.yaml` (`0600`).
- `oops xq --daemon` — Hidden foreground daemon loop invoked by `launchd`.
- `oops xq -- [@<remote>] <cmd> [args...]` — Explicit end-of-flags delimiter before target/command.

### Policy Schema (`~/.oops/xq.yaml`)
```yaml
allowed_dirs:
  - ~/Workspaces
  - ~/oopsbox

timeout:
  default: 60s
  max: 15m

policies:
  default:
    deny:
      - cmd: oops xq
      - cmd: oops skill
      - cmd: oops selfupdate
      - cmd: oops down --wipe-all
      - cmd: oops restore
      - cmd: oops restore-db
      - cmd: oops restore-data

  group_1:
    allow:
      - cmd: ls
        timeout: 15s

  group_2:
    allow:
      - cmd: git status

hosts:
  local:
    inherit_defaults: true
    extends:
      - group_1
      - group_2
    workdir: ~/
    allow:
      - cmd: oops
        timeout: 10m
      - cmd: git push
        deny_flags: ["--force", "-f", "--force-with-lease", "--mirror", "--delete"]
        timeout: 5m
      - cmd: git pull
        timeout: 5m
      - cmd: git fetch
        timeout: 2m
      - cmd: curl
        timeout: 30s
        allow_redirects: false
        deny_flags: ["-T", "--upload-file", "-F", "--form", "-K", "--config", "-o", "--output", "-O", "--remote-name", "--remote-header-name", "--next", "-:"]
        allow_targets: ["localhost", "127.0.0.0/8", "::1/128", "10.240.0.0/16", ".oops"]

  prod-01:
    extends:
      - group_1
    workdir: ~/oopsbox

  sbx01:
    allow:
      - cmd: "*" # allow-all for test environments (still respects deny & control-plane blocks)
```

### IPC JSON Envelopes (`/tmp/oops-xq-<uid>/`)
- **`jobs/<job-id>.req.json` (`JobRequest`)**: `{ "job_id": "...", "target": "" | "@prod-01", "cwd": "/abs/path", "argv": ["ls", "-l"], "submitted_at": "RFC3339" }`
- **`jobs/<job-id>.res.json` (`JobResponse`)**: `{ "job_id": "...", "exit_code": 0, "status": "completed|rejected|timed_out|killed|failed", "error": "", "duration_ms": 42 }`
- **`state/active.json` (`[]ActiveJob`)**: `[{ "job_id": "...", "target": "local|@prod-01", "pid": 123, "pgid": 123, "cwd": "...", "argv": [...], "started_at": "...", "deadline": "..." }]`
- **`state/daemon.json` (`DaemonState`)**: `{ "pid": 100, "version": "...", "started_at": "...", "policy_path": "...", "policy_source": "defaults|file", "policy_valid": true, "allowed_dirs": [...], "targets": { "local": { "extends": ["group_1", "group_2"], "allow": [...], "deny": [...] }, "@prod-01": { "extends": ["group_1"], "workdir": "...", "allow": [...], "deny": [...] } } }`
- **Errors**: Exit `126` on policy/directory/target rejection; `127` on missing executable; `130` on client context interrupt; `137` on timeout/kill/stale-heartbeat termination.

## Acceptance & Verification
- **Happy Path**:
  - `oops xq curl -s https://myapp.web.oops/health` passes `-s` directly to `curl` and succeeds over `/tmp/oops-xq-<uid>/` with zero client sockets.
  - `oops xq @prod-01 ls -l` (when `hosts.prod-01` allows `ls`) resolves `@prod-01` from Oopsbox `remote.yaml` and executes single-quoted `ls -l` over SSH in non-interactive batch mode.
- **Edge / Error Path**:
  - `oops xq @prod-01 ls -l` without `hosts.prod-01` (or `hosts."*"`) configured fails immediately with exit `126` (remote default-deny).
  - Concurrent job submissions under `go test -race` produce zero data races, and stale `.hb` (`> 6s`) reaps the entire `-pgid` tree with zero surviving child processes.
- **Automated Command**: Run `go test -v -race ./internal/xq/... ./cmd/...`; MUST exit `0`.
