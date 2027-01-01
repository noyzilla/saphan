---
title: "TOML Policy Governance, Queue Declarations, Env/URL Matchers & Multiplexed SSH Builder"
status: active
owner: "policy"
tags: [spec, policy, toml, queues, security, env-guard, url-matcher, cidr, ssh, controlmaster]
synapses: ["ARCHITECTURE.md", "CONTEXT.md", "docs/specs/daemon.md", "docs/specs/cli.md"]
---

# Spec: TOML Policy Governance, Queue Declarations, Env/URL Matchers & Multiplexed SSH Builder [ข้อกำหนดนโยบาย TOML การตั้งค่าคิว ตัวกรองสภาพแวดล้อม และการสร้างคำสั่ง SSH]

- **Last Verified**: 2027-01-01

## Domain Vocabulary
- **Canonical Terms**:
  - **Policy Manifest (`PolicyConfig`)**: The user-owned TOML file at `~/.saphan/config.toml` (`0600`) defining `allowed_dirs`, `timeout`, `[queues.<name>]`, `[policies.<group>]`, and `[hosts.<host>]`.
  - **Queue Config (`QueueConfig`)**: An optional declaration under `[queues.<name>]` setting `slots: u32` (`>= 1`, default `1`) for named work-stealing queues (or resizing the built-in `default` queue).
  - **Policy Group (`PolicyGroup`)**: A non-runnable reusable rule block under `[policies]` (`default` or named groups like `git_safe`, `dev_read`) referenced via `extends = ["group_a", "group_b"]`.
  - **Host Target (`HostTarget`)**: A runnable execution target under `[hosts]` (`local` for the workstation Mac, `<remote>` for `saphan @<remote>`, or `*` wildcard).
- **Forbidden Synonyms**: Do not use `xq.yaml`, `saphan.yml`, `capsule`, or top-level mixed `@remote` keys.

## Ownership Matrix & Blast Radius (Swarm Contract)
- **`write_scope`**: `src/policy.rs`, `src/target.rs`, `src/ssh.rs`, `docs/specs/policy.md`
- **`read_only`**: `CONTEXT.md`, `ARCHITECTURE.md`
- **Inbound Callers**: `src/daemon.rs` (evaluating incoming `EXEC_FG` / `EXEC_DETACH` binary frames, resolving queue slot capacities, and rendering `RULES` / `STATUS` responses), `src/cli.rs` (`--init-config` and offline `--rules` validation).
- **Outbound Dependencies**: Rust standard library (`std::fs::symlink_metadata`, `std::os::unix::fs::MetadataExt`, `std::net::IpAddr`), `serde`, `toml`, `ipnet`, `url`, `regex`.
- **`interface_contract`**: `PolicyConfig::load_with_source`, `PolicyConfig::default_toml`, `PolicyConfig::queue_slots`, `PolicyConfig::resolve_host`, `PolicyConfig::evaluate`, `PolicyConfig::evaluate_with_timeout`, `validate_env_overrides`, `TargetMatcher::matches`, `build_remote_ssh_args`.
- **`verify_cmd`**: `cargo test policy:: && cargo test target:: && cargo test ssh::`

## Scope & Domain Rules
- **Purpose**: Parses and validates `~/.saphan/config.toml`, validates `[queues.<name>]` slot declarations, resolves `[policies]` inheritance onto `[hosts]`, enforces working-directory, environment-variable, flag, and `curl` URL target constraints, and constructs injection-proof multiplexed OpenSSH `argv` vectors for `@<remote>` targets.
- **Invariants**:
  - **Out-of-Sandbox File Integrity (`~/.saphan/config.toml`)**: Inspected via `std::fs::symlink_metadata` (`lstat`) on every load. Must be a regular file (never a symlink), owned by `geteuid()`, with zero group/world write bits (`mode & 0o022 == 0`, canonical `0600`). Missing file falls back to built-in `hosts.local` defaults (`source = "defaults"`); malformed or insecure existing file returns an error without silent fallback.
  - **Unconditional Control-Plane Prohibition**: `saphan` itself (`program == "saphan"`) is unconditionally rejected over IPC regardless of `allow` or `cmd = "*"` rules to prevent recursive bridge loops.
  - **Named Queue Declarations (`[queues.<name>]`)**:
    - Queue names must be non-empty, must not start with `-`, and must contain only `[a-zA-Z0-9._-]`.
    - `slots` defaults to `1` and MUST be `>= 1` (`slots = 0` is rejected with `PolicyError::ParseError`).
    - `PolicyConfig::queue_slots(name)` returns the configured `slots` for `name` (or `1` for the built-in `default` queue when omitted from `[queues]`).
  - **Separated `[policies]` Templates & `[hosts]` Targets**:
    - `[policies.<name>]` blocks are reusable rule templates (`default` plus named groups). Policy group names must not start with `@`, `policies.default` cannot use `extends`, and policy groups never match `@<remote>` execution requests.
    - `[hosts.<name>]` blocks define runnable targets (`local`, remote names like `prod-01`, `sbx01`, or `*` wildcard). Leading `@` on host keys is normalized away (`prod-01`).
    - `extends` is strictly a TOML array of strings (`extends = ["group_1", "group_2"]`) resolving exclusively against `[policies]` in order (`policies.default` -> `extends[0]` -> `extends[1]` -> target block) with cycle detection. Hosts can never extend other hosts.
    - `hosts.local` inherits built-in local rules unless `inherit_defaults = false`. Remote hosts (`saphan @<remote> ...`) are **default-deny** unless `hosts.<remote>` (or `hosts."*"`) is explicitly configured with at least one effective `allow` rule.
  - **Wildcard Allow-All (`cmd = "*"`) & Precedence**:
    - Evaluation order is strictly: unconditional `saphan` block -> env-override safety check -> `allowed_dirs` check -> merged `deny` rules -> merged `allow` rules (longest ordered prefix token count wins; `cmd = "*"` has fallback score `0`) -> default-deny.
    - When `cmd = "*"` matches without `allow_targets`/`deny_targets`, commands including `curl` are permitted without target host filtering (intended for isolated test hosts), while `deny`, `deny_flags`, env guards, and `allowed_dirs` still apply.
  - **Ad-Hoc Environment Override Guard (`-e KEY=VAL`)**:
    - Keys must match `^[A-Za-z_][A-Za-z0-9_]*$` and must NEVER match dangerous loader, shell, credentials, or path-hijacking prefixes/names (case-insensitive): `DYLD_*`, `LD_*`, `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `ENV`, `BASH_ENV`, `ZDOTDIR`, `IFS`, `CDPATH`, `PYTHONPATH`, `NODE_OPTIONS`, `RUBYOPT`, `PERL5OPT`, `SSH_*`, `GIT_SSH*`, `GIT_EXEC_PATH`, `GIT_CONFIG*`, `GIT_ASKPASS`, `SUDO_*`, `SAPHAN_*`.
    - For `@<remote>` jobs, approved `-e KEY=VAL` pairs are single-quote exported (`KEY='VAL'`) ahead of `exec` in the remote command string.
  - **Working Directory Containment (`allowed_dirs`)**: Canonical `std::fs::canonicalize(cwd)` must equal or reside under at least one canonical `allowed_dirs` entry (host-level `allowed_dirs` overrides top-level `allowed_dirs`; default `["~/Workspaces", "~/oopsbox"]`), returning an actionable list of allowed directories and `-C`/`--dir` hint on denial. Relative executable paths (`./...`) are denied with an interpreter hint (`bash ...` / `sh ...`).
  - **Timeout Governance (`[timeout]` & `--timeout`)**: `default`, `max`, `detached_max`, and per-rule `timeout` accept human durations (`30s`, `15m`, `2h`) or `"0"` / `"none"` / `"unlimited"` (no timeout). CLI `--timeout <dur>` overrides `default`/rule timeout up to the effective ceiling (`max` for foreground, `detached_max` for detached/queued); requesting `0` or a duration above a finite ceiling fails fast with `PolicyError::TimeoutDenied`.
  - **Ordered Prefix, Flag & `curl` URL Target Guards**:
    - `cmd = "git push"` requires `argv[0] == "git"` and `argv[1] == "push"` (blocking leading option injection such as `git -c core.sshCommand=... push`).
    - `deny_flags` blocks exact matches (`--force`), `=` assignments (`--output=/tmp/x`), and short flag clusters (`-vf` matching `-f`).
    - When a matched rule is `curl` or declares non-empty `allow_targets`/`deny_targets`, every URL argument must use `http` or `https`, `-L`/`--location` is blocked unless `allow_redirects = true`, `@file`/`<file` payloads on `-d`/`--data*`/`--json` are blocked (`--data-raw` allowed), and every URL must match zero `deny_targets` and at least one `allow_targets` (Exact Host/IP, CIDR `ipnet::IpNet`, `.domain` apex+subdomains, `*.domain` subdomains-only, or `~<full-URL-regex>`).
  - **Multiplexed OpenSSH Remote Builder (`src/ssh.rs`)**:
    - Validates `<remote>` against `^[a-zA-Z0-9._-]+$` (non-`-` prefix).
    - Uses `hosts.<remote>.ssh` when non-empty, otherwise defaults to `<remote>` (delegating host/user/port/key lookup natively to `~/.ssh/config`), rejecting any SSH host string starting with `-`.
    - Enables automatic SSH connection reuse outside the sandbox by default (`ssh_multiplex = true` default, `ssh_persist = "5m"` default on `HostRuleSet`) using `-o ControlMaster=auto -o ControlPersist=<persist> -o ControlPath=<~/.saphan/ssh/%C>` (directory mode `0700`) so consecutive `@<remote>` commands skip SSH handshake overhead.
    - Single-quote escapes every `argv` token (`'` -> `'\''`), optionally prefixes `cd <workdir> && ` (expanding `~/` safely on remote POSIX shells via `cd "$HOME/<rel>"`), and invokes `ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=5 -o ServerAliveCountMax=3 [ControlMaster opts] -- <ssh_host> <remote_script>`.

## Interface & Data Contracts (Data-First — Lock Before Coding)

### TOML Schema (`~/.saphan/config.toml`)
```toml
allowed_dirs = ["~/Workspaces", "~/oopsbox"]

[timeout]
default = "60s"
max = "15m"
detached_max = "2h"

# Optional named queues with numeric work-stealing slots (0..slots-1; built-in 'default' has slots = 1)
# [queues.cpu]
# slots = 2

[policies.default]
deny = [
  { cmd = "saphan" },
  { cmd = "oops down --wipe-all" },
  { cmd = "oops restore" },
  { cmd = "oops restore-db" },
  { cmd = "oops restore-data" },
]

[policies.git_safe]
allow = [
  { cmd = "git status" },
  { cmd = "git fetch", timeout = "2m" },
  { cmd = "git pull", timeout = "5m" },
  { cmd = "git push", timeout = "5m", deny_flags = ["--force", "-f", "--force-with-lease", "--mirror", "--delete"] },
]

[policies.dev_read]
allow = [
  { cmd = "ls", timeout = "15s" },
]

[hosts.local]
inherit_defaults = true
extends = ["git_safe"]
allow = [
  { cmd = "oops", timeout = "10m" },
  { cmd = "gh", timeout = "2m" },
  { cmd = "cargo", timeout = "10m" },
  { cmd = "curl", timeout = "30s", allow_redirects = false, deny_flags = ["-T", "--upload-file", "-F", "--form", "-K", "--config", "-o", "--output", "-O", "--remote-name", "--remote-header-name", "--next", "-:"], allow_targets = ["localhost", "127.0.0.0/8", "::1/128", "10.240.0.0/16", ".oops"] },
]

[hosts.prod-01]
# ssh = "ops@prod-01.internal" # optional; defaults to "prod-01" via ~/.ssh/config
# ssh_multiplex = true         # default true (ControlMaster reuse in ~/.saphan/ssh/%C)
# ssh_persist = "5m"
workdir = "~/oopsbox"
extends = ["dev_read"]

[hosts.sbx01]
allow = [
  { cmd = "*", timeout = "2m" },
]
```

### Core Rust Structs (`src/policy.rs`)
- **`QueueConfig`**: `{ slots: u32 }` (default `1`, validated `>= 1`)
- **`PolicyConfig`**: `{ allowed_dirs: Vec<String>, timeout: TimeoutConfig, queues: BTreeMap<String, QueueConfig>, policies: BTreeMap<String, RuleSet>, hosts: BTreeMap<String, HostRuleSet> }`
- **`HostRuleSet`**: `{ extends: Vec<String>, inherit_defaults: Option<bool>, ssh: Option<String>, ssh_multiplex: Option<bool>, ssh_persist: Option<String>, workdir: Option<String>, allowed_dirs: Vec<String>, allow: Vec<CommandRule>, deny: Vec<CommandRule> }`
- **`CommandRule`**: `{ cmd: String, timeout: Option<String>, allow_redirects: bool, deny_flags: Vec<String>, allow_targets: Vec<String>, deny_targets: Vec<String> }`
- **`EvalDecision`**: `{ target: Option<String>, ssh_host: Option<String>, ssh_multiplex: bool, ssh_persist: String, remote_workdir: Option<String>, program: String, args: Vec<String>, env: Vec<(String, String)>, cwd: PathBuf, timeout: Option<Duration>, detached_timeout: Option<Duration>, matched_rule: String }`
- **Errors**: Deterministic `PolicyError` variants (`InsecurePermissions`, `SymlinkRejected`, `OwnerMismatch`, `ParseError`, `CyclicExtends`, `UnknownPolicyGroup`, `ControlPlaneDenied`, `EnvDenied`, `WorkDirDenied`, `TargetDenied`, `CommandDenied`, `FlagDenied`, `UrlTargetDenied`, `TimeoutDenied`).

## Acceptance & Verification
- **Happy Path**: Valid `0600` TOML loads cleanly, validates `[queues.<name>]` slot counts, merges `policies.default` + `extends` list + `hosts.<name>`, permits safe `-e RUST_LOG=debug`, permits `curl` to `127.0.0.1` and `.oops`, permits arbitrary commands under `cmd = "*"` on test hosts, and formats single-quoted `ControlMaster` SSH commands with `--`.
- **Edge / Error Path**: `0644`/`0664` or symlinked `config.toml`, `slots = 0` or `-`-prefixed queue names, `extends` pointing to a `hosts` entry or forming a cycle, dangerous `-e DYLD_INSERT_LIBRARIES=...` / `-e GIT_SSH_COMMAND=...`, unconfigured `@remote`, `git -c ... push`, `git push -vf`, `curl -L`, `curl -d @secret`, or shell metacharacters in remote args are rejected or neutralized without shell injection.
- **Automated Command**: Run `cargo test policy:: && cargo test target:: && cargo test ssh::`; MUST exit `0`.
