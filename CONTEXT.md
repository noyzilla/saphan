# Domain Context & Ubiquitous Language

Official domain glossary for `saphan`. Align Rust types, TOML keys, binary IPC frames, CLI flags, tests, and specs with canonical terms below.

| Concept | Canonical Identifier | Definition | Permitted Synonyms (Scoped) | Avoid (Prohibited) |
| :--- | :--- | :--- | :--- | :--- |
| Saphan Bridge | `saphan` | macOS `launchd` daemon and CLI client bridging structured commands out of socket-restricted sandboxes to `local` or `@<remote>` | Execution Bridge (prose) | `oops-xq`, `agent-runner`, `rx-bridge`, `sbx` |
| Policy Manifest | `config.toml` (`PolicyConfig`) | User-owned `0600` TOML file at `~/.saphan/config.toml` containing `allowed_dirs`, `timeout`, `queues`, `policies`, and `hosts` | Policy Config | `xq.yaml`, `saphan.yml`, `rules.json` |
| Policy Group | `policies.<name>` (`PolicyGroup`) | Reusable non-runnable rule block under `[policies]` (`default` or named groups referenced via `extends = [...]`) | Rule Group | `template`, `preset`, `role` |
| Host Target | `hosts.<name>` (`HostTarget`) | Runnable execution target under `[hosts]` (`local` for this Mac, `<remote>` for `saphan @<remote>`, or `*` wildcard) | Target Host | `capsule`, `node`, `worker_host` |
| Execution Queue | `queues.<name>` (`QueueState`, `saphan queue`) | Built-in `default` or configured/runtime named queue throttling detached jobs across numeric work-stealing slots (`0..slots-1`) with pause/resume/destroy and `--on-dep-fail cancel\|hold` | Named Queue, Work Queue | `worker_pool`, `lane_name`, `cron_queue` |
| FIFO Runtime Dir | `/tmp/saphan-<uid>/` | Per-user `0700` directory holding `daemon.lock`, `alive.fifo`, `submit.fifo`, `jobs/<job_id>/`, and `watch/` without Unix/TCP sockets or JSON polling | IPC Directory | `socket_dir`, `json_queue` |
| Detached Session | `DetachedSession` (`-d`, `--detach`, `queue run`) | Background `-pgid` process supervised by the daemon across CLI turns with a bounded in-memory output ring buffer for `--logs` and `--attach` | Background Job | `tmux_pane`, `orphan_proc` |
| Watch Stream | `WatchSubscriber` (`--watch`) | Live operator FIFO subscriber under `/tmp/saphan-<uid>/watch/` receiving real-time execution/rejection audit lines | Live Monitor | `tail_json` |

## Maintenance Guidelines
- **Consult Before Naming**: Check this glossary before creating structs, TOML keys, binary IPC opcodes, or CLI flags.
- **Define During Planning**: Add newly introduced domain concepts here during `Phase 1`/`Phase 2` planning before naming code identifiers.
- **Reject Drift in Review**: Reject code or specs introducing terms listed under `Avoid`.
