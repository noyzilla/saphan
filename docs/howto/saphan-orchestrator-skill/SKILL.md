---
name: saphan-orchestrator
description: Orchestrate long-running macOS host jobs, slot-managed work-stealing queues, and parallel background workflows via saphan and Gemini one-off schedules. Use in Gemini App when launching long builds, tests, backtests, or multi-job queues on the host Mac that need CPU throttling, adaptive 75% scheduling, inline waits under 55 seconds, status checks, or chaining follow-up analysis and next steps.
---

# Saphan Orchestrator

Coordinate long-running `saphan` host jobs, CPU-throttled `saphan queue` pipelines, and multi-step follow-up workflows on macOS from a single Gemini App control chat without saturating CPU cores or burning tokens on frequent polling.

## When to Use

- Running heavy or long-duration commands (builds, test suites, simulations, backtests, data pipelines) via `saphan`.
- Throttling multiple CPU-heavy jobs across bounded slots (`saphan queue`) or chaining dependent pipelines (`--after`, `--on-dep-fail cancel|hold`).
- Deciding between waiting inline in chat versus scheduling a deferred `schedules:create_one_off` wakeup check.

## Steps

### 1. Launch Jobs via `saphan queue` (Bounded Concurrency) or `-d` (Immediate Detached)

- **Bounded CPU concurrency (`saphan queue`, always detached — never pass `-d`)**:
  - Enqueue into the built-in 1-slot `default` queue:
    `saphan queue run --name <job-name> <cmd> [args...]`
  - Create or resize a multi-slot queue for mixed heavy/light lanes (`0..slots-1`, exact slot match first, then work-stealing by smallest `(slot, pos)`; use `--slot 1000` for low-priority fill work):
    `saphan queue create abcwork --slots 2`
    `saphan queue run -q abcwork --slot 1 --name heavy-sim <cmd> [args...]`
  - Chain dependent steps inside the queue without head-of-line blocking (ready jobs skip past `--after` waiters) and choose failure policy (`cancel` cascades `exit 125`; `hold` keeps downstream `held(<name>)` until `<name>` is re-submitted):
    `saphan queue run -q abcwork --name step2 --after step1 --on-dep-fail hold <cmd> [args...]`
  - Pause, resume, inspect, reorder (`--insert <1..N+1|before:sel|after:sel>`), or destroy a queue (`destroy` kills all running and pending jobs in that queue):
    `saphan queue ls` / `saphan queue pause abcwork` / `saphan queue resume abcwork` / `saphan queue destroy abcwork`
- **Immediate unqueued detached jobs & services (`saphan -d`)**:
  - Start an unqueued background command immediately:
    `saphan -d --name <job-name> <cmd> [args...]`
  - Tag long-lived servers with `--service` so `--wait all` and `IDLE` ignore them:
    `saphan -d --service --name dev-api <cmd> [args...]`

### 2. Choose Blocking `--wait` vs. One-Off Schedule

- **Remaining time <= 55 seconds (or just checking):** Do not create a schedule. Run one blocking zero-token wait inside the current turn:
  `saphan --wait any -t 50s --tail 40`
  If it finishes within `50s`, you immediately receive `STATE`, `JOB`, `NAME`, `EXIT`, `ELAPSED`, `RUNNING`, `IDLE`, and `TAIL` in the same turn. If it exits `124` (timeout), use the returned `ELAPSED`, `RUNNING`, `IDLE`, and `TAIL` to estimate `T_rem`.
- **Remaining time 1 to 5 minutes:** Avoid looping `command_status` or `--wait` across multiple turns because every model wakeup consumes LLM tokens. Use a single minimum-interval `create_one_off` schedule.
- **Remaining time > 5 minutes:** Use `schedules:create_one_off` only (never frequent periodic `time_based` polling).

### 3. Apply the Adaptive 75% Scheduling Rule & Guardrails

- **Initial check:** Estimate total runtime `T_est` from workload size, queue slot count, and throughput, then schedule a single `create_one_off` check at `0.75 * T_est` (for example, `45m` for an estimated `1h` queue batch) to catch early completions.
- **Adaptive re-check:** If jobs are still progressing on wakeup, compute actual remaining time `T_rem` from progress/rate and schedule the next `create_one_off` at `0.75 * T_rem` (or `1.05 * T_rem` when near completion).
- **Guardrails:** Enforce a minimum interval floor of `>= 5 minutes` (or `>= 10 minutes` for batches exceeding `1 hour`) and cap checks at `3–4` rounds total per batch.

### 4. Consolidate Multi-Job Queues

- When multiple detached or queued jobs are active, maintain only **one** active `create_one_off` schedule targeting the earliest expected milestone or batch drain (`min(0.75 * T_est)`).
- On wakeup, run `saphan --ps -a` (or `saphan --ps` for active-only + `DONE` count, and `saphan queue ls` when managing named queues) to inspect `RUNNING`, `QUEUED`, `HELD`, `PAUSED`, and `IDLE`, inspect output via `saphan --logs <job-name> --tail 100` (or `--tail 0` piped through `grep` across the `512 KiB` ring buffer), fix and re-submit any failed upstream job that left dependents in `HELD`, and schedule the next single check only if `IDLE: false`.

### 5. Clean Up After Completion

- Once `IDLE: true` (no running or runnable queued jobs remain; `--service`, `held(...)`, and paused pending jobs do not block `IDLE` or `--wait all`), verify via `schedules:list` and mark completed or delete any temporary one-off schedules so none remain active.

## Gotchas

- Never pass `-d` to `saphan queue run` (queued jobs are always detached automatically).
- Never loop `command_status` or `--wait` repeatedly for jobs with several minutes remaining; each wake cycle adds LLM context and token cost.
- Never create separate overlapping schedules for each background job in the same queue.
- `saphan --logs <job-name>` always resolves `<job-name>` to the newest run with that name and defaults to `--tail 100`; pass `--tail 0` (optionally piped to `grep`) to inspect earlier output from the `512 KiB` ring buffer.
- Include explicit job/queue names and `saphan --ps -a` / `saphan queue ls` / `saphan --wait any -t 50s --tail 40` / `saphan --logs <job-name>` instructions inside the `create_one_off` prompt so the wakeup turn has full context.
