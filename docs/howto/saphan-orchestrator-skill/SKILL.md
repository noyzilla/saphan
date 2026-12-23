---
name: saphan-orchestrator
description: Orchestrate long-running macOS host jobs and parallel background workflows via saphan and Gemini one-off schedules. Use in Gemini App when launching long builds, tests, backtests, or multi-job queues on the host Mac that need adaptive 75% scheduling, inline waits under 55 seconds, status checks, or chaining follow-up analysis and next steps.
---

# Saphan Orchestrator

Coordinate long-running `saphan` host jobs on macOS and multi-step follow-up workflows from a single Gemini App control chat without burning tokens on frequent polling.

## When to Use

- Running heavy or long-duration commands (builds, test suites, simulations, backtests, data pipelines) via `saphan`.
- Managing multiple concurrent `saphan` background jobs where finished results trigger analysis or the next queued task.
- Deciding between waiting inline in chat versus scheduling a deferred `schedules:create_one_off` wakeup check.

## Steps

### 1. Launch Jobs Detached with Clear Names (and Chain When Possible)

- Start long host commands in detached mode so they survive across turns and log cleanly:
  `saphan -d --name <job-name> <cmd> [args...]`
- Tag long-lived servers with `--service` so `--wait all` and `IDLE` ignore them:
  `saphan -d --service --name dev-api <cmd> [args...]`
- Queue CPU-heavy sequential steps directly inside the daemon using `--after` to avoid intermediate LLM wakeups:
  `saphan -d --name step2 --after step1 <cmd> [args...]`

### 2. Choose Blocking `--wait` vs. One-Off Schedule

- **Remaining time <= 55 seconds (or just checking):** Do not create a schedule. Run one blocking zero-token wait inside the current turn:
  `saphan --wait any -t 50s --tail 40`
  If it finishes within `50s`, you immediately receive `STATE`, `JOB`, `NAME`, `EXIT`, `ELAPSED`, `RUNNING`, `IDLE`, and `TAIL` in the same turn. If it exits `124` (timeout), use the returned `ELAPSED`, `RUNNING`, `IDLE`, and `TAIL` to estimate `T_rem`.
- **Remaining time 1 to 5 minutes:** Avoid looping `command_status` or `--wait` across multiple turns because every model wakeup consumes LLM tokens. Use a single minimum-interval `create_one_off` schedule.
- **Remaining time > 5 minutes:** Use `schedules:create_one_off` only (never frequent periodic `time_based` polling).

### 3. Apply the Adaptive 75% Scheduling Rule & Guardrails

- **Initial check:** Estimate total runtime `T_est` from workload size and throughput, then schedule a single `create_one_off` check at `0.75 * T_est` (for example, `45m` for an estimated `1h` job) to catch early completions.
- **Adaptive re-check:** If the job is still running on wakeup, compute actual remaining time `T_rem` from progress/rate and schedule the next `create_one_off` at `0.75 * T_rem` (or `1.05 * T_rem` when near completion).
- **Guardrails:** Enforce a minimum interval floor of `>= 5 minutes` (or `>= 10 minutes` for jobs exceeding `1 hour`) and cap checks at `3–4` rounds total per job.

### 4. Consolidate Multi-Job Queues

- When multiple detached jobs run concurrently, maintain only **one** active `create_one_off` schedule targeting the earliest expected completion (`min(0.75 * T_est)`).
- On wakeup, run `saphan --ps` (or `saphan --wait any -t 50s --tail 40`) once to inspect `RUNNING` and `IDLE`, inspect recent output via `saphan --logs <job-name> --tail 100` (or `saphan --logs <job-name> --tail 0` / piped through `grep` to read earlier stages from the full `512 KiB` ring buffer) for finished jobs, run follow-up analysis or launch the next queued job, and schedule the next single check only if `IDLE: false`.

### 5. Clean Up After Completion

- Once `IDLE: true` (queue is empty, ignoring `--service` sessions), verify via `schedules:list` and mark completed or delete any temporary one-off schedules so none remain active.

## Gotchas

- Never loop `command_status` or `--wait` repeatedly for jobs with several minutes remaining; each wake cycle adds LLM context and token cost.
- Never create separate overlapping schedules for each background job in the same queue.
- `saphan --logs <job-name>` defaults to `--tail 100`; do not assume earlier stage lines were evicted unless total job output exceeded the `512 KiB` ring buffer — pass `--tail 0` (optionally piped to `grep`) to inspect earlier output.
- Include explicit job names and `saphan --ps` / `saphan --wait any -t 50s --tail 40` / `saphan --logs <job-name>` instructions inside the `create_one_off` prompt so the wakeup turn has full context.
