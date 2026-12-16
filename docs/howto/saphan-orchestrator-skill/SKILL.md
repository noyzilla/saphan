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

### 1. Launch Jobs Detached with Clear Names

- Start long host commands in detached mode so they survive across turns and log cleanly:
  `saphan -d --name <job-name> <cmd> [args...]`
- Queue CPU-heavy jobs sequentially (one at a time on the same host so they do not compete for cores); run lightweight tasks (analysis, UI edits, deploys) in parallel alongside them.

### 2. Choose Inline Wait vs. One-Off Schedule

- **Remaining time <= 55 seconds:** Do not create a schedule. Wait inline in the current turn (up to `10s` in `run_command` plus up to `45s` in `command_status`) so no extra wakeup tokens are spent.
- **Remaining time 1 to 5 minutes:** Avoid looping `command_status` across multiple 45s turns because every model wakeup consumes LLM tokens. Wait briefly only if nearly finished, or use a single minimum-interval schedule.
- **Remaining time > 5 minutes:** Use `schedules:create_one_off` only (never frequent periodic `time_based` polling).

### 3. Apply the Adaptive 75% Scheduling Rule & Guardrails

- **Initial check:** Estimate total runtime `T_est` from workload size and throughput, then schedule a single `create_one_off` check at `0.75 * T_est` (for example, `45m` for an estimated `1h` job) to catch early completions.
- **Adaptive re-check:** If the job is still running on wakeup, compute actual remaining time `T_rem` from progress/rate and schedule the next `create_one_off` at `0.75 * T_rem` (or `1.05 * T_rem` when near completion).
- **Guardrails:** Enforce a minimum interval floor of `>= 5 minutes` (or `>= 10 minutes` for jobs exceeding `1 hour`) and cap checks at `3–4` rounds total per job.

### 4. Consolidate Multi-Job Queues

- When multiple detached jobs run concurrently, maintain only **one** active `create_one_off` schedule targeting the earliest expected completion (`min(0.75 * T_est)`).
- On wakeup, run `saphan --jobs` once to inspect all jobs, pull logs via `saphan --logs <job-name>` for finished jobs, run follow-up analysis or launch the next queued job, and then schedule the next single check if jobs remain.

### 5. Clean Up After Completion

- Once the queue is empty, verify via `schedules:list` and mark completed or delete any temporary one-off schedules so none remain active.

## Gotchas

- Never loop `command_status` with 45s waits for jobs with several minutes remaining; each wake cycle adds LLM context and token cost.
- Never create separate overlapping schedules for each background job in the same queue.
- Include explicit job names and `saphan --jobs` / `saphan --logs <job-name>` instructions inside the `create_one_off` prompt so the wakeup turn has full context.
