package xq

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	EnvInternalMarker = "OOPS_XQ_INTERNAL"
	HeartbeatInterval = 2 * time.Second
	HeartbeatStaleTTL = 6 * time.Second
	PollInterval      = 40 * time.Millisecond
)

// JobRequest is written atomically by the CLI client to <ipc_dir>/jobs/<job_id>.req.json.
type JobRequest struct {
	JobID       string   `json:"job_id"`
	Target      string   `json:"target,omitempty"`
	Cwd         string   `json:"cwd"`
	Argv        []string `json:"argv"`
	SubmittedAt string   `json:"submitted_at"`
}

// JobResponse is written atomically by the daemon to <ipc_dir>/jobs/<job_id>.res.json.
type JobResponse struct {
	JobID      string `json:"job_id"`
	ExitCode   int    `json:"exit_code"`
	Status     string `json:"status"`
	Error      string `json:"error,omitempty"`
	DurationMs int64  `json:"duration_ms"`
}

// ActiveJob represents an in-flight job tracked in <ipc_dir>/state/active.json.
type ActiveJob struct {
	JobID     string    `json:"job_id"`
	Target    string    `json:"target"`
	PID       int       `json:"pid"`
	PGID      int       `json:"pgid"`
	Cwd       string    `json:"cwd"`
	Argv      []string  `json:"argv"`
	StartedAt time.Time `json:"started_at"`
	Deadline  time.Time `json:"deadline"`
}

// TargetRulesSummary summarizes resolved allow/deny entries for one target inside state/daemon.json.
type TargetRulesSummary struct {
	Extends []string `json:"extends,omitempty"`
	WorkDir string   `json:"workdir,omitempty"`
	Allow   []string `json:"allow,omitempty"`
	Deny    []string `json:"deny,omitempty"`
}

// DaemonState exposes sandbox-readable daemon and policy metadata at <ipc_dir>/state/daemon.json.
type DaemonState struct {
	PID          int                           `json:"pid"`
	Version      string                        `json:"version,omitempty"`
	StartedAt    time.Time                     `json:"started_at"`
	PolicyPath   string                        `json:"policy_path"`
	PolicySource string                        `json:"policy_source"`
	PolicyValid  bool                          `json:"policy_valid"`
	PolicyError  string                        `json:"policy_error,omitempty"`
	AllowedDirs  []string                      `json:"allowed_dirs,omitempty"`
	Targets      map[string]TargetRulesSummary `json:"targets,omitempty"`
}

// SummarizeRule formats one CommandRule for compact human/AI display in --rules and state/daemon.json.
func SummarizeRule(r CommandRule) string {
	var parts []string
	parts = append(parts, r.Cmd)
	if r.Timeout != "" {
		parts = append(parts, fmt.Sprintf("timeout=%s", r.Timeout))
	}
	if len(r.DenyFlags) > 0 {
		parts = append(parts, fmt.Sprintf("deny_flags=%s", strings.Join(r.DenyFlags, ",")))
	}
	if len(r.AllowTargets) > 0 {
		parts = append(parts, fmt.Sprintf("allow_targets=%s", strings.Join(r.AllowTargets, ",")))
	}
	if len(r.DenyTargets) > 0 {
		parts = append(parts, fmt.Sprintf("deny_targets=%s", strings.Join(r.DenyTargets, ",")))
	}
	return strings.Join(parts, " | ")
}

// BuildDaemonState constructs a DaemonState snapshot from the loaded policy (or load error).
func BuildDaemonState(pid int, version string, startedAt time.Time, policyPath, source string, pol *Policy, polErr error) DaemonState {
	st := DaemonState{
		PID:          pid,
		Version:      version,
		StartedAt:    startedAt,
		PolicyPath:   policyPath,
		PolicySource: source,
		PolicyValid:  polErr == nil && pol != nil,
	}
	if polErr != nil {
		st.PolicyError = polErr.Error()
		return st
	}
	if pol == nil {
		return st
	}
	st.AllowedDirs = append(st.AllowedDirs, pol.AllowedDirs...)
	st.Targets = make(map[string]TargetRulesSummary, len(pol.Hosts))

	for k, rawTP := range pol.Hosts {
		resolved, _, rErr := pol.ResolveTarget(k)
		if rErr != nil {
			continue
		}
		sum := TargetRulesSummary{
			Extends: append([]string(nil), rawTP.Extends...),
			WorkDir: resolved.WorkDir,
		}
		for _, r := range resolved.Allow {
			sum.Allow = append(sum.Allow, SummarizeRule(r))
		}
		for _, r := range resolved.Deny {
			sum.Deny = append(sum.Deny, r.Cmd)
		}
		displayKey := k
		if k != "local" && !strings.HasPrefix(k, "@") {
			displayKey = "@" + k
		}
		st.Targets[displayKey] = sum
	}
	return st
}

// RequestKill writes cancellation markers into <ipc_dir>/jobs/ for one job ID or "all".
func RequestKill(ipcDir, target string) ([]string, error) {
	if err := VerifyExistingIPCDir(ipcDir); err != nil {
		return nil, fmt.Errorf("xq IPC directory not active: %w", err)
	}
	jobs, err := ReadActiveJobs(ipcDir)
	if err != nil {
		return nil, err
	}

	var matched []string
	jobsDir := filepath.Join(ipcDir, "jobs")
	for _, j := range jobs {
		if target == "all" || j.JobID == target || strings.HasPrefix(j.JobID, target) {
			cancelFile := filepath.Join(jobsDir, j.JobID+".cancel")
			if err := os.WriteFile(cancelFile, []byte("kill\n"), 0o600); err != nil {
				return matched, err
			}
			matched = append(matched, j.JobID)
		}
	}

	if len(matched) == 0 && target != "all" {
		return nil, fmt.Errorf("no active xq job matching %q", target)
	}
	return matched, nil
}

func writeJSONAtomic(dir, targetPath string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".ipc-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		cleanup()
		return err
	}
	return nil
}
