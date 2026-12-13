//go:build darwin

package xq

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	LaunchAgentLabel = "com.noyzilla.oops.xq"
	killGracePeriod  = 3 * time.Second
	orphanSweepTTL   = 60 * time.Second
)

// RemoteResolver resolves a registered Oopsbox @<remote> name into an SSH host and default remote directory.
type RemoteResolver func(remoteName string) (sshHost string, remotePath string, err error)

// RunnerConfig holds paths and callbacks for the macOS Execution Queue daemon.
type RunnerConfig struct {
	IPCDir          string
	PolicyPath      string
	HomeDir         string
	SelfBinaryPath  string
	SSHBinaryPath   string
	Version         string
	ExtraRemoteTLDs func() []string
	ResolveRemote   RemoteResolver
}

type activeTracker struct {
	mu   sync.Mutex
	jobs map[string]ActiveJob
	dir  string
}

func newActiveTracker(ipcDir string) *activeTracker {
	return &activeTracker{
		jobs: make(map[string]ActiveJob),
		dir:  ipcDir,
	}
}

func (a *activeTracker) set(job ActiveJob) {
	a.mu.Lock()
	a.jobs[job.JobID] = job
	a.persistLocked()
	a.mu.Unlock()
}

func (a *activeTracker) remove(jobID string) {
	a.mu.Lock()
	delete(a.jobs, jobID)
	a.persistLocked()
	a.mu.Unlock()
}

func (a *activeTracker) persistLocked() {
	list := make([]ActiveJob, 0, len(a.jobs))
	for _, j := range a.jobs {
		list = append(list, j)
	}
	stateDir := filepath.Join(a.dir, "state")
	_ = writeJSONAtomic(stateDir, filepath.Join(stateDir, "active.json"), list)
}

// RunDaemon runs the foreground macOS Execution Queue event loop until ctx is canceled.
func RunDaemon(ctx context.Context, cfg RunnerConfig) error {
	if cfg.IPCDir == "" {
		cfg.IPCDir = DefaultIPCDir()
	}
	if cfg.HomeDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		cfg.HomeDir = home
	}
	if cfg.PolicyPath == "" {
		cfg.PolicyPath = DefaultPolicyPath(cfg.HomeDir)
	}

	if err := EnsureSecureIPCDir(cfg.IPCDir); err != nil {
		return err
	}

	startedAt := time.Now()
	searchPath := buildDaemonSearchPath(os.Getenv("PATH"))

	jobsDir := filepath.Join(cfg.IPCDir, "jobs")
	purgeDirectoryEntries(jobsDir)

	pidFile := filepath.Join(cfg.IPCDir, "daemon.pid")
	if err := os.WriteFile(pidFile, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600); err != nil {
		return fmt.Errorf("failed writing daemon pid file: %w", err)
	}
	defer os.Remove(pidFile)

	stateDir := filepath.Join(cfg.IPCDir, "state")
	daemonStateFile := filepath.Join(stateDir, "daemon.json")
	defer os.Remove(daemonStateFile)

	var stateMu sync.Mutex
	publishDaemonState := func(pol *Policy, source string, polErr error) {
		stateMu.Lock()
		defer stateMu.Unlock()
		st := BuildDaemonState(os.Getpid(), cfg.Version, startedAt, cfg.PolicyPath, source, pol, polErr)
		_ = writeJSONAtomic(stateDir, daemonStateFile, st)
	}

	var initTLDs []string
	if cfg.ExtraRemoteTLDs != nil {
		initTLDs = cfg.ExtraRemoteTLDs()
	}
	initPol, initSrc, initErr := LoadPolicyWithSource(cfg.PolicyPath, cfg.HomeDir, initTLDs)
	publishDaemonState(initPol, initSrc, initErr)

	tracker := newActiveTracker(cfg.IPCDir)
	tracker.mu.Lock()
	tracker.persistLocked()
	tracker.mu.Unlock()

	var wg sync.WaitGroup
	inFlight := make(map[string]bool)
	var inFlightMu sync.Mutex

	scanTicker := time.NewTicker(PollInterval)
	defer scanTicker.Stop()
	sweepTicker := time.NewTicker(15 * time.Second)
	defer sweepTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil

		case <-sweepTicker.C:
			sweepOrphanJobFiles(jobsDir, orphanSweepTTL)
			var tlds []string
			if cfg.ExtraRemoteTLDs != nil {
				tlds = cfg.ExtraRemoteTLDs()
			}
			pol, src, pErr := LoadPolicyWithSource(cfg.PolicyPath, cfg.HomeDir, tlds)
			publishDaemonState(pol, src, pErr)

		case <-scanTicker.C:
			entries, err := os.ReadDir(jobsDir)
			if err != nil {
				continue
			}
			for _, ent := range entries {
				name := ent.Name()
				if ent.IsDir() || !strings.HasSuffix(name, ".req.json") {
					continue
				}
				jobID := strings.TrimSuffix(name, ".req.json")

				inFlightMu.Lock()
				if inFlight[jobID] {
					inFlightMu.Unlock()
					continue
				}
				inFlight[jobID] = true
				inFlightMu.Unlock()

				reqFile := filepath.Join(jobsDir, name)
				wg.Add(1)
				go func(id, reqPath string) {
					defer wg.Done()
					defer func() {
						inFlightMu.Lock()
						delete(inFlight, id)
						inFlightMu.Unlock()
					}()
					handleJob(ctx, cfg, searchPath, publishDaemonState, tracker, jobsDir, id, reqPath)
				}(jobID, reqFile)
			}
		}
	}
}

func handleJob(
	parentCtx context.Context,
	cfg RunnerConfig,
	searchPath string,
	publishState func(*Policy, string, error),
	tracker *activeTracker,
	jobsDir, jobID, reqPath string,
) {
	start := time.Now()
	resPath := filepath.Join(jobsDir, jobID+".res.json")
	outPath := filepath.Join(jobsDir, jobID+".out")
	hbPath := filepath.Join(jobsDir, jobID+".hb")
	cancelPath := filepath.Join(jobsDir, jobID+".cancel")

	rawReq, err := os.ReadFile(reqPath)
	_ = os.Remove(reqPath)
	if err != nil {
		return
	}

	var req JobRequest
	if err := json.Unmarshal(rawReq, &req); err != nil {
		_ = writeJSONAtomic(jobsDir, resPath, JobResponse{
			JobID:    jobID,
			ExitCode: 126,
			Status:   "rejected",
			Error:    fmt.Sprintf("malformed job request: %v", err),
		})
		return
	}

	var extraTLDs []string
	if cfg.ExtraRemoteTLDs != nil {
		extraTLDs = cfg.ExtraRemoteTLDs()
	}

	pol, src, err := LoadPolicyWithSource(cfg.PolicyPath, cfg.HomeDir, extraTLDs)
	publishState(pol, src, err)
	if err != nil {
		_ = writeJSONAtomic(jobsDir, resPath, JobResponse{
			JobID:    jobID,
			ExitCode: 126,
			Status:   "rejected",
			Error:    err.Error(),
		})
		return
	}

	decision, err := pol.Evaluate(req.Target, req.Cwd, req.Argv, cfg.HomeDir)
	if err != nil {
		_ = writeJSONAtomic(jobsDir, resPath, JobResponse{
			JobID:    jobID,
			ExitCode: 126,
			Status:   "rejected",
			Error:    err.Error(),
		})
		return
	}

	var execBin string
	var execArgs []string
	targetLabel := "local"

	if decision.Target == "" {
		execBin, err = resolveExecutable(decision.Program, cfg.SelfBinaryPath, searchPath)
		if err != nil {
			_ = writeJSONAtomic(jobsDir, resPath, JobResponse{
				JobID:    jobID,
				ExitCode: 127,
				Status:   "rejected",
				Error:    err.Error(),
			})
			return
		}
		execArgs = decision.Args
	} else {
		targetLabel = "@" + decision.Target
		if cfg.ResolveRemote == nil {
			_ = writeJSONAtomic(jobsDir, resPath, JobResponse{
				JobID:    jobID,
				ExitCode: 126,
				Status:   "rejected",
				Error:    fmt.Sprintf("remote resolver is not configured for '@%s'", decision.Target),
			})
			return
		}
		sshHost, defaultRemoteDir, rErr := cfg.ResolveRemote(decision.Target)
		if rErr != nil {
			_ = writeJSONAtomic(jobsDir, resPath, JobResponse{
				JobID:    jobID,
				ExitCode: 126,
				Status:   "rejected",
				Error:    rErr.Error(),
			})
			return
		}
		remoteDir := decision.RemoteWorkDir
		if remoteDir == "" {
			remoteDir = defaultRemoteDir
		}
		sshArgs, sErr := BuildRemoteSSHArgs(sshHost, remoteDir, decision.Program, decision.Args)
		if sErr != nil {
			_ = writeJSONAtomic(jobsDir, resPath, JobResponse{
				JobID:    jobID,
				ExitCode: 126,
				Status:   "rejected",
				Error:    sErr.Error(),
			})
			return
		}
		sshBin := cfg.SSHBinaryPath
		if sshBin == "" {
			sshBin, err = resolveExecutable("ssh", "", searchPath)
			if err != nil {
				_ = writeJSONAtomic(jobsDir, resPath, JobResponse{
					JobID:    jobID,
					ExitCode: 127,
					Status:   "rejected",
					Error:    err.Error(),
				})
				return
			}
		}
		execBin = sshBin
		execArgs = sshArgs
	}

	outFile, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		_ = writeJSONAtomic(jobsDir, resPath, JobResponse{
			JobID:    jobID,
			ExitCode: 1,
			Status:   "failed",
			Error:    fmt.Sprintf("failed opening output stream: %v", err),
		})
		return
	}
	defer outFile.Close()

	cmd := exec.Command(execBin, execArgs...)
	cmd.Dir = decision.Cwd
	cmd.Stdin = nil
	cmd.Stdout = outFile
	cmd.Stderr = outFile
	cmd.Env = buildSanitizedChildEnv(searchPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		_ = writeJSONAtomic(jobsDir, resPath, JobResponse{
			JobID:      jobID,
			ExitCode:   1,
			Status:     "failed",
			Error:      fmt.Sprintf("failed starting %s: %v", decision.Program, err),
			DurationMs: time.Since(start).Milliseconds(),
		})
		return
	}

	pid := cmd.Process.Pid
	pgid, pgErr := syscall.Getpgid(pid)
	if pgErr != nil || pgid <= 0 {
		pgid = pid
	}

	deadline := start.Add(decision.Timeout)
	tracker.set(ActiveJob{
		JobID:     jobID,
		Target:    targetLabel,
		PID:       pid,
		PGID:      pgid,
		Cwd:       decision.Cwd,
		Argv:      append([]string{decision.Program}, decision.Args...),
		StartedAt: start,
		Deadline:  deadline,
	})
	defer tracker.remove(jobID)

	waitCh := make(chan error, 1)
	go func() {
		// Mandatory Wait() reaps child exit status so zero <defunct> zombie processes remain.
		waitCh <- cmd.Wait()
	}()

	monitorTicker := time.NewTicker(100 * time.Millisecond)
	defer monitorTicker.Stop()

	var termReason string
	statusLabel := "completed"

loop:
	for {
		select {
		case waitErr := <-waitCh:
			exitCode := extractExitCode(waitErr)
			_ = outFile.Sync()
			_ = writeJSONAtomic(jobsDir, resPath, JobResponse{
				JobID:      jobID,
				ExitCode:   exitCode,
				Status:     statusLabel,
				Error:      termReason,
				DurationMs: time.Since(start).Milliseconds(),
			})
			return

		case <-parentCtx.Done():
			termReason = "xq daemon shutting down"
			statusLabel = "killed"
			break loop

		case <-monitorTicker.C:
			if time.Now().After(deadline) {
				termReason = fmt.Sprintf("command exceeded timeout (%s)", decision.Timeout)
				statusLabel = "timed_out"
				break loop
			}
			if _, cErr := os.Stat(cancelPath); cErr == nil {
				termReason = "terminated by cancellation request"
				statusLabel = "killed"
				break loop
			}
			if isHeartbeatStale(hbPath, HeartbeatStaleTTL) {
				termReason = "client disconnected (stale heartbeat); process group terminated"
				statusLabel = "killed"
				break loop
			}
		}
	}

	terminateProcessGroup(pgid, waitCh)
	_ = outFile.Sync()
	_ = writeJSONAtomic(jobsDir, resPath, JobResponse{
		JobID:      jobID,
		ExitCode:   137,
		Status:     statusLabel,
		Error:      termReason,
		DurationMs: time.Since(start).Milliseconds(),
	})
}

func terminateProcessGroup(pgid int, waitCh <-chan error) {
	if pgid <= 0 {
		<-waitCh
		return
	}
	_ = syscall.Kill(-pgid, syscall.SIGTERM)

	select {
	case <-waitCh:
		return
	case <-time.After(killGracePeriod):
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-waitCh
	}
}

func isHeartbeatStale(hbPath string, ttl time.Duration) bool {
	fi, err := os.Stat(hbPath)
	if err != nil {
		return true
	}
	return time.Since(fi.ModTime()) > ttl
}

func extractExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return 1
}

func buildDaemonSearchPath(currentPath string) string {
	seen := make(map[string]bool)
	var dirs []string
	for _, p := range filepath.SplitList(currentPath) {
		p = strings.TrimSpace(p)
		if p != "" && !seen[p] {
			seen[p] = true
			dirs = append(dirs, p)
		}
	}
	for _, extra := range []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		if !seen[extra] {
			seen[extra] = true
			dirs = append(dirs, extra)
		}
	}
	return strings.Join(dirs, string(os.PathListSeparator))
}

// resolveExecutable locates program in searchPath without mutating process-wide os.Setenv (race-free).
func resolveExecutable(program, selfBinary, searchPath string) (string, error) {
	if program == "oops" && selfBinary != "" {
		if fi, err := os.Stat(selfBinary); err == nil && !fi.IsDir() {
			return selfBinary, nil
		}
	}
	for _, dir := range filepath.SplitList(searchPath) {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, program)
		fi, err := os.Stat(candidate)
		if err == nil && !fi.IsDir() && fi.Mode().Perm()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("executable %q not found in daemon PATH", program)
}

func buildSanitizedChildEnv(searchPath string) []string {
	env := os.Environ()
	overrides := map[string]string{
		"PATH":                searchPath,
		EnvInternalMarker:     "1",
		"GIT_TERMINAL_PROMPT": "0",
	}
	hasGitSSH := false
	for _, kv := range env {
		if strings.HasPrefix(kv, "GIT_SSH_COMMAND=") && len(kv) > len("GIT_SSH_COMMAND=") {
			hasGitSSH = true
			break
		}
	}
	if !hasGitSSH {
		overrides["GIT_SSH_COMMAND"] = "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new"
	}

	out := make([]string, 0, len(env)+len(overrides))
	for _, kv := range env {
		key := kv
		if idx := strings.IndexByte(kv, '='); idx >= 0 {
			key = kv[:idx]
		}
		if _, replaced := overrides[key]; !replaced {
			out = append(out, kv)
		}
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func purgeDirectoryEntries(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		_ = os.RemoveAll(filepath.Join(dir, e.Name()))
	}
}

func sweepOrphanJobFiles(jobsDir string, ttl time.Duration) {
	entries, err := os.ReadDir(jobsDir)
	if err != nil {
		return
	}
	now := time.Now()
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".res.json") {
			continue
		}
		resFile := filepath.Join(jobsDir, name)
		fi, err := os.Stat(resFile)
		if err != nil || now.Sub(fi.ModTime()) < ttl {
			continue
		}
		prefix := strings.TrimSuffix(name, ".res.json")
		for _, ext := range []string{".res.json", ".out", ".hb", ".cancel", ".req.json"} {
			_ = os.Remove(filepath.Join(jobsDir, prefix+ext))
		}
	}
}

// LaunchAgentPlistPath returns the macOS per-user LaunchAgent plist path.
func LaunchAgentPlistPath(homeDir string) string {
	return filepath.Join(homeDir, "Library", "LaunchAgents", LaunchAgentLabel+".plist")
}

// EnableLaunchAgent installs the user LaunchAgent plist and boots oops xq --daemon via launchctl.
func EnableLaunchAgent(homeDir, binaryPath string) (string, error) {
	if err := EnsureSecureIPCDir(DefaultIPCDir()); err != nil {
		return "", err
	}

	plistPath := LaunchAgentPlistPath(homeDir)
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
		return "", fmt.Errorf("failed creating LaunchAgents directory: %w", err)
	}

	logDir := filepath.Join(homeDir, ".oops", "logs")
	_ = os.MkdirAll(logDir, 0o700)
	logFile := filepath.Join(logDir, "xq-daemon.log")

	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>%s</string>
    <key>ProgramArguments</key>
    <array>
        <string>%s</string>
        <string>xq</string>
        <string>--daemon</string>
    </array>
    <key>KeepAlive</key>
    <true/>
    <key>RunAtLoad</key>
    <true/>
    <key>StandardOutPath</key>
    <string>%s</string>
    <key>StandardErrorPath</key>
    <string>%s</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    </dict>
</dict>
</plist>
`, LaunchAgentLabel, binaryPath, logFile, logFile)

	if err := os.WriteFile(plistPath, []byte(plist), 0o644); err != nil {
		return "", fmt.Errorf("failed writing LaunchAgent plist %s: %w", plistPath, err)
	}

	domainTarget := fmt.Sprintf("gui/%d", os.Getuid())
	serviceTarget := fmt.Sprintf("%s/%s", domainTarget, LaunchAgentLabel)

	_ = exec.Command("launchctl", "bootout", serviceTarget).Run()
	if out, err := exec.Command("launchctl", "bootstrap", domainTarget, plistPath).CombinedOutput(); err != nil {
		return plistPath, fmt.Errorf("launchctl bootstrap failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = exec.Command("launchctl", "kickstart", "-k", serviceTarget).Run()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, alive := IsDaemonAlive(DefaultIPCDir()); alive {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	return plistPath, nil
}

// DisableLaunchAgent stops and unloads the user LaunchAgent, kills any active jobs, and removes IPC artifacts.
func DisableLaunchAgent(homeDir string) error {
	ipcDir := DefaultIPCDir()
	_, _ = RequestKill(ipcDir, "all")

	domainTarget := fmt.Sprintf("gui/%d", os.Getuid())
	serviceTarget := fmt.Sprintf("%s/%s", domainTarget, LaunchAgentLabel)
	_ = exec.Command("launchctl", "bootout", serviceTarget).Run()

	plistPath := LaunchAgentPlistPath(homeDir)
	if err := os.Remove(plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("failed removing %s: %w", plistPath, err)
	}

	_ = os.RemoveAll(ipcDir)
	return nil
}

// KickstartIfEnabled restarts the running LaunchAgent daemon after oops selfupdate replaces the binary on macOS.
func KickstartIfEnabled(homeDir string) bool {
	plistPath := LaunchAgentPlistPath(homeDir)
	if _, err := os.Stat(plistPath); err != nil {
		return false
	}
	serviceTarget := fmt.Sprintf("gui/%d/%s", os.Getuid(), LaunchAgentLabel)
	err := exec.Command("launchctl", "kickstart", "-k", serviceTarget).Run()
	return err == nil
}

// IsSandboxSocketRestricted probes whether the current process is blocked by macOS Seatbelt from creating sockets.
func IsSandboxSocketRestricted() bool {
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)
	}
	_ = syscall.Close(fd)
	return false
}

// FormatPID returns string PID or "-" when not running.
func FormatPID(pid int) string {
	if pid <= 0 {
		return "-"
	}
	return strconv.Itoa(pid)
}
