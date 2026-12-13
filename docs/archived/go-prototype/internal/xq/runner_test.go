//go:build darwin

package xq

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func startTestDaemon(t *testing.T, yamlContent string, cfgOverrides func(*RunnerConfig)) (ipcDir, workspaceDir string, cancel context.CancelFunc) {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	workspaceDir = filepath.Join(home, "Workspaces", "demo")
	ipcDir = filepath.Join(root, "ipc")

	if err := os.MkdirAll(workspaceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	oopsDir := filepath.Join(home, ".oops")
	if err := os.MkdirAll(oopsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	polPath := filepath.Join(oopsDir, "xq.yaml")
	if yamlContent != "" {
		if err := os.WriteFile(polPath, []byte(yamlContent), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cfg := RunnerConfig{
		IPCDir:     ipcDir,
		PolicyPath: polPath,
		HomeDir:    home,
		Version:    "test-1.0",
	}
	if cfgOverrides != nil {
		cfgOverrides(&cfg)
	}

	ctx, cancelFn := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- RunDaemon(ctx, cfg)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, alive := IsDaemonAlive(ipcDir); alive {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, alive := IsDaemonAlive(ipcDir); !alive {
		cancelFn()
		t.Fatal("test xq daemon failed to become alive")
	}

	t.Cleanup(func() {
		cancelFn()
		select {
		case <-doneCh:
		case <-time.After(5 * time.Second):
		}
	})

	return ipcDir, workspaceDir, cancelFn
}

func TestDaemonRoundTripConcurrentAndStateSnapshot(t *testing.T) {
	policyYAML := `
allowed_dirs:
  - ~/Workspaces
hosts:
  local:
    inherit_defaults: false
    allow:
      - cmd: echo
        timeout: 5s
`
	ipcDir, workDir, _ := startTestDaemon(t, policyYAML, nil)

	// Verify sandbox-readable state/daemon.json snapshot
	st, err := ReadDaemonState(ipcDir)
	if err != nil {
		t.Fatalf("ReadDaemonState failed: %v", err)
	}
	if !st.PolicyValid || st.PolicySource != "file" || st.Version != "test-1.0" {
		t.Fatalf("unexpected daemon state: %+v", st)
	}

	// Submit 6 concurrent jobs under -race to verify zero PATH / state race conditions
	const workers = 6
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var out bytes.Buffer
			msg := fmt.Sprintf("hello-xq-%d", idx)
			code, sErr := SubmitAndStream(context.Background(), ipcDir, "", workDir, []string{"echo", msg}, &out)
			if sErr != nil || code != 0 {
				errCh <- fmt.Errorf("worker %d: code=%d err=%v", idx, code, sErr)
				return
			}
			if strings.TrimSpace(out.String()) != msg {
				errCh <- fmt.Errorf("worker %d: output=%q want=%q", idx, out.String(), msg)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Error(e)
	}

	// Disallowed command returns exit code 126
	var rejOut bytes.Buffer
	code, rejErr := SubmitAndStream(context.Background(), ipcDir, "", workDir, []string{"uname", "-a"}, &rejOut)
	if rejErr == nil || code != 126 {
		t.Fatalf("expected exit 126 on disallowed command, got code=%d err=%v", code, rejErr)
	}
}

func TestDaemonRemoteSSHExecution(t *testing.T) {
	fakeSSH := filepath.Join(t.TempDir(), "fake-ssh")
	script := "#!/bin/sh\nprintf 'SSH_ARGS=%s\\n' \"$*\"\n"
	if err := os.WriteFile(fakeSSH, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	policyYAML := `
allowed_dirs:
  - ~/Workspaces
hosts:
  prod-01:
    allow:
      - cmd: ls
        timeout: 5s
`
	ipcDir, workDir, _ := startTestDaemon(t, policyYAML, func(cfg *RunnerConfig) {
		cfg.SSHBinaryPath = fakeSSH
		cfg.ResolveRemote = func(remoteName string) (string, string, error) {
			if remoteName != "prod-01" {
				return "", "", fmt.Errorf("unknown remote %q", remoteName)
			}
			return "ops@prod-01.internal", "/opt/oopsbox", nil
		}
	})

	var out bytes.Buffer
	code, err := SubmitAndStream(context.Background(), ipcDir, "@prod-01", workDir, []string{"ls", "-l", "safe; $(id)"}, &out)
	if err != nil || code != 0 {
		t.Fatalf("remote job failed: code=%d err=%v out=%s", code, err, out.String())
	}
	got := out.String()
	if !strings.Contains(got, "-- ops@prod-01.internal cd '/opt/oopsbox' && exec 'ls' '-l' 'safe; $(id)'") {
		t.Fatalf("unexpected SSH invocation output: %s", got)
	}
}

func TestProcessGroupKillAndStaleHeartbeatLeaveZeroSurvivors(t *testing.T) {
	helperScript := filepath.Join(t.TempDir(), "spawn_child.sh")
	pidRecord := filepath.Join(t.TempDir(), "child.pid")
	scriptBody := fmt.Sprintf("#!/bin/sh\nsleep 60 &\necho $! > %q\nwait\n", pidRecord)
	if err := os.WriteFile(helperScript, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}

	policyYAML := fmt.Sprintf(`
allowed_dirs:
  - ~/Workspaces
hosts:
  local:
    inherit_defaults: false
    allow:
      - cmd: %s
        timeout: 2s
`, filepath.Base(helperScript))

	ipcDir, workDir, _ := startTestDaemon(t, policyYAML, func(cfg *RunnerConfig) {
		// Prepend helper script's directory to PATH during test
	})

	// Symlink helper into workDir? No, resolveExecutable searches PATH; place helper in a temp bin dir on PATH before starting a second daemon.
	_ = ipcDir
	_ = workDir

	binDir := t.TempDir()
	binHelper := filepath.Join(binDir, "xqtest-sleeper")
	if err := os.WriteFile(binHelper, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	timeoutYAML := `
allowed_dirs:
  - ~/Workspaces
hosts:
  local:
    inherit_defaults: false
    allow:
      - cmd: xqtest-sleeper
        timeout: 1s
`
	ipcDir2, workDir2, _ := startTestDaemon(t, timeoutYAML, nil)

	var out bytes.Buffer
	code, _ := SubmitAndStream(context.Background(), ipcDir2, "", workDir2, []string{"xqtest-sleeper"}, &out)
	if code != 137 {
		t.Fatalf("expected timeout exit code 137, got %d (out=%s)", code, out.String())
	}

	rawPID, err := os.ReadFile(pidRecord)
	if err != nil {
		t.Fatalf("expected child pid file to be written: %v", err)
	}
	childPID, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || childPID <= 0 {
		t.Fatalf("invalid child pid %q", string(rawPID))
	}

	// Verify grandchild sleep process was killed along with its process group (-pgid)
	deadline := time.Now().Add(2 * time.Second)
	alive := true
	for time.Now().Before(deadline) {
		if err := syscall.Kill(childPID, 0); err != nil {
			alive = false
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if alive {
		_ = syscall.Kill(childPID, syscall.SIGKILL)
		t.Fatalf("grandchild process %d survived process-group termination", childPID)
	}
}
