//go:build !darwin

package xq

import (
	"context"
	"fmt"
	"strconv"
)

const LaunchAgentLabel = "com.noyzilla.oops.xq"

type RemoteResolver func(remoteName string) (sshHost string, remotePath string, err error)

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

func RunDaemon(_ context.Context, _ RunnerConfig) error {
	return fmt.Errorf("oops xq daemon is supported only on macOS workstations (darwin)")
}

func LaunchAgentPlistPath(_ string) string {
	return ""
}

func EnableLaunchAgent(_, _ string) (string, error) {
	return "", fmt.Errorf("oops xq --enable is supported only on macOS workstations (darwin)")
}

func DisableLaunchAgent(_ string) error {
	return fmt.Errorf("oops xq --disable is supported only on macOS workstations (darwin)")
}

func KickstartIfEnabled(_ string) bool {
	return false
}

func IsSandboxSocketRestricted() bool {
	return false
}

func FormatPID(pid int) string {
	if pid <= 0 {
		return "-"
	}
	return strconv.Itoa(pid)
}
