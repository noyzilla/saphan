package xq

import (
	"fmt"
	"regexp"
	"strings"
)

var validRemoteNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

// ValidateRemoteName normalizes an @<remote> identifier and ensures it cannot inject SSH options or paths.
func ValidateRemoteName(raw string) (string, error) {
	clean := strings.TrimPrefix(strings.TrimSpace(raw), "@")
	if clean == "" {
		return "", fmt.Errorf("empty remote target name")
	}
	if !validRemoteNameRe.MatchString(clean) {
		return "", fmt.Errorf("invalid remote target name %q (allowed characters: letters, digits, '.', '_', '-')", raw)
	}
	return clean, nil
}

// ShellQuote wraps a single argument token in strict POSIX single quotes so remote login shells treat all metacharacters literally.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ShellQuoteWorkDir quotes a remote working directory while allowing leading "~/" home expansion safely.
func ShellQuoteWorkDir(dir string) string {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" || trimmed == "~" {
		return `"$HOME"`
	}
	if strings.HasPrefix(trimmed, "~/") {
		return `"$HOME"/` + ShellQuote(trimmed[2:])
	}
	return ShellQuote(trimmed)
}

// BuildRemoteSSHArgs builds non-interactive OpenSSH arguments that execute [program, args...] safely without shell injection.
func BuildRemoteSSHArgs(sshHost, remoteWorkDir, program string, args []string) ([]string, error) {
	host := strings.TrimSpace(sshHost)
	if host == "" {
		return nil, fmt.Errorf("empty SSH target host")
	}
	if strings.HasPrefix(host, "-") {
		return nil, fmt.Errorf("invalid SSH target host %q (must not start with '-')", sshHost)
	}
	if strings.TrimSpace(program) == "" {
		return nil, fmt.Errorf("empty remote command program")
	}

	quotedTokens := make([]string, 0, 1+len(args))
	quotedTokens = append(quotedTokens, ShellQuote(program))
	for _, a := range args {
		quotedTokens = append(quotedTokens, ShellQuote(a))
	}
	execCmd := "exec " + strings.Join(quotedTokens, " ")

	var remoteScript string
	if strings.TrimSpace(remoteWorkDir) != "" {
		remoteScript = fmt.Sprintf("cd %s && %s", ShellQuoteWorkDir(remoteWorkDir), execCmd)
	} else {
		remoteScript = execCmd
	}

	return []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=3",
		"--",
		host,
		remoteScript,
	}, nil
}
