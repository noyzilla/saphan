package xq

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultTimeout = 60 * time.Second
	MaxTimeout     = 15 * time.Minute
)

// TimeoutConfig defines default and upper-bound execution durations.
type TimeoutConfig struct {
	Default string `yaml:"default"`
	Max     string `yaml:"max"`
}

// CommandRule defines one allow or deny rule inside ~/.oops/xq.yaml.
// Cmd may be "*" to allow all commands on a test target (subject to deny rules and control-plane guards).
type CommandRule struct {
	Cmd            string   `yaml:"cmd"`
	Timeout        string   `yaml:"timeout,omitempty"`
	AllowRedirects bool     `yaml:"allow_redirects,omitempty"`
	DenyFlags      []string `yaml:"deny_flags,omitempty"`
	AllowTargets   []string `yaml:"allow_targets,omitempty"`
	DenyTargets    []string `yaml:"deny_targets,omitempty"`
}

// TargetPolicy defines command rules and inheritance for a reusable policy group or host target.
type TargetPolicy struct {
	Extends         []string      `yaml:"extends,omitempty"`
	InheritDefaults *bool         `yaml:"inherit_defaults,omitempty"`
	WorkDir         string        `yaml:"workdir,omitempty"`
	AllowedDirs     []string      `yaml:"allowed_dirs,omitempty"`
	Allow           []CommandRule `yaml:"allow,omitempty"`
	Deny            []CommandRule `yaml:"deny,omitempty"`
}

// Policy represents ~/.oops/xq.yaml with reusable policy groups under 'policies:' and targets under 'hosts:'.
type Policy struct {
	AllowedDirs []string                `yaml:"allowed_dirs"`
	Timeout     TimeoutConfig           `yaml:"timeout"`
	Policies    map[string]TargetPolicy `yaml:"policies,omitempty"`
	Hosts       map[string]TargetPolicy `yaml:"hosts,omitempty"`
}

// EvalDecision contains validated execution parameters for an approved local or remote job.
type EvalDecision struct {
	Target        string
	Program       string
	Args          []string
	Cwd           string
	RemoteWorkDir string
	Timeout       time.Duration
	RuleCmd       string
}

// BuiltinLocalTarget returns the built-in rules for "local" when ~/.oops/xq.yaml is absent or inherit_defaults is true.
func BuiltinLocalTarget(extraRemoteTLDs []string) TargetPolicy {
	t := true
	allowTargets := []string{
		"localhost",
		"127.0.0.0/8",
		"::1/128",
		"10.240.0.0/16",
		".oops",
	}
	seen := map[string]bool{".oops": true}
	for _, tld := range extraRemoteTLDs {
		clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tld), "."))
		if clean == "" {
			continue
		}
		dotTLD := "." + clean
		if !seen[dotTLD] {
			seen[dotTLD] = true
			allowTargets = append(allowTargets, dotTLD)
		}
	}

	return TargetPolicy{
		InheritDefaults: &t,
		Allow: []CommandRule{
			{
				Cmd:     "oops",
				Timeout: "10m",
			},
			{
				Cmd:       "git push",
				DenyFlags: []string{"--force", "-f", "--force-with-lease", "--mirror", "--delete"},
				Timeout:   "5m",
			},
			{
				Cmd:     "git pull",
				Timeout: "5m",
			},
			{
				Cmd:     "git fetch",
				Timeout: "2m",
			},
			{
				Cmd:            "curl",
				Timeout:        "30s",
				AllowRedirects: false,
				DenyFlags: []string{
					"-T", "--upload-file",
					"-F", "--form",
					"-K", "--config",
					"-o", "--output",
					"-O", "--remote-name",
					"--remote-header-name",
					"--next", "-:",
				},
				AllowTargets: allowTargets,
			},
		},
		Deny: []CommandRule{
			{Cmd: "oops xq"},
			{Cmd: "oops skill"},
			{Cmd: "oops selfupdate"},
			{Cmd: "oops down --wipe-all"},
			{Cmd: "oops restore"},
			{Cmd: "oops restore-db"},
			{Cmd: "oops restore-data"},
		},
	}
}

// DefaultPolicy returns the built-in macOS workstation policy when ~/.oops/xq.yaml is absent.
func DefaultPolicy(homeDir string, extraRemoteTLDs []string) *Policy {
	var allowedDirs []string
	if homeDir != "" {
		allowedDirs = []string{
			filepath.Join(homeDir, "Workspaces"),
			filepath.Join(homeDir, "oopsbox"),
		}
	}

	return &Policy{
		AllowedDirs: allowedDirs,
		Timeout: TimeoutConfig{
			Default: "60s",
			Max:     "15m",
		},
		Policies: map[string]TargetPolicy{},
		Hosts: map[string]TargetPolicy{
			"local": BuiltinLocalTarget(extraRemoteTLDs),
		},
	}
}

// DefaultPolicyYAML renders a starter ~/.oops/xq.yaml template for operators.
func DefaultPolicyYAML() string {
	return `# Oops Execution Queue Policy (~/.oops/xq.yaml)
# File mode must be 0600 (readable/writable only by current user) and must not be a symlink.
allowed_dirs:
  - ~/Workspaces
  - ~/oopsbox

timeout:
  default: 60s
  max: 15m

# Reusable rule groups (extendable via YAML list 'extends: [group_1, group_2]')
policies:
  default:
    deny:
      - cmd: oops xq
      - cmd: oops skill
      - cmd: oops selfupdate
      - cmd: oops down --wipe-all
      - cmd: oops restore
      - cmd: oops restore-db
      - cmd: oops restore-data

  # dev_tools:
  #   allow:
  #     - cmd: git status
  #     - cmd: ls
  #       timeout: 15s

# Runnable hosts ('local' for this Mac; remote names for 'oops xq @<remote> ...')
# Host blocks cannot be extended by other hosts.
hosts:
  local:
    inherit_defaults: true
    allow:
      - cmd: oops
        timeout: 10m
      - cmd: git push
        deny_flags: ["--force", "-f", "--force-with-lease", "--mirror", "--delete"]
        timeout: 5m
      - cmd: git pull
        timeout: 5m
      - cmd: git fetch
        timeout: 2m
      - cmd: curl
        timeout: 30s
        allow_redirects: false
        deny_flags: ["-T", "--upload-file", "-F", "--form", "-K", "--config", "-o", "--output", "-O", "--remote-name", "--remote-header-name", "--next", "-:"]
        allow_targets:
          - "localhost"
          - "127.0.0.0/8"
          - "::1/128"
          - "10.240.0.0/16"
          - ".oops"

  # prod-01:
  #   extends:
  #     - dev_tools
  #   workdir: ~/oopsbox
  #   deny:
  #     - cmd: rm
  #
  # sbx01:
  #   allow:
  #     - cmd: "*"
  #       timeout: 2m
`
}

// LoadPolicy loads and validates ~/.oops/xq.yaml, falling back to DefaultPolicy when absent.
func LoadPolicy(policyPath, homeDir string, extraRemoteTLDs []string) (*Policy, error) {
	pol, _, err := LoadPolicyWithSource(policyPath, homeDir, extraRemoteTLDs)
	return pol, err
}

// LoadPolicyWithSource loads ~/.oops/xq.yaml and reports whether rules came from "defaults" or "file".
func LoadPolicyWithSource(policyPath, homeDir string, extraRemoteTLDs []string) (*Policy, string, error) {
	defaults := DefaultPolicy(homeDir, extraRemoteTLDs)
	if strings.TrimSpace(policyPath) == "" {
		return defaults, "defaults", nil
	}

	fi, err := os.Lstat(policyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return defaults, "defaults", nil
		}
		return nil, "file", fmt.Errorf("failed inspecting policy file %s: %w", policyPath, err)
	}

	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, "file", fmt.Errorf("policy file %s must not be a symlink", policyPath)
	}
	if !fi.Mode().IsRegular() {
		return nil, "file", fmt.Errorf("policy file %s must be a regular file", policyPath)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, "file", fmt.Errorf("policy file %s has insecure permissions %04o (must not be group/world writable; run chmod 600)", policyPath, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Getuid() {
			return nil, "file", fmt.Errorf("policy file %s is owned by uid %d, expected current uid %d", policyPath, st.Uid, os.Getuid())
		}
	}

	raw, err := os.ReadFile(policyPath)
	if err != nil {
		return nil, "file", fmt.Errorf("failed reading policy file %s: %w", policyPath, err)
	}

	var userPol Policy
	if err := yaml.Unmarshal(raw, &userPol); err != nil {
		return nil, "file", fmt.Errorf("invalid YAML in policy file %s: %w", policyPath, err)
	}

	return mergePolicies(defaults, &userPol, homeDir, extraRemoteTLDs)
}

func normalizePolicyKey(raw string) string {
	k := strings.TrimSpace(raw)
	if strings.EqualFold(k, "default") {
		return "default"
	}
	return k
}

func normalizeHostKey(raw string) string {
	k := strings.TrimPrefix(strings.TrimSpace(raw), "@")
	if k == "" {
		return ""
	}
	if strings.EqualFold(k, "local") {
		return "local"
	}
	return k
}

func mergePolicies(defaults, custom *Policy, homeDir string, extraRemoteTLDs []string) (*Policy, string, error) {
	out := &Policy{
		Timeout:  defaults.Timeout,
		Policies: make(map[string]TargetPolicy),
		Hosts:    make(map[string]TargetPolicy),
	}

	if len(custom.AllowedDirs) > 0 {
		for _, d := range custom.AllowedDirs {
			out.AllowedDirs = append(out.AllowedDirs, expandTilde(d, homeDir))
		}
	} else {
		out.AllowedDirs = append(out.AllowedDirs, defaults.AllowedDirs...)
	}

	if strings.TrimSpace(custom.Timeout.Default) != "" {
		out.Timeout.Default = strings.TrimSpace(custom.Timeout.Default)
	}
	if strings.TrimSpace(custom.Timeout.Max) != "" {
		out.Timeout.Max = strings.TrimSpace(custom.Timeout.Max)
	}

	for rawKey, tp := range custom.Policies {
		normKey := normalizePolicyKey(rawKey)
		if normKey == "" {
			continue
		}
		if strings.HasPrefix(normKey, "@") {
			return nil, "file", fmt.Errorf("policy group %q must not start with '@'", rawKey)
		}
		if normKey == "default" && len(tp.Extends) > 0 {
			return nil, "file", fmt.Errorf("policy 'default' cannot use 'extends'")
		}
		if len(tp.AllowedDirs) > 0 {
			expanded := make([]string, 0, len(tp.AllowedDirs))
			for _, d := range tp.AllowedDirs {
				expanded = append(expanded, expandTilde(d, homeDir))
			}
			tp.AllowedDirs = expanded
		}
		out.Policies[normKey] = tp
	}

	for rawKey, tp := range custom.Hosts {
		normKey := normalizeHostKey(rawKey)
		if normKey == "" {
			continue
		}
		if len(tp.AllowedDirs) > 0 {
			expanded := make([]string, 0, len(tp.AllowedDirs))
			for _, d := range tp.AllowedDirs {
				expanded = append(expanded, expandTilde(d, homeDir))
			}
			tp.AllowedDirs = expanded
		}
		out.Hosts[normKey] = tp
	}

	// Ensure "local" exists and inherits built-in defaults unless inherit_defaults: false
	builtinLocal := BuiltinLocalTarget(extraRemoteTLDs)
	localTP, exists := out.Hosts["local"]
	if !exists {
		out.Hosts["local"] = builtinLocal
	} else {
		inherit := true
		if localTP.InheritDefaults != nil {
			inherit = *localTP.InheritDefaults
		}
		if inherit {
			localTP = mergeTargetPair(localTP, builtinLocal)
		}
		localTP.InheritDefaults = &inherit
		out.Hosts["local"] = localTP
	}

	// Eagerly validate all policy group extends chains and host extends references.
	for k := range out.Policies {
		if k == "default" {
			continue
		}
		if _, err := out.resolvePolicyGroup(k, map[string]bool{}); err != nil {
			return nil, "file", err
		}
	}
	for k := range out.Hosts {
		if _, _, err := out.ResolveTarget(k); err != nil {
			return nil, "file", err
		}
	}

	return out, "file", nil
}

// mergeTargetPair merges child (higher priority) over parent (lower priority).
func mergeTargetPair(child, parent TargetPolicy) TargetPolicy {
	merged := TargetPolicy{
		WorkDir: child.WorkDir,
	}
	if merged.WorkDir == "" {
		merged.WorkDir = parent.WorkDir
	}
	if len(child.AllowedDirs) > 0 {
		merged.AllowedDirs = append(merged.AllowedDirs, child.AllowedDirs...)
	} else {
		merged.AllowedDirs = append(merged.AllowedDirs, parent.AllowedDirs...)
	}

	seenAllow := make(map[string]bool, len(child.Allow))
	for _, r := range child.Allow {
		key := strings.Join(strings.Fields(r.Cmd), " ")
		seenAllow[key] = true
		merged.Allow = append(merged.Allow, r)
	}
	for _, r := range parent.Allow {
		key := strings.Join(strings.Fields(r.Cmd), " ")
		if !seenAllow[key] {
			merged.Allow = append(merged.Allow, r)
		}
	}

	merged.Deny = append(merged.Deny, child.Deny...)
	merged.Deny = append(merged.Deny, parent.Deny...)
	return merged
}

// ResolveTarget resolves the effective policy for "local" or a remote host (e.g. "prod-01" or "@prod-01"),
// applying policy.default -> host.extends (in order) -> host.<target>. Hosts cannot extend other hosts.
func (p *Policy) ResolveTarget(targetName string) (TargetPolicy, bool, error) {
	key := normalizeHostKey(targetName)
	if key == "" {
		key = "local"
	}

	hostTP, hasTarget := p.Hosts[key]
	if !hasTarget {
		if key != "local" {
			if wildTP, hasWild := p.Hosts["*"]; hasWild {
				hostTP = wildTP
			} else {
				return TargetPolicy{}, false, nil
			}
		} else {
			return TargetPolicy{}, false, nil
		}
	}

	base := TargetPolicy{}
	if defTP, hasDef := p.Policies["default"]; hasDef {
		base = defTP
	}

	for _, rawExt := range hostTP.Extends {
		ext := normalizePolicyKey(rawExt)
		if ext == "" || ext == "default" {
			continue
		}
		grp, err := p.resolvePolicyGroup(ext, map[string]bool{})
		if err != nil {
			return TargetPolicy{}, false, fmt.Errorf("host %q: %w", key, err)
		}
		base = mergeTargetPair(grp, base)
	}

	resolved := mergeTargetPair(hostTP, base)
	return resolved, true, nil
}

func (p *Policy) resolvePolicyGroup(name string, visited map[string]bool) (TargetPolicy, error) {
	k := normalizePolicyKey(name)
	if visited[k] {
		return TargetPolicy{}, fmt.Errorf("cyclic 'extends' reference involving policy %q", k)
	}
	tp, ok := p.Policies[k]
	if !ok {
		return TargetPolicy{}, fmt.Errorf("extends unknown policy %q (only blocks under 'policies:' can be extended)", k)
	}

	visited[k] = true
	defer delete(visited, k)

	base := TargetPolicy{}
	for _, rawExt := range tp.Extends {
		ext := normalizePolicyKey(rawExt)
		if ext == "" || ext == "default" {
			continue
		}
		parent, err := p.resolvePolicyGroup(ext, visited)
		if err != nil {
			return TargetPolicy{}, err
		}
		base = mergeTargetPair(parent, base)
	}
	return mergeTargetPair(tp, base), nil
}

// ConfiguredRemoteNames returns sorted remote host keys configured under 'hosts:' (excluding 'local').
func (p *Policy) ConfiguredRemoteNames() []string {
	var names []string
	for k := range p.Hosts {
		if k == "local" {
			continue
		}
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// Evaluate validates working directory containment, target rules (local vs @<remote>), deny/allow precedence, flag guards, and URL target rules.
func (p *Policy) Evaluate(target, cwd string, argv []string, homeDir string) (*EvalDecision, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return nil, fmt.Errorf("empty command argv")
	}

	rawProg := strings.TrimSpace(argv[0])
	if strings.Contains(rawProg, "/") && !filepath.IsAbs(rawProg) {
		return nil, fmt.Errorf("relative executable path %q is not permitted", rawProg)
	}
	progName := filepath.Base(rawProg)

	normalizedArgv := make([]string, len(argv))
	normalizedArgv[0] = progName
	copy(normalizedArgv[1:], argv[1:])

	// Unconditional control-plane guard: oops xq, oops skill, and oops selfupdate can never run via IPC.
	if progName == "oops" {
		for _, forbidden := range []string{"xq", "skill", "selfupdate"} {
			if hasSubcommandToken(normalizedArgv[1:], forbidden) {
				return nil, fmt.Errorf("control-plane command 'oops %s' is unconditionally denied over xq IPC", forbidden)
			}
		}
	}

	var cleanTarget string
	lookupKey := "local"
	if strings.TrimSpace(target) != "" {
		var rErr error
		cleanTarget, rErr = ValidateRemoteName(target)
		if rErr != nil {
			return nil, rErr
		}
		lookupKey = cleanTarget
	}

	resolvedTP, found, err := p.ResolveTarget(lookupKey)
	if err != nil {
		return nil, err
	}
	if !found || len(resolvedTP.Allow) == 0 {
		if cleanTarget != "" {
			return nil, fmt.Errorf("remote target '@%s' is not permitted (no allow rules configured for '@%s' in ~/.oops/xq.yaml)", cleanTarget, cleanTarget)
		}
		return nil, fmt.Errorf("no allow rules configured for local target in ~/.oops/xq.yaml")
	}

	allowedDirs := p.AllowedDirs
	if len(resolvedTP.AllowedDirs) > 0 {
		allowedDirs = resolvedTP.AllowedDirs
	}
	canonCwd, err := validateWorkingDir(cwd, allowedDirs, homeDir)
	if err != nil {
		return nil, err
	}

	for _, denyRule := range resolvedTP.Deny {
		if matchesDenyRule(normalizedArgv, denyRule.Cmd) {
			return nil, fmt.Errorf("command %q blocked by deny rule %q", strings.Join(normalizedArgv, " "), denyRule.Cmd)
		}
	}

	var matchedRule *CommandRule
	bestScore := -1
	for i := range resolvedTP.Allow {
		rule := &resolvedTP.Allow[i]
		trimmedCmd := strings.TrimSpace(rule.Cmd)
		if trimmedCmd == "*" {
			if bestScore < 0 {
				matchedRule = rule
				bestScore = 0
			}
			continue
		}
		tokens := strings.Fields(trimmedCmd)
		if len(tokens) == 0 {
			continue
		}
		if matchesOrderedPrefix(normalizedArgv, tokens) && len(tokens) > bestScore {
			matchedRule = rule
			bestScore = len(tokens)
		}
	}

	if matchedRule == nil {
		if cleanTarget != "" {
			return nil, fmt.Errorf("command %q is not permitted on '@%s' by any allow rule", strings.Join(normalizedArgv, " "), cleanTarget)
		}
		return nil, fmt.Errorf("command %q is not permitted by any allow rule", strings.Join(normalizedArgv, " "))
	}

	remainingArgs := normalizedArgv[1:]
	if bestScore > 0 {
		remainingArgs = normalizedArgv[bestScore:]
	}
	if blockedFlag := findDeniedFlag(remainingArgs, matchedRule.DenyFlags); blockedFlag != "" {
		return nil, fmt.Errorf("flag %q is denied for command %q", blockedFlag, matchedRule.Cmd)
	}

	// Only enforce curl URL target matching if the matched rule is specifically curl or declares target filters.
	// When cmd: "*" is used without allow_targets/deny_targets (e.g. test hosts), allow curl unrestricted.
	isCurlRule := matchedRule.Cmd == "curl" || strings.HasPrefix(strings.TrimSpace(matchedRule.Cmd), "curl ")
	if isCurlRule || len(matchedRule.AllowTargets) > 0 || len(matchedRule.DenyTargets) > 0 {
		matcher, mErr := NewTargetMatcher(matchedRule.AllowTargets, matchedRule.DenyTargets)
		if mErr != nil {
			return nil, mErr
		}
		if err := ValidateCurlInvocation(remainingArgs, matchedRule.AllowRedirects, matcher); err != nil {
			return nil, err
		}
	}

	finalArgs := append([]string(nil), normalizedArgv[1:]...)
	if progName == "oops" {
		normArgs, nErr := normalizeOopsNonInteractiveArgs(finalArgs)
		if nErr != nil {
			return nil, nErr
		}
		finalArgs = normArgs
	}

	dur := resolveRuleTimeout(matchedRule.Timeout, p.Timeout)

	return &EvalDecision{
		Target:        cleanTarget,
		Program:       progName,
		Args:          finalArgs,
		Cwd:           canonCwd,
		RemoteWorkDir: strings.TrimSpace(resolvedTP.WorkDir),
		Timeout:       dur,
		RuleCmd:       matchedRule.Cmd,
	}, nil
}

func validateWorkingDir(cwd string, allowedDirs []string, homeDir string) (string, error) {
	if strings.TrimSpace(cwd) == "" {
		return "", fmt.Errorf("working directory is required")
	}
	absCwd, err := filepath.Abs(expandTilde(cwd, homeDir))
	if err != nil {
		return "", fmt.Errorf("invalid working directory %q: %w", cwd, err)
	}
	evalCwd, err := filepath.EvalSymlinks(absCwd)
	if err != nil {
		return "", fmt.Errorf("working directory %q does not exist or cannot be resolved: %w", cwd, err)
	}

	if len(allowedDirs) == 0 {
		return "", fmt.Errorf("no allowed_dirs configured in policy")
	}

	for _, allowed := range allowedDirs {
		expanded := expandTilde(strings.TrimSpace(allowed), homeDir)
		if expanded == "" {
			continue
		}
		absAllowed, aErr := filepath.Abs(expanded)
		if aErr != nil {
			continue
		}
		canonAllowed := absAllowed
		if resolved, rErr := filepath.EvalSymlinks(absAllowed); rErr == nil {
			canonAllowed = resolved
		}
		if evalCwd == canonAllowed || strings.HasPrefix(evalCwd, canonAllowed+string(filepath.Separator)) {
			return evalCwd, nil
		}
	}

	return "", fmt.Errorf("working directory %q is outside policy allowed_dirs", evalCwd)
}

func matchesOrderedPrefix(argv, ruleTokens []string) bool {
	if len(argv) < len(ruleTokens) {
		return false
	}
	for i, tok := range ruleTokens {
		if argv[i] != tok {
			return false
		}
	}
	return true
}

func matchesDenyRule(argv []string, ruleCmd string) bool {
	tokens := strings.Fields(ruleCmd)
	if len(tokens) == 0 || len(argv) == 0 {
		return false
	}

	var prefixTokens []string
	var requiredFlags []string
	for _, t := range tokens {
		if strings.HasPrefix(t, "-") {
			requiredFlags = append(requiredFlags, t)
		} else if len(requiredFlags) == 0 {
			prefixTokens = append(prefixTokens, t)
		} else {
			requiredFlags = append(requiredFlags, t)
		}
	}

	effectiveArgv := argv
	if argv[0] == "oops" && len(prefixTokens) > 1 {
		effectiveArgv = stripOopsGlobalDirFlags(argv)
	}

	if !matchesOrderedPrefix(effectiveArgv, prefixTokens) {
		return false
	}

	trailing := effectiveArgv[len(prefixTokens):]
	for _, rf := range requiredFlags {
		if findDeniedFlag(trailing, []string{rf}) == "" {
			return false
		}
	}
	return true
}

func stripOopsGlobalDirFlags(argv []string) []string {
	if len(argv) <= 1 {
		return argv
	}
	out := []string{argv[0]}
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		if tok == "-C" || tok == "--dir" {
			i++
			continue
		}
		if strings.HasPrefix(tok, "--dir=") || (strings.HasPrefix(tok, "-C") && len(tok) > 2) {
			continue
		}
		out = append(out, tok)
	}
	return out
}

func hasSubcommandToken(args []string, sub string) bool {
	stripped := stripOopsGlobalDirFlags(append([]string{"oops"}, args...))
	return len(stripped) > 1 && stripped[1] == sub
}

func findDeniedFlag(args, denyFlags []string) string {
	if len(denyFlags) == 0 {
		return ""
	}
	for _, arg := range args {
		for _, df := range denyFlags {
			df = strings.TrimSpace(df)
			if df == "" {
				continue
			}
			if arg == df || strings.HasPrefix(arg, df+"=") {
				return df
			}
			if len(df) == 2 && df[0] == '-' && df[1] != '-' && strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) > 2 {
				if strings.ContainsRune(arg[1:], rune(df[1])) {
					return df
				}
			}
		}
	}
	return ""
}

func normalizeOopsNonInteractiveArgs(args []string) ([]string, error) {
	stripped := stripOopsGlobalDirFlags(append([]string{"oops"}, args...))
	if len(stripped) <= 1 {
		return args, nil
	}
	sub := stripped[1]

	switch sub {
	case "logs":
		if findDeniedFlag(args, []string{"-f", "--follow"}) != "" {
			return nil, fmt.Errorf("'oops logs -f' (streaming follow) is blocked in non-interactive xq execution; omit -f")
		}
	case "up", "access-log":
		if !containsAnyFlag(args, "-d", "--no-follow") {
			args = append(args, "-d")
		}
	case "stats":
		if !containsAnyFlag(args, "--no-stream") {
			args = append(args, "--no-stream")
		}
	case "rx":
		if containsToken(args, "logs") && findDeniedFlag(args, []string{"-f", "--follow"}) != "" {
			return nil, fmt.Errorf("'oops rx ... logs -f' is blocked in non-interactive xq execution; omit -f")
		}
		if (containsToken(args, "up") || containsToken(args, "access-log")) && !containsAnyFlag(args, "-d", "--no-follow") {
			args = append(args, "-d")
		}
	}

	return args, nil
}

func containsAnyFlag(args []string, flags ...string) bool {
	return findDeniedFlag(args, flags) != ""
}

func containsToken(args []string, target string) bool {
	for _, a := range args {
		if a == target {
			return true
		}
	}
	return false
}

func resolveRuleTimeout(ruleTimeout string, cfg TimeoutConfig) time.Duration {
	defDur := DefaultTimeout
	if d, err := time.ParseDuration(strings.TrimSpace(cfg.Default)); err == nil && d > 0 {
		defDur = d
	}
	maxDur := MaxTimeout
	if d, err := time.ParseDuration(strings.TrimSpace(cfg.Max)); err == nil && d > 0 {
		maxDur = d
	}

	chosen := defDur
	if d, err := time.ParseDuration(strings.TrimSpace(ruleTimeout)); err == nil && d > 0 {
		chosen = d
	}
	if chosen > maxDur {
		chosen = maxDur
	}
	return chosen
}

func expandTilde(path, homeDir string) string {
	if path == "~" && homeDir != "" {
		return homeDir
	}
	if strings.HasPrefix(path, "~/") && homeDir != "" {
		return filepath.Join(homeDir, path[2:])
	}
	return path
}
