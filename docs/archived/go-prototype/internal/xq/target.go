package xq

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

type targetKind int

const (
	targetExactHost targetKind = iota
	targetCIDR
	targetDotDomain
	targetWildcardSubdomain
	targetURLRegex
)

type compiledTarget struct {
	raw    string
	kind   targetKind
	host   string
	prefix netip.Prefix
	re     *regexp.Regexp
}

// TargetMatcher evaluates HTTP/HTTPS URLs against allow_targets and deny_targets patterns.
type TargetMatcher struct {
	allow []compiledTarget
	deny  []compiledTarget
}

// NewTargetMatcher compiles allow_targets and deny_targets pattern lists.
func NewTargetMatcher(allowPatterns, denyPatterns []string) (*TargetMatcher, error) {
	allow, err := compileTargetList(allowPatterns)
	if err != nil {
		return nil, fmt.Errorf("invalid allow_targets: %w", err)
	}
	deny, err := compileTargetList(denyPatterns)
	if err != nil {
		return nil, fmt.Errorf("invalid deny_targets: %w", err)
	}
	return &TargetMatcher{allow: allow, deny: deny}, nil
}

func compileTargetList(patterns []string) ([]compiledTarget, error) {
	out := make([]compiledTarget, 0, len(patterns))
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}

		if strings.HasPrefix(p, "~") {
			expr := strings.TrimPrefix(p, "~")
			if expr == "" {
				return nil, fmt.Errorf("empty regex pattern %q", raw)
			}
			re, err := regexp.Compile(expr)
			if err != nil {
				return nil, fmt.Errorf("invalid regex %q: %w", raw, err)
			}
			out = append(out, compiledTarget{raw: raw, kind: targetURLRegex, re: re})
			continue
		}

		if strings.Contains(p, "/") {
			prefix, err := netip.ParsePrefix(p)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR prefix %q: %w", raw, err)
			}
			out = append(out, compiledTarget{raw: raw, kind: targetCIDR, prefix: prefix.Masked()})
			continue
		}

		lower := strings.ToLower(p)
		if strings.HasPrefix(lower, "*.") {
			domain := strings.TrimPrefix(lower, "*.")
			if domain == "" || strings.Contains(domain, "*") {
				return nil, fmt.Errorf("invalid wildcard domain %q", raw)
			}
			out = append(out, compiledTarget{raw: raw, kind: targetWildcardSubdomain, host: domain})
			continue
		}

		if strings.HasPrefix(lower, ".") {
			domain := strings.TrimPrefix(lower, ".")
			if domain == "" || strings.Contains(domain, "*") {
				return nil, fmt.Errorf("invalid leading-dot domain %q", raw)
			}
			out = append(out, compiledTarget{raw: raw, kind: targetDotDomain, host: domain})
			continue
		}

		out = append(out, compiledTarget{raw: raw, kind: targetExactHost, host: lower})
	}
	return out, nil
}

// CheckURL validates a single URL string against scheme constraints, deny_targets, and allow_targets.
func (m *TargetMatcher) CheckURL(rawURL string) error {
	normalized := strings.TrimSpace(rawURL)
	if normalized == "" {
		return fmt.Errorf("empty URL")
	}

	// Curl permits bare host[:port][/path] defaulting to http:// when no scheme is present.
	if !strings.Contains(normalized, "://") {
		if strings.HasPrefix(normalized, "/") || (strings.Contains(normalized, ":") && !hasHostPortShape(normalized)) {
			return fmt.Errorf("unsupported URL format %q (only http:// and https:// are permitted)", rawURL)
		}
		normalized = "http://" + normalized
	}

	u, err := url.Parse(normalized)
	if err != nil {
		return fmt.Errorf("malformed URL %q: %w", rawURL, err)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("scheme %q is not permitted in %q (only http and https are allowed)", u.Scheme, rawURL)
	}

	host := strings.ToLower(u.Hostname())
	if host == "" {
		return fmt.Errorf("URL %q is missing a hostname", rawURL)
	}

	fullURL := u.String()
	ipAddr, hasIP := parseLiteralIP(host)

	for _, rule := range m.deny {
		if rule.matches(host, ipAddr, hasIP, fullURL) {
			return fmt.Errorf("URL %q blocked by deny_targets pattern %q", rawURL, rule.raw)
		}
	}

	for _, rule := range m.allow {
		if rule.matches(host, ipAddr, hasIP, fullURL) {
			return nil
		}
	}

	return fmt.Errorf("URL %q is not permitted by allow_targets", rawURL)
}

func (c compiledTarget) matches(host string, ip netip.Addr, hasIP bool, fullURL string) bool {
	switch c.kind {
	case targetExactHost:
		if hasIP {
			if targetIP, ok := parseLiteralIP(c.host); ok {
				return ip == targetIP
			}
		}
		return host == c.host

	case targetCIDR:
		if !hasIP {
			return false
		}
		return c.prefix.Contains(ip)

	case targetDotDomain:
		return host == c.host || strings.HasSuffix(host, "."+c.host)

	case targetWildcardSubdomain:
		return strings.HasSuffix(host, "."+c.host)

	case targetURLRegex:
		return c.re.MatchString(fullURL)

	default:
		return false
	}
}

func parseLiteralIP(host string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func hasHostPortShape(s string) bool {
	slashIdx := strings.IndexByte(s, '/')
	authority := s
	if slashIdx >= 0 {
		authority = s[:slashIdx]
	}
	colonIdx := strings.LastIndexByte(authority, ':')
	if colonIdx <= 0 || colonIdx == len(authority)-1 {
		return false
	}
	portPart := authority[colonIdx+1:]
	for i := 0; i < len(portPart); i++ {
		if portPart[i] < '0' || portPart[i] > '9' {
			return false
		}
	}
	return true
}

// curlValueFlags lists curl options that consume a subsequent argument token when not written with '='.
var curlValueFlags = map[string]bool{
	"-X": true, "--request": true,
	"-H": true, "--header": true,
	"-A": true, "--user-agent": true,
	"-e": true, "--referer": true,
	"-u": true, "--user": true,
	"-b": true, "--cookie": true,
	"-c": true, "--cookie-jar": true,
	"-d": true, "--data": true, "--data-ascii": true, "--data-binary": true, "--data-raw": true, "--data-urlencode": true,
	"--json": true,
	"-m":     true, "--max-time": true,
	"--connect-timeout": true,
	"-w":                true, "--write-out": true,
	"--resolve":    true,
	"--connect-to": true,
	"--cacert":     true, "--capath": true, "--cert": true, "--key": true,
	"--proto":      true, "--max-redirs": true,
	"--retry": true, "--retry-delay": true, "--retry-max-time": true,
	"-x": true, "--proxy": true,
}

// curlFilePayloadFlags lists curl data flags that interpret a leading '@' or '<' as reading a local file.
var curlFilePayloadFlags = map[string]bool{
	"-d":               true,
	"--data":           true,
	"--data-ascii":     true,
	"--data-binary":    true,
	"--data-urlencode": true,
	"--json":           true,
}

// ValidateCurlInvocation enforces curl redirect guards, @file payload exfiltration guards, and URL target matching.
func ValidateCurlInvocation(args []string, allowRedirects bool, matcher *TargetMatcher) error {
	var urls []string

	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			urls = append(urls, args[i+1:]...)
			break
		}

		if !allowRedirects && isCurlRedirectFlag(tok) {
			return fmt.Errorf("curl redirect flag %q is blocked unless allow_redirects is true", tok)
		}

		if strings.HasPrefix(tok, "--") {
			if eqIdx := strings.IndexByte(tok, '='); eqIdx > 0 {
				flagName := tok[:eqIdx]
				flagVal := tok[eqIdx+1:]
				if flagName == "--url" {
					urls = append(urls, flagVal)
					continue
				}
				if curlFilePayloadFlags[flagName] {
					if err := checkCurlPayloadValue(flagName, flagVal); err != nil {
						return err
					}
				}
				continue
			}
		}

		if tok == "--url" {
			if i+1 >= len(args) {
				return fmt.Errorf("curl flag --url requires a value")
			}
			i++
			urls = append(urls, args[i])
			continue
		}

		if curlFilePayloadFlags[tok] {
			if i+1 >= len(args) {
				return fmt.Errorf("curl flag %s requires a value", tok)
			}
			i++
			if err := checkCurlPayloadValue(tok, args[i]); err != nil {
				return err
			}
			continue
		}

		if strings.HasPrefix(tok, "-d") && len(tok) > 2 && !strings.HasPrefix(tok, "--") {
			if err := checkCurlPayloadValue("-d", tok[2:]); err != nil {
				return err
			}
			continue
		}

		if curlValueFlags[tok] {
			if i+1 >= len(args) {
				return fmt.Errorf("curl flag %s requires a value", tok)
			}
			i++
			continue
		}

		if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && len(tok) > 2 {
			shortPrefix := tok[:2]
			if curlValueFlags[shortPrefix] {
				continue
			}
			if !allowRedirects && strings.ContainsRune(tok[1:], 'L') {
				return fmt.Errorf("curl redirect flag '-L' in %q is blocked unless allow_redirects is true", tok)
			}
			continue
		}

		if strings.HasPrefix(tok, "-") {
			continue
		}

		urls = append(urls, tok)
	}

	if len(urls) == 0 {
		return fmt.Errorf("curl invocation requires at least one target URL")
	}

	if matcher != nil {
		for _, u := range urls {
			if err := matcher.CheckURL(u); err != nil {
				return err
			}
		}
	}
	return nil
}

func isCurlRedirectFlag(tok string) bool {
	return tok == "-L" || tok == "--location" || tok == "--location-trusted"
}

func checkCurlPayloadValue(flagName, val string) error {
	trimmed := strings.TrimSpace(val)
	if strings.HasPrefix(trimmed, "@") || strings.HasPrefix(trimmed, "<") {
		return fmt.Errorf("curl file-read payload %q on %s is blocked (use inline literal data)", val, flagName)
	}
	return nil
}
