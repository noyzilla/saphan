use std::net::IpAddr;

use ipnet::IpNet;
use regex::Regex;
use url::Url;

#[derive(Debug, Clone)]
enum TargetPattern {
    Cidr(IpNet),
    Ip(IpAddr),
    ApexAndSub(String),
    SubOnly(String),
    ExactHost(String),
    FullUrlRegex(Regex),
}

impl TargetPattern {
    fn parse(raw: &str) -> Result<Option<Self>, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Ok(None);
        }
        if let Some(expr) = s.strip_prefix('~') {
            let expr = expr.trim();
            if expr.is_empty() {
                return Err("empty regex target pattern '~'".to_string());
            }
            let re = Regex::new(expr).map_err(|e| format!("invalid target regex {raw:?}: {e}"))?;
            return Ok(Some(Self::FullUrlRegex(re)));
        }
        if let Ok(net) = s.parse::<IpNet>() {
            return Ok(Some(Self::Cidr(net)));
        }
        let unbracketed = s
            .strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .unwrap_or(s);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            return Ok(Some(Self::Ip(ip)));
        }
        let lower = s.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("*.") {
            let domain = rest.trim_matches('.');
            if domain.is_empty() {
                return Err(format!("invalid subdomain wildcard pattern {raw:?}"));
            }
            return Ok(Some(Self::SubOnly(domain.to_string())));
        }
        if let Some(rest) = lower.strip_prefix('.') {
            let domain = rest.trim_matches('.');
            if domain.is_empty() {
                return Err(format!("invalid domain suffix pattern {raw:?}"));
            }
            return Ok(Some(Self::ApexAndSub(domain.to_string())));
        }
        Ok(Some(Self::ExactHost(
            lower.trim_end_matches('.').to_string(),
        )))
    }

    fn matches(&self, full_url: &str, host: &str, host_ip: Option<IpAddr>) -> bool {
        match self {
            Self::FullUrlRegex(re) => re.is_match(full_url),
            Self::Cidr(net) => host_ip.is_some_and(|ip| net.contains(&ip)),
            Self::Ip(expected) => host_ip.is_some_and(|ip| &ip == expected),
            Self::ExactHost(expected) => host == expected,
            Self::ApexAndSub(domain) => {
                host == domain
                    || (host.len() > domain.len()
                        && host.ends_with(domain.as_str())
                        && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
            }
            Self::SubOnly(domain) => {
                host.len() > domain.len()
                    && host.ends_with(domain.as_str())
                    && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TargetMatcher {
    allow: Vec<TargetPattern>,
    deny: Vec<TargetPattern>,
}

impl TargetMatcher {
    pub fn new(allow_raw: &[String], deny_raw: &[String]) -> Result<Self, String> {
        let mut allow = Vec::with_capacity(allow_raw.len());
        for item in allow_raw {
            if let Some(pat) = TargetPattern::parse(item)? {
                allow.push(pat);
            }
        }
        let mut deny = Vec::with_capacity(deny_raw.len());
        for item in deny_raw {
            if let Some(pat) = TargetPattern::parse(item)? {
                deny.push(pat);
            }
        }
        Ok(Self { allow, deny })
    }

    pub fn matches_url(&self, raw_url: &str) -> Result<(), String> {
        let parsed = Url::parse(raw_url).map_err(|e| format!("invalid URL {raw_url:?}: {e}"))?;
        let scheme = parsed.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(format!(
                "URL scheme {scheme:?} is not permitted (only http and https are allowed)"
            ));
        }
        let raw_host = parsed
            .host_str()
            .ok_or_else(|| format!("URL {raw_url:?} is missing a host"))?;
        let clean_host = raw_host
            .strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .unwrap_or(raw_host)
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if clean_host.is_empty() {
            return Err(format!("URL {raw_url:?} has an empty host"));
        }
        let host_ip = clean_host.parse::<IpAddr>().ok();

        for pat in &self.deny {
            if pat.matches(raw_url, &clean_host, host_ip) {
                return Err(format!("URL target {raw_url:?} is blocked by deny_targets"));
            }
        }
        if self.allow.is_empty() {
            return Err(format!(
                "URL target {raw_url:?} rejected (allow_targets is empty)"
            ));
        }
        for pat in &self.allow {
            if pat.matches(raw_url, &clean_host, host_ip) {
                return Ok(());
            }
        }
        Err(format!(
            "URL target {raw_url:?} (host {clean_host:?}) is not in allow_targets"
        ))
    }
}

pub fn validate_curl_invocation(
    args: &[String],
    allow_redirects: bool,
    matcher: &TargetMatcher,
) -> Result<(), String> {
    let mut urls = Vec::new();
    let mut literal_only = false;
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        if literal_only {
            urls.push(ensure_scheme(arg)?);
            i += 1;
            continue;
        }
        if arg == "--" {
            literal_only = true;
            i += 1;
            continue;
        }

        if !allow_redirects && has_redirect_option(arg) {
            return Err(format!(
                "redirect option {arg:?} is blocked when allow_redirects is false"
            ));
        }

        if let Some(val) = inspect_body_option(args, &mut i)? {
            let trimmed = val.trim_start();
            if trimmed.starts_with('@') || trimmed.starts_with('<') {
                return Err(format!(
                    "indirect payload specifier {val:?} is denied; pass literal content via --data-raw"
                ));
            }
            i += 1;
            continue;
        }

        if arg == "--url" {
            let next = args
                .get(i + 1)
                .ok_or_else(|| "option '--url' requires a value".to_string())?;
            urls.push(ensure_scheme(next)?);
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--url=") {
            urls.push(ensure_scheme(val)?);
            i += 1;
            continue;
        }

        if arg.starts_with('-') && arg.len() > 1 {
            if option_consumes_next(arg) && !arg.contains('=') {
                if i + 1 >= args.len() {
                    return Err(format!("option {arg:?} is missing its value"));
                }
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        urls.push(ensure_scheme(arg)?);
        i += 1;
    }

    if urls.is_empty() {
        return Err("at least one HTTP/HTTPS target URL is required".to_string());
    }
    for u in &urls {
        matcher.matches_url(u)?;
    }
    Ok(())
}

fn has_redirect_option(arg: &str) -> bool {
    if matches!(arg, "-L" | "--location" | "--location-trusted") {
        return true;
    }
    arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 2 && arg[1..].contains('L')
}

fn inspect_body_option<'a>(args: &'a [String], idx: &mut usize) -> Result<Option<&'a str>, String> {
    let arg = args[*idx].as_str();
    if arg == "--data-raw" || arg.starts_with("--data-raw=") {
        if arg == "--data-raw" {
            if *idx + 1 >= args.len() {
                return Err("option '--data-raw' requires a value".to_string());
            }
            *idx += 1;
        }
        return Ok(None);
    }

    let opts = [
        "-d",
        "--data",
        "--data-ascii",
        "--data-binary",
        "--data-urlencode",
        "--json",
    ];
    for opt in opts {
        if arg == opt {
            let val = args
                .get(*idx + 1)
                .ok_or_else(|| format!("option {opt:?} requires a value"))?;
            *idx += 1;
            return Ok(Some(val.as_str()));
        }
        if let Some(rest) = arg.strip_prefix(opt) {
            if let Some(eq_val) = rest.strip_prefix('=') {
                return Ok(Some(eq_val));
            }
            if opt == "-d" && !rest.is_empty() {
                return Ok(Some(rest));
            }
        }
    }
    Ok(None)
}

fn option_consumes_next(arg: &str) -> bool {
    let long_opts = [
        "--header",
        "--request",
        "--user-agent",
        "--referer",
        "--connect-timeout",
        "--max-time",
        "--retry",
        "--write-out",
        "--resolve",
        "--connect-to",
        "--cacert",
        "--capath",
        "--cert",
        "--key",
        "--cookie",
        "--user",
        "--proto",
    ];
    if long_opts.contains(&arg) {
        return true;
    }
    if arg.starts_with('-') && !arg.starts_with("--") {
        let mut chars = arg[1..].chars();
        if let (Some(c), None) = (chars.next(), chars.next()) {
            return matches!(c, 'H' | 'X' | 'u' | 'A' | 'e' | 'b' | 'm' | 'w');
        }
    }
    false
}

fn ensure_scheme(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty URL argument".to_string());
    }
    if trimmed.contains("://") {
        Ok(trimmed.to_string())
    } else {
        let sep = "://";
        Ok(format!("http{sep}{trimmed}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn mk_url(scheme: &str, authority: &str, path: &str) -> String {
        format!("{scheme}://{authority}{path}")
    }

    #[test]
    fn matcher_supports_exact_cidr_domain_wildcard_regex_and_deny() {
        let matcher = TargetMatcher::new(
            &vec_s(&[
                "localhost",
                "127.0.0.0/8",
                "::1/128",
                "10.240.0.0/16",
                ".oops",
                "*.staging.internal",
                "~^https://status\\.example\\.com/v1/ping$",
            ]),
            &vec_s(&["blocked.oops", "10.240.99.0/24"]),
        )
        .expect("matcher");

        assert!(matcher
            .matches_url(&mk_url("http", "localhost:8080", "/ok"))
            .is_ok());
        assert!(matcher
            .matches_url(&mk_url("http", "127.0.0.5:3000", "/ok"))
            .is_ok());
        assert!(matcher
            .matches_url(&mk_url("http", "[::1]:8080", "/ping"))
            .is_ok());
        assert!(matcher
            .matches_url(&mk_url("http", "10.240.0.3", "/metrics"))
            .is_ok());
        assert!(matcher.matches_url(&mk_url("https", "oops", "/")).is_ok());
        assert!(matcher
            .matches_url(&mk_url("https", "myapp.web.oops", "/health"))
            .is_ok());
        assert!(matcher
            .matches_url(&mk_url("https", "api.staging.internal", "/v1"))
            .is_ok());
        assert!(matcher
            .matches_url(&mk_url("https", "status.example.com", "/v1/ping"))
            .is_ok());

        assert!(matcher
            .matches_url(&mk_url("https", "staging.internal", "/v1"))
            .is_err());
        assert!(matcher
            .matches_url(&mk_url("https", "blocked.oops", "/admin"))
            .is_err());
        assert!(matcher
            .matches_url(&mk_url("http", "10.240.99.10", "/"))
            .is_err());
        assert!(matcher
            .matches_url(&mk_url("https", "status.example.com", "/v1/other"))
            .is_err());
        assert!(matcher
            .matches_url(&mk_url("ftp", "myapp.web.oops", "/item"))
            .is_err());
    }

    #[test]
    fn validator_blocks_redirects_and_indirect_body_refs() {
        let matcher = TargetMatcher::new(&vec_s(&[".oops", "localhost"]), &[]).expect("matcher");
        let app_url = mk_url("https", "app.web.oops", "/health");

        assert!(validate_curl_invocation(
            &[
                "-sS".to_string(),
                "-H".to_string(),
                "Accept: text/plain".to_string(),
                app_url.clone()
            ],
            false,
            &matcher
        )
        .is_ok());

        assert!(validate_curl_invocation(
            &[
                "--data-raw".to_string(),
                "@handle".to_string(),
                app_url.clone()
            ],
            false,
            &matcher
        )
        .is_ok());

        assert!(
            validate_curl_invocation(&["-sSL".to_string(), app_url.clone()], false, &matcher)
                .is_err()
        );
        assert!(
            validate_curl_invocation(&["-sSL".to_string(), app_url.clone()], true, &matcher)
                .is_ok()
        );

        assert!(validate_curl_invocation(
            &["-d".to_string(), "@input".to_string(), app_url],
            false,
            &matcher
        )
        .is_err());
    }
}
