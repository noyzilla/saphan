use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::ssh::validate_remote_name;
use crate::target::{validate_curl_invocation, TargetMatcher};

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_TIMEOUT: Duration = Duration::from_secs(15 * 60);
pub const DEFAULT_DETACHED_MAX_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    InsecurePermissions(String),
    SymlinkRejected(String),
    OwnerMismatch(String),
    IoError(String),
    ParseError(String),
    CyclicExtends(String),
    UnknownPolicyGroup(String),
    ControlPlaneDenied(String),
    EnvDenied(String),
    WorkDirDenied(String),
    TargetDenied(String),
    CommandDenied(String),
    FlagDenied(String),
    UrlTargetDenied(String),
    TimeoutDenied(String),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsecurePermissions(m)
            | Self::SymlinkRejected(m)
            | Self::OwnerMismatch(m)
            | Self::IoError(m)
            | Self::ParseError(m)
            | Self::CyclicExtends(m)
            | Self::UnknownPolicyGroup(m)
            | Self::ControlPlaneDenied(m)
            | Self::EnvDenied(m)
            | Self::WorkDirDenied(m)
            | Self::TargetDenied(m)
            | Self::CommandDenied(m)
            | Self::FlagDenied(m)
            | Self::UrlTargetDenied(m)
            | Self::TimeoutDenied(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for PolicyError {}

#[derive(Debug, Clone, Deserialize)]
pub struct TimeoutConfig {
    #[serde(default = "default_timeout_str")]
    pub default: String,
    #[serde(default = "default_max_timeout_str")]
    pub max: String,
    #[serde(default = "default_detached_max_str")]
    pub detached_max: String,
}

fn default_timeout_str() -> String {
    "60s".to_string()
}
fn default_max_timeout_str() -> String {
    "15m".to_string()
}
fn default_detached_max_str() -> String {
    "2h".to_string()
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            default: default_timeout_str(),
            max: default_max_timeout_str(),
            detached_max: default_detached_max_str(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CommandRule {
    pub cmd: String,
    #[serde(default)]
    pub timeout: Option<String>,
    #[serde(default)]
    pub allow_redirects: bool,
    #[serde(default)]
    pub deny_flags: Vec<String>,
    #[serde(default)]
    pub allow_targets: Vec<String>,
    #[serde(default)]
    pub deny_targets: Vec<String>,
}

impl CommandRule {
    pub fn summarize(&self) -> String {
        let mut parts = vec![self.cmd.clone()];
        if let Some(t) = &self.timeout {
            if !t.trim().is_empty() {
                parts.push(format!("timeout={}", t.trim()));
            }
        }
        if !self.deny_flags.is_empty() {
            parts.push(format!("deny_flags={}", self.deny_flags.join(",")));
        }
        if !self.allow_targets.is_empty() {
            parts.push(format!("allow_targets={}", self.allow_targets.join(",")));
        }
        if !self.deny_targets.is_empty() {
            parts.push(format!("deny_targets={}", self.deny_targets.join(",")));
        }
        parts.join(" | ")
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct RuleSet {
    #[serde(default)]
    pub extends: Vec<String>,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub allowed_dirs: Vec<String>,
    #[serde(default)]
    pub allow: Vec<CommandRule>,
    #[serde(default)]
    pub deny: Vec<CommandRule>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct HostRuleSet {
    #[serde(default)]
    pub extends: Vec<String>,
    #[serde(default)]
    pub inherit_defaults: Option<bool>,
    #[serde(default)]
    pub ssh: Option<String>,
    #[serde(default)]
    pub ssh_multiplex: Option<bool>,
    #[serde(default)]
    pub ssh_persist: Option<String>,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub allowed_dirs: Vec<String>,
    #[serde(default)]
    pub allow: Vec<CommandRule>,
    #[serde(default)]
    pub deny: Vec<CommandRule>,
}

#[derive(Debug, Clone, Default)]
pub struct ResolvedHostPolicy {
    pub host_key: String,
    pub extends: Vec<String>,
    pub ssh_host: Option<String>,
    pub ssh_multiplex: bool,
    pub ssh_persist: String,
    pub workdir: Option<String>,
    pub allowed_dirs: Vec<String>,
    pub allow: Vec<CommandRule>,
    pub deny: Vec<CommandRule>,
}

#[derive(Debug, Clone)]
pub struct EvalDecision {
    pub target: Option<String>,
    pub ssh_host: Option<String>,
    pub ssh_multiplex: bool,
    pub ssh_persist: String,
    pub remote_workdir: Option<String>,
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: PathBuf,
    pub timeout: Option<Duration>,
    pub detached_timeout: Option<Duration>,
    pub matched_rule: String,
}

fn default_queue_slots() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize)]
pub struct QueueConfig {
    #[serde(default = "default_queue_slots")]
    pub slots: u32,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            slots: default_queue_slots(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyConfig {
    #[serde(default)]
    pub allowed_dirs: Vec<String>,
    #[serde(default)]
    pub timeout: TimeoutConfig,
    #[serde(default)]
    pub queues: BTreeMap<String, QueueConfig>,
    #[serde(default)]
    pub policies: BTreeMap<String, RuleSet>,
    #[serde(default)]
    pub hosts: BTreeMap<String, HostRuleSet>,
}

impl PolicyConfig {
    pub fn default_config(home_dir: &Path) -> Self {
        let allowed_dirs = vec![
            home_dir.join("Workspaces").display().to_string(),
            home_dir.join("oopsbox").display().to_string(),
        ];
        let mut hosts = BTreeMap::new();
        hosts.insert("local".to_string(), builtin_local_host());
        Self {
            allowed_dirs,
            timeout: TimeoutConfig::default(),
            queues: BTreeMap::new(),
            policies: BTreeMap::new(),
            hosts,
        }
    }

    pub fn queue_slots(&self, name: &str) -> u32 {
        self.queues
            .get(name.trim())
            .map(|q| q.slots.max(1))
            .unwrap_or(1)
    }

    pub fn default_toml() -> &'static str {
        r#"# Saphan Execution Bridge Policy (~/.saphan/config.toml)
# File mode must be 0600 (owned by current user, not group/world writable, not a symlink).
allowed_dirs = ["~/Workspaces", "~/oopsbox"]

[timeout]
default = "60s"
max = "15m"
detached_max = "2h"

# Named queues with numeric work-stealing slots (0..slots-1; default slots = 1)
# [queues.cpu]
# slots = 2

# Reusable rule groups (extendable via `extends = ["group_1", "group_2"]`)
[policies.default]
deny = [
  { cmd = "saphan" },
  { cmd = "oops down --wipe-all" },
  { cmd = "oops restore" },
  { cmd = "oops restore-db" },
  { cmd = "oops restore-data" },
]

[policies.git_safe]
allow = [
  { cmd = "git status" },
  { cmd = "git fetch", timeout = "2m" },
  { cmd = "git pull", timeout = "5m" },
  { cmd = "git push", timeout = "5m", deny_flags = ["--force", "-f", "--force-with-lease", "--mirror", "--delete"] },
]

# Runnable hosts (`local` for this Mac; remote names for `saphan @<remote> <cmd> ...`)
# Hosts can extend `[policies.*]` groups, never other `[hosts.*]` blocks.
[hosts.local]
inherit_defaults = true
extends = ["git_safe"]
allow = [
  { cmd = "oops", timeout = "10m" },
  { cmd = "gh", timeout = "2m" },
  { cmd = "cargo", timeout = "10m" },
  { cmd = "curl", timeout = "30s", allow_redirects = false, deny_flags = ["-T", "--upload-file", "-F", "--form", "-K", "--config", "-o", "--output", "-O", "--remote-name", "--remote-header-name", "--next", "-:"], allow_targets = ["localhost", "127.0.0.0/8", "::1/128", "10.240.0.0/16", ".oops"] },
]

# [hosts.prod-01]
# ssh = "prod-01"       # optional; defaults to host key via ~/.ssh/config
# ssh_multiplex = true  # reuse SSH ControlMaster socket in ~/.saphan/ssh/%C
# workdir = "~/oopsbox"
# allow = [
#   { cmd = "ls", timeout = "15s" },
# ]

# [hosts.sbx01]
# allow = [
#   { cmd = "*", timeout = "2m" }, # allow-all for isolated test hosts
# ]
"#
    }

    pub fn load_with_source(
        policy_path: &Path,
        home_dir: &Path,
    ) -> Result<(Self, &'static str), PolicyError> {
        let meta = match fs::symlink_metadata(policy_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Self::default_config(home_dir), "defaults"));
            }
            Err(e) => {
                return Err(PolicyError::IoError(format!(
                    "failed inspecting policy file {}: {e}",
                    policy_path.display()
                )));
            }
        };

        if meta.file_type().is_symlink() {
            return Err(PolicyError::SymlinkRejected(format!(
                "policy file {} must not be a symlink",
                policy_path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(PolicyError::IoError(format!(
                "policy file {} must be a regular file",
                policy_path.display()
            )));
        }
        let perm = meta.mode() & 0o777;
        if perm & 0o022 != 0 {
            return Err(PolicyError::InsecurePermissions(format!(
                "policy file {} has insecure permissions {:04o} (run chmod 600)",
                policy_path.display(),
                perm
            )));
        }
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(PolicyError::OwnerMismatch(format!(
                "policy file {} is owned by uid {}, expected uid {}",
                policy_path.display(),
                meta.uid(),
                euid
            )));
        }

        let raw = fs::read_to_string(policy_path).map_err(|e| {
            PolicyError::IoError(format!(
                "failed reading policy file {}: {e}",
                policy_path.display()
            ))
        })?;

        Self::from_toml_str(&raw, home_dir).map(|cfg| (cfg, "file"))
    }

    pub fn from_toml_str(raw: &str, home_dir: &Path) -> Result<Self, PolicyError> {
        let parsed: PolicyConfig = toml::from_str(raw)
            .map_err(|e| PolicyError::ParseError(format!("invalid TOML policy: {e}")))?;
        Self::normalize_and_validate(parsed, home_dir)
    }

    fn normalize_and_validate(raw: PolicyConfig, home_dir: &Path) -> Result<Self, PolicyError> {
        let defaults = Self::default_config(home_dir);
        let allowed_dirs = if raw.allowed_dirs.is_empty() {
            defaults.allowed_dirs
        } else {
            raw.allowed_dirs
                .iter()
                .map(|d| expand_tilde(d, home_dir))
                .collect()
        };

        let mut policies = BTreeMap::new();
        for (k, mut rs) in raw.policies {
            let norm = normalize_policy_key(&k);
            if norm.is_empty() {
                continue;
            }
            if norm.starts_with('@') {
                return Err(PolicyError::ParseError(format!(
                    "policy group {k:?} under [policies] must not start with '@'"
                )));
            }
            if norm == "default" && !rs.extends.is_empty() {
                return Err(PolicyError::ParseError(
                    "[policies.default] cannot use 'extends'".to_string(),
                ));
            }
            rs.allowed_dirs = rs
                .allowed_dirs
                .iter()
                .map(|d| expand_tilde(d, home_dir))
                .collect();
            policies.insert(norm, rs);
        }

        let mut hosts = BTreeMap::new();
        for (k, mut hs) in raw.hosts {
            let norm = normalize_host_key(&k);
            if norm.is_empty() {
                continue;
            }
            hs.allowed_dirs = hs
                .allowed_dirs
                .iter()
                .map(|d| expand_tilde(d, home_dir))
                .collect();
            hosts.insert(norm, hs);
        }

        let builtin_local = builtin_local_host();
        match hosts.get("local").cloned() {
            None => {
                hosts.insert("local".to_string(), builtin_local);
            }
            Some(existing) => {
                let inherit = existing.inherit_defaults.unwrap_or(true);
                let merged = if inherit {
                    merge_host_with_builtin(existing, &builtin_local)
                } else {
                    existing
                };
                hosts.insert("local".to_string(), merged);
            }
        }

        let mut queues = BTreeMap::new();
        for (k, qcfg) in raw.queues {
            let norm = k.trim().to_string();
            if norm.is_empty()
                || norm.starts_with('-')
                || !norm
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                return Err(PolicyError::ParseError(format!(
                    "invalid queue name {k:?} under [queues] (use [a-zA-Z0-9._-])"
                )));
            }
            if qcfg.slots == 0 {
                return Err(PolicyError::ParseError(format!(
                    "queue {norm:?} must have slots >= 1"
                )));
            }
            queues.insert(norm, qcfg);
        }

        let out = Self {
            allowed_dirs,
            timeout: raw.timeout,
            queues,
            policies,
            hosts,
        };

        for k in out.policies.keys() {
            if k != "default" {
                let mut visiting = BTreeSet::new();
                out.resolve_policy_group(k, &mut visiting)?;
            }
        }
        for k in out.hosts.keys() {
            out.resolve_host(k)?;
        }

        Ok(out)
    }

    fn resolve_policy_group(
        &self,
        name: &str,
        visiting: &mut BTreeSet<String>,
    ) -> Result<RuleSet, PolicyError> {
        let key = normalize_policy_key(name);
        if visiting.contains(&key) {
            return Err(PolicyError::CyclicExtends(format!(
                "cyclic 'extends' reference involving policy {key:?}"
            )));
        }
        let rs = self.policies.get(&key).ok_or_else(|| {
            PolicyError::UnknownPolicyGroup(format!(
                "extends unknown policy {key:?} (only blocks under [policies] can be extended)"
            ))
        })?;

        visiting.insert(key.clone());
        let mut base = RuleSet::default();
        for ext_raw in &rs.extends {
            let ext = normalize_policy_key(ext_raw);
            if ext.is_empty() || ext == "default" {
                continue;
            }
            let parent = self.resolve_policy_group(&ext, visiting)?;
            base = merge_rulesets(&parent, &base);
        }
        visiting.remove(&key);

        Ok(merge_rulesets(rs, &base))
    }

    pub fn resolve_host(
        &self,
        target_name: &str,
    ) -> Result<Option<ResolvedHostPolicy>, PolicyError> {
        let key = {
            let k = normalize_host_key(target_name);
            if k.is_empty() {
                "local".to_string()
            } else {
                k
            }
        };

        let (matched_key, host_rs) = match self.hosts.get(&key) {
            Some(h) => (key.clone(), h),
            None if key != "local" => match self.hosts.get("*") {
                Some(wild) => (key.clone(), wild),
                None => return Ok(None),
            },
            None => return Ok(None),
        };

        let mut base = self.policies.get("default").cloned().unwrap_or_default();
        for ext_raw in &host_rs.extends {
            let ext = normalize_policy_key(ext_raw);
            if ext.is_empty() || ext == "default" {
                continue;
            }
            let mut visiting = BTreeSet::new();
            let grp = self.resolve_policy_group(&ext, &mut visiting)?;
            base = merge_rulesets(&grp, &base);
        }

        let host_as_rs = RuleSet {
            extends: host_rs.extends.clone(),
            workdir: host_rs.workdir.clone(),
            allowed_dirs: host_rs.allowed_dirs.clone(),
            allow: host_rs.allow.clone(),
            deny: host_rs.deny.clone(),
        };
        let merged = merge_rulesets(&host_as_rs, &base);

        let ssh_host = if matched_key == "local" {
            None
        } else {
            Some(
                host_rs
                    .ssh
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&matched_key)
                    .to_string(),
            )
        };

        Ok(Some(ResolvedHostPolicy {
            host_key: matched_key,
            extends: host_rs.extends.clone(),
            ssh_host,
            ssh_multiplex: host_rs.ssh_multiplex.unwrap_or(true),
            ssh_persist: host_rs
                .ssh_persist
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("5m")
                .to_string(),
            workdir: merged.workdir,
            allowed_dirs: merged.allowed_dirs,
            allow: merged.allow,
            deny: merged.deny,
        }))
    }

    pub fn evaluate(
        &self,
        target: &str,
        cwd: &Path,
        env_overrides: &[(String, String)],
        argv: &[String],
        home_dir: &Path,
    ) -> Result<EvalDecision, PolicyError> {
        self.evaluate_with_timeout(target, cwd, env_overrides, argv, home_dir, None, false)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_with_timeout(
        &self,
        target: &str,
        cwd: &Path,
        env_overrides: &[(String, String)],
        argv: &[String],
        home_dir: &Path,
        timeout_override: Option<&str>,
        is_detached: bool,
    ) -> Result<EvalDecision, PolicyError> {
        let first = argv
            .first()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| PolicyError::CommandDenied("empty command argv".to_string()))?;

        if first.contains('/') && !Path::new(first).is_absolute() {
            return Err(PolicyError::CommandDenied(format!(
                "relative executable path {first:?} is not permitted (invoke via an interpreter such as 'bash {first}' or 'sh {first}')"
            )));
        }
        let prog_name = Path::new(first)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(first)
            .to_string();

        if prog_name == "saphan" {
            return Err(PolicyError::ControlPlaneDenied(
                "control-plane command 'saphan' is unconditionally denied over saphan IPC"
                    .to_string(),
            ));
        }

        validate_env_overrides(env_overrides)?;

        let mut normalized_argv = Vec::with_capacity(argv.len());
        normalized_argv.push(prog_name.clone());
        normalized_argv.extend_from_slice(&argv[1..]);

        let (clean_target, lookup_key) = if target.trim().is_empty() {
            (None, "local".to_string())
        } else {
            let valid = validate_remote_name(target).map_err(PolicyError::TargetDenied)?;
            (Some(valid.clone()), valid)
        };

        let resolved = self
            .resolve_host(&lookup_key)?
            .filter(|r| !r.allow.is_empty())
            .ok_or_else(|| match &clean_target {
                Some(rem) => PolicyError::TargetDenied(format!(
                    "remote target '@{rem}' is not permitted (configure [hosts.{rem}] in ~/.saphan/config.toml)"
                )),
                None => PolicyError::TargetDenied(
                    "no allow rules configured for [hosts.local] in ~/.saphan/config.toml"
                        .to_string(),
                ),
            })?;

        let effective_dirs = if resolved.allowed_dirs.is_empty() {
            &self.allowed_dirs
        } else {
            &resolved.allowed_dirs
        };
        let canon_cwd = validate_working_dir(cwd, effective_dirs, home_dir)?;

        for deny_rule in &resolved.deny {
            if matches_deny_rule(&normalized_argv, &deny_rule.cmd) {
                return Err(PolicyError::CommandDenied(format!(
                    "command {:?} blocked by deny rule {:?}",
                    normalized_argv.join(" "),
                    deny_rule.cmd
                )));
            }
        }

        let mut matched_rule: Option<&CommandRule> = None;
        let mut best_score: i32 = -1;
        for rule in &resolved.allow {
            let trimmed = rule.cmd.trim();
            if trimmed == "*" {
                if best_score < 0 {
                    matched_rule = Some(rule);
                    best_score = 0;
                }
                continue;
            }
            let tokens: Vec<&str> = trimmed.split_whitespace().collect();
            if tokens.is_empty() {
                continue;
            }
            let score = tokens.len() as i32;
            if matches_ordered_prefix(&normalized_argv, &tokens) && score > best_score {
                matched_rule = Some(rule);
                best_score = score;
            }
        }

        let rule = matched_rule.ok_or_else(|| match &clean_target {
            Some(rem) => PolicyError::CommandDenied(format!(
                "command {:?} is not permitted on '@{rem}' by any allow rule",
                normalized_argv.join(" ")
            )),
            None => PolicyError::CommandDenied(format!(
                "command {:?} is not permitted by any allow rule",
                normalized_argv.join(" ")
            )),
        })?;

        let remaining_args = if best_score > 0 {
            &normalized_argv[best_score as usize..]
        } else {
            &normalized_argv[1..]
        };

        if let Some(blocked) = find_denied_flag(remaining_args, &rule.deny_flags) {
            return Err(PolicyError::FlagDenied(format!(
                "flag {blocked:?} is denied for command {:?}",
                rule.cmd
            )));
        }

        let is_curl_rule = rule.cmd.trim() == "curl" || rule.cmd.trim().starts_with("curl ");
        if is_curl_rule || !rule.allow_targets.is_empty() || !rule.deny_targets.is_empty() {
            let matcher = TargetMatcher::new(&rule.allow_targets, &rule.deny_targets)
                .map_err(PolicyError::UrlTargetDenied)?;
            let curl_args = if prog_name == "curl" {
                &normalized_argv[1..]
            } else {
                remaining_args
            };
            validate_curl_invocation(curl_args, rule.allow_redirects, &matcher)
                .map_err(PolicyError::UrlTargetDenied)?;
        }

        let mut final_args = normalized_argv[1..].to_vec();
        if prog_name == "oops" {
            final_args = normalize_oops_non_interactive_args(&final_args)?;
        }

        let (timeout, detached_timeout) = resolve_effective_timeouts(
            rule.timeout.as_deref(),
            &self.timeout,
            timeout_override,
            is_detached,
        )?;

        Ok(EvalDecision {
            target: clean_target,
            ssh_host: resolved.ssh_host,
            ssh_multiplex: resolved.ssh_multiplex,
            ssh_persist: resolved.ssh_persist,
            remote_workdir: resolved.workdir.filter(|s| !s.trim().is_empty()),
            program: prog_name,
            args: final_args,
            env: env_overrides.to_vec(),
            cwd: canon_cwd,
            timeout,
            detached_timeout,
            matched_rule: rule.cmd.clone(),
        })
    }
}

pub fn validate_env_overrides(env_overrides: &[(String, String)]) -> Result<(), PolicyError> {
    let blocked_exact = [
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "ENV",
        "BASH_ENV",
        "ZDOTDIR",
        "IFS",
        "CDPATH",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "RUBYOPT",
        "PERL5OPT",
        "GIT_EXEC_PATH",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
    ];
    let blocked_prefixes = [
        "DYLD_",
        "LD_",
        "SSH_",
        "GIT_SSH",
        "GIT_CONFIG",
        "SUDO_",
        "SAPHAN_",
    ];

    for (k, v) in env_overrides {
        let key = k.trim();
        let mut chars = key.chars();
        let valid_first = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
        let valid_rest = chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid_first || !valid_rest {
            return Err(PolicyError::EnvDenied(format!(
                "invalid environment variable name {k:?}"
            )));
        }
        if v.contains('\0') {
            return Err(PolicyError::EnvDenied(format!(
                "environment variable {key:?} contains NUL byte"
            )));
        }
        let upper = key.to_ascii_uppercase();
        if blocked_exact.contains(&upper.as_str())
            || blocked_prefixes.iter().any(|p| upper.starts_with(p))
        {
            return Err(PolicyError::EnvDenied(format!(
                "environment variable {key:?} is denied across saphan IPC"
            )));
        }
    }
    Ok(())
}

pub fn parse_human_duration(raw: &str) -> Option<Duration> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(num) = s.strip_suffix("ms") {
        return num
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|&v| v > 0)
            .map(Duration::from_millis);
    }
    if let Some(num) = s.strip_suffix('s') {
        return num
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|&v| v > 0)
            .map(Duration::from_secs);
    }
    if let Some(num) = s.strip_suffix('m') {
        return num
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|&v| v > 0)
            .map(|m| Duration::from_secs(m * 60));
    }
    if let Some(num) = s.strip_suffix('h') {
        return num
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|&v| v > 0)
            .map(|h| Duration::from_secs(h * 3600));
    }
    s.parse::<u64>()
        .ok()
        .filter(|&v| v > 0)
        .map(Duration::from_secs)
}

pub fn parse_timeout_spec(raw: &str) -> Result<Option<Duration>, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty timeout value".to_string());
    }
    if s.eq_ignore_ascii_case("0")
        || s.eq_ignore_ascii_case("none")
        || s.eq_ignore_ascii_case("unlimited")
        || s.eq_ignore_ascii_case("0ms")
        || s.eq_ignore_ascii_case("0s")
        || s.eq_ignore_ascii_case("0m")
        || s.eq_ignore_ascii_case("0h")
    {
        return Ok(None);
    }
    parse_human_duration(s).map(Some).ok_or_else(|| {
        format!("invalid timeout {raw:?} (use e.g. 30s, 10m, 6h, or 0 for unlimited)")
    })
}

fn cap_duration(chosen: Option<Duration>, ceiling: Option<Duration>) -> Option<Duration> {
    match (chosen, ceiling) {
        (Some(c), Some(m)) => Some(c.min(m)),
        (Some(c), None) => Some(c),
        (None, Some(m)) => Some(m),
        (None, None) => None,
    }
}

fn resolve_effective_timeouts(
    rule_timeout: Option<&str>,
    cfg: &TimeoutConfig,
    timeout_override: Option<&str>,
    is_detached: bool,
) -> Result<(Option<Duration>, Option<Duration>), PolicyError> {
    let fg_def = parse_timeout_spec(&cfg.default).unwrap_or(Some(DEFAULT_TIMEOUT));
    let fg_max = parse_timeout_spec(&cfg.max).unwrap_or(Some(DEFAULT_MAX_TIMEOUT));
    let bg_max =
        parse_timeout_spec(&cfg.detached_max).unwrap_or(Some(DEFAULT_DETACHED_MAX_TIMEOUT));

    let rule_spec = rule_timeout.and_then(|r| parse_timeout_spec(r).ok());
    let mut fg = cap_duration(rule_spec.unwrap_or(fg_def), fg_max);
    let mut bg = match rule_spec {
        Some(r) => cap_duration(r, bg_max),
        None => bg_max,
    };

    if let Some(raw_ovr) = timeout_override.map(str::trim).filter(|s| !s.is_empty()) {
        let req = parse_timeout_spec(raw_ovr).map_err(PolicyError::TimeoutDenied)?;
        let (ceiling, ceiling_key, ceiling_raw) = if is_detached {
            (bg_max, "detached_max", cfg.detached_max.trim())
        } else {
            (fg_max, "max", cfg.max.trim())
        };
        match (req, ceiling) {
            (None, Some(_)) => {
                return Err(PolicyError::TimeoutDenied(format!(
                    "--timeout={raw_ovr} (unlimited) exceeds policy {ceiling_key}={ceiling_raw:?} (set {ceiling_key} = \"0\" in ~/.saphan/config.toml to allow)"
                )));
            }
            (Some(r), Some(cap)) if r > cap => {
                return Err(PolicyError::TimeoutDenied(format!(
                    "--timeout={raw_ovr} exceeds policy {ceiling_key}={ceiling_raw:?} (increase {ceiling_key} or set {ceiling_key} = \"0\" in ~/.saphan/config.toml)"
                )));
            }
            _ => {}
        }
        if is_detached {
            bg = req;
        } else {
            fg = req;
        }
    }

    Ok((fg, bg))
}

fn builtin_local_host() -> HostRuleSet {
    HostRuleSet {
        extends: Vec::new(),
        inherit_defaults: Some(true),
        ssh: None,
        ssh_multiplex: Some(true),
        ssh_persist: Some("5m".to_string()),
        workdir: None,
        allowed_dirs: Vec::new(),
        allow: vec![
            CommandRule {
                cmd: "oops".to_string(),
                timeout: Some("10m".to_string()),
                ..Default::default()
            },
            CommandRule {
                cmd: "gh".to_string(),
                timeout: Some("2m".to_string()),
                ..Default::default()
            },
            CommandRule {
                cmd: "cargo".to_string(),
                timeout: Some("10m".to_string()),
                ..Default::default()
            },
            CommandRule {
                cmd: "git status".to_string(),
                ..Default::default()
            },
            CommandRule {
                cmd: "git fetch".to_string(),
                timeout: Some("2m".to_string()),
                ..Default::default()
            },
            CommandRule {
                cmd: "git pull".to_string(),
                timeout: Some("5m".to_string()),
                ..Default::default()
            },
            CommandRule {
                cmd: "git push".to_string(),
                timeout: Some("5m".to_string()),
                deny_flags: vec![
                    "--force".to_string(),
                    "-f".to_string(),
                    "--force-with-lease".to_string(),
                    "--mirror".to_string(),
                    "--delete".to_string(),
                ],
                ..Default::default()
            },
            CommandRule {
                cmd: "curl".to_string(),
                timeout: Some("30s".to_string()),
                allow_redirects: false,
                deny_flags: vec![
                    "-T".to_string(),
                    "--upload-file".to_string(),
                    "-F".to_string(),
                    "--form".to_string(),
                    "-K".to_string(),
                    "--config".to_string(),
                    "-o".to_string(),
                    "--output".to_string(),
                    "-O".to_string(),
                    "--remote-name".to_string(),
                    "--remote-header-name".to_string(),
                    "--next".to_string(),
                    "-:".to_string(),
                ],
                allow_targets: vec![
                    "localhost".to_string(),
                    "127.0.0.0/8".to_string(),
                    "::1/128".to_string(),
                    "10.240.0.0/16".to_string(),
                    ".oops".to_string(),
                ],
                deny_targets: Vec::new(),
            },
        ],
        deny: vec![
            CommandRule {
                cmd: "saphan".to_string(),
                ..Default::default()
            },
            CommandRule {
                cmd: "oops down --wipe-all".to_string(),
                ..Default::default()
            },
            CommandRule {
                cmd: "oops restore".to_string(),
                ..Default::default()
            },
            CommandRule {
                cmd: "oops restore-db".to_string(),
                ..Default::default()
            },
            CommandRule {
                cmd: "oops restore-data".to_string(),
                ..Default::default()
            },
        ],
    }
}

fn merge_host_with_builtin(mut child: HostRuleSet, builtin: &HostRuleSet) -> HostRuleSet {
    let mut seen_allow: BTreeSet<String> = child
        .allow
        .iter()
        .map(|r| canonical_cmd_key(&r.cmd))
        .collect();
    for r in &builtin.allow {
        let key = canonical_cmd_key(&r.cmd);
        if seen_allow.insert(key) {
            child.allow.push(r.clone());
        }
    }
    let mut seen_deny: BTreeSet<String> = child
        .deny
        .iter()
        .map(|r| canonical_cmd_key(&r.cmd))
        .collect();
    for r in &builtin.deny {
        let key = canonical_cmd_key(&r.cmd);
        if seen_deny.insert(key) {
            child.deny.push(r.clone());
        }
    }
    child
}

fn merge_rulesets(child: &RuleSet, parent: &RuleSet) -> RuleSet {
    let workdir = child
        .workdir
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| parent.workdir.clone());
    let allowed_dirs = if child.allowed_dirs.is_empty() {
        parent.allowed_dirs.clone()
    } else {
        child.allowed_dirs.clone()
    };

    let mut allow = Vec::with_capacity(child.allow.len() + parent.allow.len());
    let mut seen_allow = BTreeSet::new();
    for r in &child.allow {
        seen_allow.insert(canonical_cmd_key(&r.cmd));
        allow.push(r.clone());
    }
    for r in &parent.allow {
        if seen_allow.insert(canonical_cmd_key(&r.cmd)) {
            allow.push(r.clone());
        }
    }

    let mut deny = Vec::with_capacity(child.deny.len() + parent.deny.len());
    let mut seen_deny = BTreeSet::new();
    for r in &child.deny {
        if seen_deny.insert(canonical_cmd_key(&r.cmd)) {
            deny.push(r.clone());
        }
    }
    for r in &parent.deny {
        if seen_deny.insert(canonical_cmd_key(&r.cmd)) {
            deny.push(r.clone());
        }
    }

    RuleSet {
        extends: child.extends.clone(),
        workdir,
        allowed_dirs,
        allow,
        deny,
    }
}

fn canonical_cmd_key(cmd: &str) -> String {
    cmd.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn normalize_policy_key(raw: &str) -> String {
    let k = raw.trim();
    if k.eq_ignore_ascii_case("default") {
        "default".to_string()
    } else {
        k.to_string()
    }
}

fn normalize_host_key(raw: &str) -> String {
    let k = raw.trim().trim_start_matches('@');
    if k.eq_ignore_ascii_case("local") {
        "local".to_string()
    } else {
        k.to_string()
    }
}

pub fn expand_tilde(raw: &str, home_dir: &Path) -> String {
    let s = raw.trim();
    if s == "~" {
        return home_dir.display().to_string();
    }
    if let Some(rest) = s.strip_prefix("~/") {
        return home_dir.join(rest).display().to_string();
    }
    s.to_string()
}

fn validate_working_dir(
    cwd: &Path,
    allowed_dirs: &[String],
    home_dir: &Path,
) -> Result<PathBuf, PolicyError> {
    if allowed_dirs.is_empty() {
        return Err(PolicyError::WorkDirDenied(
            "no allowed_dirs configured in policy".to_string(),
        ));
    }
    let expanded_cwd = PathBuf::from(expand_tilde(&cwd.display().to_string(), home_dir));
    let canon_cwd = fs::canonicalize(&expanded_cwd).map_err(|e| {
        PolicyError::WorkDirDenied(format!(
            "working directory {} cannot be resolved: {e}",
            cwd.display()
        ))
    })?;

    for allowed in allowed_dirs {
        let exp = expand_tilde(allowed, home_dir);
        if exp.is_empty() {
            continue;
        }
        let allowed_path = PathBuf::from(&exp);
        let canon_allowed = fs::canonicalize(&allowed_path).unwrap_or(allowed_path);
        if canon_cwd == canon_allowed || canon_cwd.starts_with(&canon_allowed) {
            return Ok(canon_cwd);
        }
    }

    let allowed_disp: Vec<String> = allowed_dirs
        .iter()
        .map(|d| expand_tilde(d, home_dir))
        .filter(|d| !d.is_empty())
        .collect();
    Err(PolicyError::WorkDirDenied(format!(
        "working directory {} is outside policy allowed_dirs [{}] (pass --cwd <dir> inside allowed_dirs)",
        canon_cwd.display(),
        allowed_disp.join(", ")
    )))
}

fn matches_ordered_prefix(argv: &[String], rule_tokens: &[&str]) -> bool {
    argv.len() >= rule_tokens.len()
        && argv
            .iter()
            .zip(rule_tokens.iter())
            .all(|(a, r)| a.as_str() == *r)
}

fn matches_deny_rule(argv: &[String], rule_cmd: &str) -> bool {
    let tokens: Vec<&str> = rule_cmd.split_whitespace().collect();
    if tokens.is_empty() || argv.is_empty() {
        return false;
    }

    let mut prefix_tokens = Vec::new();
    let mut required_flags = Vec::new();
    for t in tokens {
        if t.starts_with('-') || !required_flags.is_empty() {
            required_flags.push(t.to_string());
        } else {
            prefix_tokens.push(t);
        }
    }

    let effective_argv = if argv[0] == "oops" && prefix_tokens.len() > 1 {
        strip_oops_global_dir_flags(argv)
    } else {
        argv.to_vec()
    };

    if !matches_ordered_prefix(&effective_argv, &prefix_tokens) {
        return false;
    }
    let trailing = &effective_argv[prefix_tokens.len()..];
    for rf in &required_flags {
        if find_denied_flag(trailing, std::slice::from_ref(rf)).is_none() {
            return false;
        }
    }
    true
}

fn strip_oops_global_dir_flags(argv: &[String]) -> Vec<String> {
    if argv.len() <= 1 {
        return argv.to_vec();
    }
    let mut out = vec![argv[0].clone()];
    let mut i = 1;
    while i < argv.len() {
        let tok = &argv[i];
        if tok == "-C" || tok == "--dir" {
            i += 2;
            continue;
        }
        if tok.starts_with("--dir=") || (tok.starts_with("-C") && tok.len() > 2) {
            i += 1;
            continue;
        }
        out.push(tok.clone());
        i += 1;
    }
    out
}

fn find_denied_flag(args: &[String], deny_flags: &[String]) -> Option<String> {
    for arg in args {
        for df_raw in deny_flags {
            let df = df_raw.trim();
            if df.is_empty() {
                continue;
            }
            if arg == df || arg.starts_with(&format!("{df}=")) {
                return Some(df.to_string());
            }
            let df_chars: Vec<char> = df.chars().collect();
            if df_chars.len() == 2
                && df_chars[0] == '-'
                && df_chars[1] != '-'
                && arg.starts_with('-')
                && !arg.starts_with("--")
                && arg.len() > 2
                && arg[1..].contains(df_chars[1])
            {
                return Some(df.to_string());
            }
        }
    }
    None
}

fn normalize_oops_non_interactive_args(args: &[String]) -> Result<Vec<String>, PolicyError> {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push("oops".to_string());
    full.extend_from_slice(args);
    let stripped = strip_oops_global_dir_flags(&full);
    if stripped.len() <= 1 {
        return Ok(args.to_vec());
    }

    let mut out = args.to_vec();
    let follow_flags = vec!["-f".to_string(), "--follow".to_string()];
    let detach_flags = vec!["-d".to_string(), "--no-follow".to_string()];
    let no_stream = vec!["--no-stream".to_string()];

    match stripped[1].as_str() {
        "logs" => {
            if find_denied_flag(&out, &follow_flags).is_some() {
                return Err(PolicyError::FlagDenied(
                    "'oops logs -f' is blocked in non-interactive saphan execution; omit -f"
                        .to_string(),
                ));
            }
        }
        "up" | "access-log" => {
            if find_denied_flag(&out, &detach_flags).is_none() {
                out.push("-d".to_string());
            }
        }
        "stats" => {
            if find_denied_flag(&out, &no_stream).is_none() {
                out.push("--no-stream".to_string());
            }
        }
        "rx" => {
            if out.iter().any(|t| t == "logs") && find_denied_flag(&out, &follow_flags).is_some() {
                return Err(PolicyError::FlagDenied(
                    "'oops rx ... logs -f' is blocked in non-interactive saphan execution; omit -f"
                        .to_string(),
                ));
            }
            if out.iter().any(|t| t == "up" || t == "access-log")
                && find_denied_flag(&out, &detach_flags).is_none()
            {
                out.push("-d".to_string());
            }
        }
        _ => {}
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{symlink, PermissionsExt};

    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn temp_workspace() -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "saphan-pol-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ws = base.join("Workspaces").join("demo");
        fs::create_dir_all(&ws).unwrap();
        (base, ws)
    }

    #[test]
    fn load_with_source_enforces_0600_and_rejects_symlinks() {
        let (home, _ws) = temp_workspace();
        let cfg_dir = home.join(".saphan");
        fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_file = cfg_dir.join("config.toml");

        // Missing -> defaults
        let (_pol, src) = PolicyConfig::load_with_source(&cfg_file, &home).unwrap();
        assert_eq!(src, "defaults");

        // Group-writable 0664 -> rejected
        fs::write(&cfg_file, PolicyConfig::default_toml()).unwrap();
        fs::set_permissions(&cfg_file, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(matches!(
            PolicyConfig::load_with_source(&cfg_file, &home),
            Err(PolicyError::InsecurePermissions(_))
        ));

        // 0600 -> accepted
        fs::set_permissions(&cfg_file, fs::Permissions::from_mode(0o600)).unwrap();
        let (_pol, src) = PolicyConfig::load_with_source(&cfg_file, &home).unwrap();
        assert_eq!(src, "file");

        // Symlink -> rejected
        let link_path = cfg_dir.join("link.toml");
        symlink(&cfg_file, &link_path).unwrap();
        assert!(matches!(
            PolicyConfig::load_with_source(&link_path, &home),
            Err(PolicyError::SymlinkRejected(_))
        ));

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn policies_extends_hosts_wildcard_and_guards() {
        let (home, ws) = temp_workspace();
        let toml_cfg = r#"
allowed_dirs = ["~/Workspaces"]

[policies.default]
deny = [
  { cmd = "rm -rf" },
]

[policies.group_1]
allow = [
  { cmd = "ls", timeout = "15s" },
]

[policies.group_2]
extends = ["group_1"]
allow = [
  { cmd = "git status" },
]

[hosts.local]
inherit_defaults = true

[hosts.prod-01]
extends = ["group_2"]
workdir = "~/oopsbox"

[hosts.sbx01]
allow = [
  { cmd = "*", timeout = "2m" },
]
"#;
        let pol = PolicyConfig::from_toml_str(toml_cfg, &home).expect("valid toml");

        // Unconfigured remote & policy group names must default-deny
        assert!(matches!(
            pol.evaluate("@unlisted", &ws, &[], &vec_s(&["ls"]), &home),
            Err(PolicyError::TargetDenied(_))
        ));
        assert!(matches!(
            pol.evaluate("@group_2", &ws, &[], &vec_s(&["ls"]), &home),
            Err(PolicyError::TargetDenied(_))
        ));

        // @prod-01 inherits group_2 -> group_1
        let dec = pol
            .evaluate("@prod-01", &ws, &[], &vec_s(&["ls", "-la"]), &home)
            .expect("prod-01 ls");
        assert_eq!(dec.ssh_host.as_deref(), Some("prod-01"));
        assert_eq!(dec.remote_workdir.as_deref(), Some("~/oopsbox"));

        // @sbx01 allows arbitrary commands via cmd = "*", including curl without allow_targets
        assert!(pol
            .evaluate(
                "@sbx01",
                &ws,
                &[("RUST_LOG".to_string(), "debug".to_string())],
                &vec_s(&["curl", "https://example.org"]),
                &home
            )
            .is_ok());

        // Even under cmd = "*", saphan recursion and policies.default deny still block!
        assert!(matches!(
            pol.evaluate("@sbx01", &ws, &[], &vec_s(&["saphan", "--status"]), &home),
            Err(PolicyError::ControlPlaneDenied(_))
        ));
        assert!(matches!(
            pol.evaluate("@sbx01", &ws, &[], &vec_s(&["rm", "-rf", "/tmp/x"]), &home),
            Err(PolicyError::CommandDenied(_))
        ));

        // Dangerous env vars blocked
        assert!(matches!(
            pol.evaluate(
                "",
                &ws,
                &[(
                    "DYLD_INSERT_LIBRARIES".to_string(),
                    "/tmp/x.dylib".to_string()
                )],
                &vec_s(&["git", "status"]),
                &home
            ),
            Err(PolicyError::EnvDenied(_))
        ));

        // Leading git option injection & combined short force flag blocked
        assert!(pol
            .evaluate("", &ws, &[], &vec_s(&["git", "-c", "a=b", "push"]), &home)
            .is_err());
        assert!(matches!(
            pol.evaluate("", &ws, &[], &vec_s(&["git", "push", "-vf"]), &home),
            Err(PolicyError::FlagDenied(_))
        ));

        // Host extending another host must fail
        let bad_host_ext = r#"
[hosts.prod-01]
allow = [{ cmd = "ls" }]
[hosts.other]
extends = ["prod-01"]
allow = [{ cmd = "pwd" }]
"#;
        assert!(matches!(
            PolicyConfig::from_toml_str(bad_host_ext, &home),
            Err(PolicyError::UnknownPolicyGroup(_))
        ));

        // `--timeout=0` rejected when max is finite, allowed when max = "0"
        assert!(matches!(
            pol.evaluate_with_timeout(
                "",
                &ws,
                &[],
                &vec_s(&["git", "status"]),
                &home,
                Some("0"),
                false,
            ),
            Err(PolicyError::TimeoutDenied(_))
        ));

        let toml_unlim = r#"
allowed_dirs = ["~/Workspaces"]
[timeout]
default = "60s"
max = "0"
detached_max = "0"

[hosts.local]
inherit_defaults = true
"#;
        let pol_unlim =
            PolicyConfig::from_toml_str(toml_unlim, &home).expect("valid unlimited toml");
        let dec_unlim = pol_unlim
            .evaluate_with_timeout(
                "",
                &ws,
                &[],
                &vec_s(&["git", "status"]),
                &home,
                Some("0"),
                false,
            )
            .expect("unlimited fg timeout allowed");
        assert_eq!(dec_unlim.timeout, None);

        // Actionable hints for relative executable path and out-of-allowed_dirs cwd
        let rel_err = pol
            .evaluate("", &ws, &[], &vec_s(&["./scripts/run.sh"]), &home)
            .unwrap_err()
            .to_string();
        assert!(rel_err.contains("bash ./scripts/run.sh"));

        let cwd_err = pol
            .evaluate(
                "",
                Path::new("/tmp"),
                &[],
                &vec_s(&["git", "status"]),
                &home,
            )
            .unwrap_err()
            .to_string();
        assert!(cwd_err.contains("--cwd"));

        let _ = fs::remove_dir_all(&home);
    }
}
