//! Declarative, hot-reloading YAML interception rules engine.
//!
//! Supports `mock`, `map_local`, `map_remote`, `modify`, `chaos`, `block`,
//! `breakpoint`, and `passthrough` rules. Security boundary: `map_local` rules
//! submitted over the HTTP Control API are rejected unless explicitly allowed.

use crate::model::FlowEvent;
use crate::store::FlowStore;
use anyhow::{bail, Context, Result};
use parking_lot::RwLock;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RulesFile {
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(rename = "match")]
    pub matcher: RuleMatch,
    pub action: RuleAction,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuleMatch {
    pub host: Option<String>,
    pub path_prefix: Option<String>,
    pub path_contains: Option<String>,
    pub url_regex: Option<String>,
    pub method: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleAction {
    Mock {
        #[serde(default = "default_status_200")]
        status: u16,
        #[serde(default)]
        headers: HashMap<String, String>,
        #[serde(default)]
        body: String,
    },
    MapLocal {
        file_path: String,
        content_type: Option<String>,
    },
    MapRemote {
        target: String,
    },
    Modify {
        #[serde(default)]
        set_request_headers: HashMap<String, String>,
        #[serde(default)]
        remove_request_headers: Vec<String>,
        #[serde(default)]
        set_response_headers: HashMap<String, String>,
        #[serde(default)]
        remove_response_headers: Vec<String>,
        replace_request_body: Option<BodyReplace>,
        replace_response_body: Option<BodyReplace>,
    },
    Chaos {
        #[serde(default)]
        delay_ms: u64,
        #[serde(default)]
        jitter_ms: u64,
        #[serde(default)]
        fail_rate: f64,
        #[serde(default = "default_status_503")]
        fail_status: u16,
        #[serde(default)]
        fail_body: String,
    },
    Block {
        #[serde(default = "default_status_403")]
        status: u16,
        #[serde(default)]
        body: String,
    },
    Breakpoint {
        #[serde(default = "default_phase_both")]
        phase: String,
    },
    Passthrough,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BodyReplace {
    pub find: String,
    pub replace: String,
}

fn default_status_200() -> u16 {
    200
}
fn default_status_403() -> u16 {
    403
}
fn default_status_503() -> u16 {
    503
}
fn default_phase_both() -> String {
    "both".to_string()
}

struct CompiledRule {
    rule: Rule,
    url_re: Option<Regex>,
}

impl CompiledRule {
    fn compile(rule: Rule) -> Result<Self> {
        let url_re = match &rule.matcher.url_regex {
            Some(pat) if !pat.is_empty() => Some(
                Regex::new(pat)
                    .with_context(|| format!("invalid url_regex in rule '{}': {pat}", rule.name))?,
            ),
            _ => None,
        };
        Ok(Self { rule, url_re })
    }

    fn matches(&self, method: &str, host: &str, path: &str, full_url: &str) -> bool {
        if !self.rule.enabled {
            return false;
        }
        let m = &self.rule.matcher;
        if let Some(ref req_method) = m.method {
            if !req_method.is_empty() && !method.eq_ignore_ascii_case(req_method) {
                return false;
            }
        }
        if let Some(ref req_host) = m.host {
            if !req_host.is_empty()
                && !wildcard_match(&req_host.to_ascii_lowercase(), &host.to_ascii_lowercase())
            {
                return false;
            }
        }
        if let Some(ref prefix) = m.path_prefix {
            if !prefix.is_empty() && !path.starts_with(prefix) {
                return false;
            }
        }
        if let Some(ref sub) = m.path_contains {
            if !sub.is_empty() && !path.contains(sub) {
                return false;
            }
        }
        if let Some(ref re) = self.url_re {
            if !re.is_match(full_url) {
                return false;
            }
        }
        true
    }
}

/// Distinguishes policy denials (`403 Forbidden`) from invalid rule definitions (`400 Bad Request`).
#[derive(Debug)]
pub enum RuleApiError {
    Forbidden(String),
    Invalid(String),
}

impl std::fmt::Display for RuleApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleApiError::Forbidden(s) | RuleApiError::Invalid(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for RuleApiError {}

pub struct RuleEngine {
    rules: RwLock<Vec<CompiledRule>>,
    passthrough_hosts: RwLock<Vec<String>>,
    file_path: RwLock<Option<PathBuf>>,
    last_mtime: RwLock<Option<SystemTime>>,
    allow_api_map_local: bool,
}

impl RuleEngine {
    pub fn new(passthrough_hosts: Vec<String>, allow_api_map_local: bool) -> Self {
        Self {
            rules: RwLock::new(Vec::new()),
            passthrough_hosts: RwLock::new(passthrough_hosts),
            file_path: RwLock::new(None),
            last_mtime: RwLock::new(None),
            allow_api_map_local,
        }
    }

    pub fn load_file(&self, path: &Path) -> Result<usize> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("failed to read rules file {}", path.display()))?;
        let count = self.import_yaml_trusted(&content)?;
        *self.file_path.write() = Some(path.to_path_buf());
        if let Ok(meta) = fs::metadata(path) {
            *self.last_mtime.write() = meta.modified().ok();
        }
        Ok(count)
    }

    /// Trusted import from local disk (`vitro.yaml`) — permits `map_local`.
    pub fn import_yaml_trusted(&self, yaml: &str) -> Result<usize> {
        self.import_yaml_inner(yaml, true)
    }

    /// Untrusted import via HTTP Control API — blocks `map_local` unless `--allow-api-map-local`.
    pub fn import_yaml_from_api(&self, yaml: &str) -> std::result::Result<usize, RuleApiError> {
        let parsed: RulesFile = serde_yaml::from_str(yaml)
            .map_err(|e| RuleApiError::Invalid(format!("invalid YAML rules file: {e}")))?;
        let mut compiled = Vec::with_capacity(parsed.rules.len());
        for rule in parsed.rules {
            if !self.allow_api_map_local && matches!(rule.action, RuleAction::MapLocal { .. }) {
                return Err(RuleApiError::Forbidden(format!(
                    "rule '{}' uses map_local, which is disabled over HTTP API for security (define it in vitro.yaml or start Vitro with --allow-api-map-local)",
                    rule.name
                )));
            }
            compiled.push(
                CompiledRule::compile(rule).map_err(|e| RuleApiError::Invalid(format!("{e:#}")))?,
            );
        }
        let count = compiled.len();
        *self.rules.write() = compiled;
        self.persist_if_configured();
        Ok(count)
    }

    fn import_yaml_inner(&self, yaml: &str, permit_map_local: bool) -> Result<usize> {
        let parsed: RulesFile = serde_yaml::from_str(yaml).context("invalid YAML rules file")?;
        let mut compiled = Vec::with_capacity(parsed.rules.len());
        for rule in parsed.rules {
            if !permit_map_local && matches!(rule.action, RuleAction::MapLocal { .. }) {
                bail!(
                    "rule '{}' uses map_local, which is disabled over HTTP API for security (define it in vitro.yaml or start Vitro with --allow-api-map-local)",
                    rule.name
                );
            }
            compiled.push(CompiledRule::compile(rule)?);
        }
        let count = compiled.len();
        *self.rules.write() = compiled;
        Ok(count)
    }

    pub fn export_yaml(&self) -> Result<String> {
        let file = RulesFile { rules: self.list() };
        serde_yaml::to_string(&file).context("failed to serialize rules to YAML")
    }

    pub fn list(&self) -> Vec<Rule> {
        self.rules.read().iter().map(|c| c.rule.clone()).collect()
    }

    pub fn upsert_from_api(&self, rule: Rule) -> std::result::Result<(), RuleApiError> {
        if !self.allow_api_map_local && matches!(rule.action, RuleAction::MapLocal { .. }) {
            return Err(RuleApiError::Forbidden(
                "map_local rules cannot be created via HTTP API unless Vitro is started with --allow-api-map-local (or edit vitro.yaml directly)".into(),
            ));
        }
        self.upsert(rule)
            .map_err(|e| RuleApiError::Invalid(format!("{e:#}")))
    }

    pub fn upsert(&self, rule: Rule) -> Result<()> {
        let compiled = CompiledRule::compile(rule.clone())?;
        let mut guard = self.rules.write();
        if let Some(existing) = guard.iter_mut().find(|c| c.rule.name == rule.name) {
            *existing = compiled;
        } else {
            guard.push(compiled);
        }
        drop(guard);
        self.persist_if_configured();
        Ok(())
    }

    pub fn delete(&self, name: &str) -> bool {
        let mut guard = self.rules.write();
        let before = guard.len();
        guard.retain(|c| c.rule.name != name);
        let removed = guard.len() < before;
        drop(guard);
        if removed {
            self.persist_if_configured();
        }
        removed
    }

    pub fn toggle(&self, name: &str, enabled: bool) -> bool {
        let mut guard = self.rules.write();
        if let Some(entry) = guard.iter_mut().find(|c| c.rule.name == name) {
            entry.rule.enabled = enabled;
            drop(guard);
            self.persist_if_configured();
            return true;
        }
        false
    }

    pub fn toggle_from_api(
        &self,
        name: &str,
        enabled: bool,
    ) -> std::result::Result<bool, RuleApiError> {
        let mut guard = self.rules.write();
        if let Some(entry) = guard.iter_mut().find(|c| c.rule.name == name) {
            if enabled
                && !self.allow_api_map_local
                && matches!(entry.rule.action, RuleAction::MapLocal { .. })
            {
                return Err(RuleApiError::Forbidden(
                    "cannot enable map_local rule via HTTP API without --allow-api-map-local"
                        .into(),
                ));
            }
            entry.rule.enabled = enabled;
            drop(guard);
            self.persist_if_configured();
            return Ok(true);
        }
        Ok(false)
    }

    pub fn matching_rules(
        &self,
        method: &str,
        host: &str,
        path: &str,
        full_url: &str,
    ) -> Vec<Rule> {
        self.rules
            .read()
            .iter()
            .filter(|c| c.matches(method, host, path, full_url))
            .map(|c| c.rule.clone())
            .collect()
    }

    /// Returns true if a hostname should bypass TLS MITM and be tunneled raw.
    pub fn should_passthrough(&self, host: &str) -> bool {
        let lower = host.to_ascii_lowercase();
        for pat in self.passthrough_hosts.read().iter() {
            if wildcard_match(&pat.to_ascii_lowercase(), &lower) {
                return true;
            }
        }
        for c in self.rules.read().iter() {
            if c.rule.enabled && matches!(c.rule.action, RuleAction::Passthrough) {
                if let Some(ref h) = c.rule.matcher.host {
                    if wildcard_match(&h.to_ascii_lowercase(), &lower) {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn persist_if_configured(&self) {
        let path_opt = self.file_path.read().clone();
        if let Some(path) = path_opt {
            if let Ok(yaml) = self.export_yaml() {
                if fs::write(&path, yaml).is_ok() {
                    if let Ok(meta) = fs::metadata(&path) {
                        *self.last_mtime.write() = meta.modified().ok();
                    }
                }
            }
        }
    }

    /// Lightweight async polling hot-reloader for `vitro.yaml`.
    pub fn spawn_hot_reload(self: Arc<Self>, store: Arc<FlowStore>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                interval.tick().await;
                let path_opt = self.file_path.read().clone();
                let Some(path) = path_opt else {
                    continue;
                };
                let Ok(meta) = tokio::fs::metadata(&path).await else {
                    continue;
                };
                let Ok(mtime) = meta.modified() else {
                    continue;
                };
                let changed = {
                    let prev = *self.last_mtime.read();
                    prev.map(|p| mtime != p).unwrap_or(true)
                };
                if changed {
                    if let Ok(content) = tokio::fs::read_to_string(&path).await {
                        if self.import_yaml_trusted(&content).is_ok() {
                            *self.last_mtime.write() = Some(mtime);
                            store.broadcast(FlowEvent::RulesUpdated);
                        }
                    }
                }
            }
        })
    }
}

/// Simple `*` and `?` glob matcher (e.g. `*.openai.com`, `api.*.internal`).
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn guess_content_type(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".json") {
        "application/json; charset=utf-8"
    } else if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html; charset=utf-8"
    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if lower.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if lower.ends_with(".xml") {
        "application/xml; charset=utf-8"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".txt") || lower.ends_with(".yaml") || lower.ends_with(".yml") {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_globs_match_correctly() {
        assert!(wildcard_match("*.openai.com", "api.openai.com"));
        assert!(wildcard_match("*.openai.com", "sub.api.openai.com"));
        assert!(!wildcard_match("*.openai.com", "openai.com"));
        assert!(wildcard_match("api-?.example.com", "api-1.example.com"));
        assert!(!wildcard_match("api-?.example.com", "api-12.example.com"));
    }

    #[test]
    fn api_rejects_map_local_by_default_but_disk_allows_it() {
        let engine = RuleEngine::new(vec![], false);
        let yaml = r#"
rules:
  - name: local-file
    enabled: true
    match:
      host: "example.com"
    action:
      type: map_local
      file_path: "./secret.json"
"#;
        assert!(engine.import_yaml_from_api(yaml).is_err());
        assert_eq!(engine.import_yaml_trusted(yaml).unwrap(), 1);
    }

    #[test]
    fn passthrough_glob_and_rule_matching() {
        let engine = RuleEngine::new(vec!["*.apple.com".into()], false);
        assert!(engine.should_passthrough("gateway.icloud.apple.com"));
        assert!(!engine.should_passthrough("api.anthropic.com"));

        engine
            .upsert(Rule {
                name: "skip-bank".into(),
                enabled: true,
                matcher: RuleMatch {
                    host: Some("*.bank.local".into()),
                    ..Default::default()
                },
                action: RuleAction::Passthrough,
            })
            .unwrap();
        assert!(engine.should_passthrough("auth.bank.local"));
    }
}
