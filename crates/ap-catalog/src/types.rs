use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::collections::BTreeMap;

use crate::starlark_policy::RuleSource;

pub use crate::harnesses::SUPPORTED_HARNESSES;
pub const ALLOWED_SCOPES: &[&str] = &["reusable", "project-pinned", "compartment-pinned"];
pub const ALLOWED_VISIBILITIES: &[&str] = &["public", "private"];
pub const DEFAULT_THINKING_LEVELS: &[&str] = &["low", "medium", "high", "xhigh"];
pub const DEFAULT_THINKING_LEVEL: &str = "medium";
pub const MAX_SCRIPT_BYTES: usize = 65_536;
pub const MAX_CONFIG_FILE_PATH_LEN: usize = 256;
pub const RUNTIME_BRIEF: &str = "runtime-env.md";
pub const RESERVED_CONFIG_PATHS: &[&str] = &["session.json", "session.token", RUNTIME_BRIEF];

pub fn valid_config_file_dest_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > MAX_CONFIG_FILE_PATH_LEN
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
        || RESERVED_CONFIG_PATHS.contains(&path.split('/').next().unwrap_or_default())
    {
        return false;
    }
    path.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

pub fn valid_catalog_rel_path(path: &str) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    path.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}
pub const FORBIDDEN_CEILING_ACTIONS: &[&str] = &[
    "merge",
    "deploy",
    "delete",
    "admin",
    "disclose_static_credential",
];

pub const DISALLOWED_STATIC_UPSTREAM_HEADERS: &[&str] = &[
    "authorization",
    "connection",
    "content-length",
    "cookie",
    "host",
    "proxy-authorization",
    "transfer-encoding",
];

pub fn valid_static_upstream_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !DISALLOWED_STATIC_UPSTREAM_HEADERS.contains(&name.to_ascii_lowercase().as_str())
}

pub fn valid_static_upstream_header_value(value: &str) -> bool {
    !value.is_empty() && !value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogError {
    pub kind: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

impl CatalogError {
    pub fn new(kind: &str, message: impl Into<String>) -> Self {
        Self {
            kind: kind.to_owned(),
            message: message.into(),
            code: None,
            rule: None,
            template: None,
            field: None,
        }
    }

    pub fn unknown_revision(message: impl Into<String>) -> Self {
        Self::new("unknown_revision", message)
    }

    pub fn superseded_revision(message: impl Into<String>) -> Self {
        Self::new("superseded_revision", message)
    }

    pub fn invalid_catalog(message: impl Into<String>) -> Self {
        Self::new("invalid_catalog", message)
    }

    pub fn include_cycle(message: impl Into<String>) -> Self {
        Self::new("include_cycle", message)
    }

    pub fn policy_violation(
        message: impl Into<String>,
        rule: String,
        template: String,
        field: Option<String>,
    ) -> Self {
        Self {
            kind: "policy_violation".to_owned(),
            message: message.into(),
            code: None,
            rule: Some(rule),
            template: Some(template),
            field,
        }
    }

    pub fn invalid_repository(message: impl Into<String>) -> Self {
        Self::new("invalid_repository", message)
    }

    pub fn unmatched_repository(message: impl Into<String>) -> Self {
        Self::new("unmatched_repository", message)
    }

    pub fn unknown_project(message: impl Into<String>) -> Self {
        Self::new("unknown_project", message)
    }

    pub fn template_not_allowed(message: impl Into<String>) -> Self {
        Self::new("template_not_allowed", message)
    }

    pub fn invalid_binding(message: impl Into<String>) -> Self {
        Self::new("invalid_binding", message)
    }

    pub fn invalid_model_selection(message: impl Into<String>, code: &str) -> Self {
        Self {
            kind: "invalid_model_selection".to_owned(),
            message: message.into(),
            code: Some(code.to_owned()),
            rule: None,
            template: None,
            field: None,
        }
    }
}

impl std::fmt::Display for CatalogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for CatalogError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeclaredProject {
    pub name: String,
    pub title: String,
    pub compartment: String,
    pub inference_policy: String,
    pub default_template: String,
    pub snapshot_template: Option<String>,
    pub repositories: Vec<String>,
    pub setup_script: Option<String>,
    pub resume_script: Option<String>,
    pub git_author: Option<String>,
    pub pinned: bool,
    #[serde(default)]
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectRule {
    pub owner: String,
    pub visibility: Option<String>,
    pub compartment: String,
    pub inference_policy: String,
    pub default_template: String,
    pub snapshot_template: Option<String>,
    pub git_author: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Template {
    pub name: String,
    pub scope: String,
    pub description: Option<String>,
    pub inference_policy: String,
    pub harness: Option<String>,
    pub harnesses: Vec<String>,
    pub default_model: String,
    pub default_thinking_level: Option<String>,
    pub model_set: Vec<String>,
    pub model_route: Option<String>,
    pub allowed_routes: Vec<String>,
    pub allowed_projects: Vec<String>,
    pub allowed_compartments: Vec<String>,
    pub grants: JsonValue,
    pub token_budget: Option<i64>,
    pub spend_budget_usd_micros: Option<i64>,
    pub request_limit: Option<i64>,
    pub skills: Vec<JsonValue>,
    pub agents_md: Option<String>,
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    pub lifecycle: JsonValue,
    #[serde(default)]
    pub setup_script: Option<String>,
}

impl Template {
    pub fn allowed_for(&self, project: &str, compartment: &str) -> bool {
        if !self.allowed_projects.is_empty() && !self.allowed_projects.iter().any(|p| p == project)
        {
            return false;
        }
        if !self.allowed_compartments.is_empty()
            && !self.allowed_compartments.iter().any(|c| c == compartment)
        {
            return false;
        }
        true
    }

    pub fn allows_model(&self, model_id: &str) -> bool {
        if model_id.is_empty() {
            return false;
        }
        self.model_set
            .iter()
            .any(|pattern| pattern == model_id || fnmatch(pattern, model_id))
    }

    pub fn allows_harness(&self, candidate: &str) -> bool {
        self.harnesses.is_empty() || self.harnesses.iter().any(|h| h == candidate)
    }

    pub fn allows_route(&self, route_name: Option<&str>) -> bool {
        if self.allowed_routes.is_empty() {
            return true;
        }
        match route_name {
            Some(r) => self.allowed_routes.iter().any(|ar| ar == r),
            None => false,
        }
    }

    pub fn route_rank(&self, route_name: Option<&str>) -> Option<usize> {
        if self.allowed_routes.is_empty() {
            return None;
        }
        route_name.and_then(|r| self.allowed_routes.iter().position(|ar| ar == r))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedProject {
    pub name: Option<String>,
    pub title: Option<String>,
    pub compartment: Option<String>,
    pub inference_policy: String,
    pub default_template: String,
    pub snapshot_template: Option<String>,
    pub repositories: Vec<String>,
    pub setup_script: Option<String>,
    pub resume_script: Option<String>,
    pub git_author: Option<String>,
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    pub source: String,
    pub template: Template,
    pub policy_revision: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerializableRule {
    pub name: String,
    pub source: String,
}

impl From<&SerializableRule> for RuleSource {
    fn from(r: &SerializableRule) -> Self {
        RuleSource {
            name: r.name.clone(),
            source: r.source.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateSource {
    pub path: String,
    pub inline: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogSnapshot {
    pub path: String,
    pub revision: String,
    pub resolved_revision: String,
    pub git: bool,
    pub projects: BTreeMap<String, DeclaredProject>,
    pub project_rules: Vec<ProjectRule>,
    pub templates: BTreeMap<String, Template>,
    pub routes: BTreeMap<String, JsonValue>,
    pub models: Vec<JsonValue>,
    pub rules: Vec<SerializableRule>,
    pub raw_templates: BTreeMap<String, JsonValue>,
    #[serde(default)]
    pub project_slugs: BTreeMap<String, String>,
    #[serde(default)]
    pub template_sources: BTreeMap<String, TemplateSource>,
}

/// Ruby `File.fnmatch?(pattern, string)` compatible glob matching (default flags: no FNM_PATHNAME).
pub fn fnmatch(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    fnmatch_rec(&p, &t)
}

fn fnmatch_rec(p: &[char], t: &[char]) -> bool {
    if p.is_empty() {
        return t.is_empty();
    }
    match p[0] {
        '*' => {
            let mut next = 1;
            while next < p.len() && p[next] == '*' {
                next += 1;
            }
            if fnmatch_rec(&p[next..], t) {
                return true;
            }
            for i in 1..=t.len() {
                if fnmatch_rec(&p[next..], &t[i..]) {
                    return true;
                }
            }
            false
        }
        '?' => !t.is_empty() && fnmatch_rec(&p[1..], &t[1..]),
        '\\' if p.len() > 1 => !t.is_empty() && p[1] == t[0] && fnmatch_rec(&p[2..], &t[1..]),
        '[' => {
            if t.is_empty() {
                return false;
            }
            if let Some(close_idx) = p[1..].iter().position(|&c| c == ']') {
                let class = &p[1..1 + close_idx];
                let (negated, chars) = if !class.is_empty() && (class[0] == '!' || class[0] == '^')
                {
                    (true, &class[1..])
                } else {
                    (false, class)
                };
                let mut matched = false;
                let mut i = 0;
                while i < chars.len() {
                    if i + 2 < chars.len() && chars[i + 1] == '-' {
                        if t[0] >= chars[i] && t[0] <= chars[i + 2] {
                            matched = true;
                        }
                        i += 3;
                    } else {
                        if t[0] == chars[i] {
                            matched = true;
                        }
                        i += 1;
                    }
                }
                if negated {
                    matched = !matched;
                }
                matched && fnmatch_rec(&p[2 + close_idx..], &t[1..])
            } else {
                p[0] == t[0] && fnmatch_rec(&p[1..], &t[1..])
            }
        }
        c => !t.is_empty() && c == t[0] && fnmatch_rec(&p[1..], &t[1..]),
    }
}
