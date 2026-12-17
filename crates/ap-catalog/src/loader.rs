use crate::network_policy::{default_policy, parse_network_policy};
use crate::starlark_policy::{self, RuleSource};
use crate::types::{
    ALLOWED_SCOPES, ALLOWED_VISIBILITIES, CatalogError, CatalogSnapshot, DeclaredProject,
    MAX_SCRIPT_BYTES, ProjectRule, SUPPORTED_HARNESSES, SerializableRule, Template,
    TemplateSource, fnmatch,
};
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use serde_yaml_ng::{Mapping, Value as YamlValue};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct LoadOptions {
    pub enforce_starlark_rules: bool,
    pub validate_scripts: bool,
}

impl Default for LoadOptions {
    fn default() -> Self {
        Self {
            enforce_starlark_rules: true,
            validate_scripts: true,
        }
    }
}

pub fn valid_revision_string(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 || value.contains("..") {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

pub fn valid_github_owner(owner: &str) -> bool {
    let bytes = owner.as_bytes();
    if bytes.is_empty() || bytes.len() > 39 {
        return false;
    }
    let mut prev_hyphen = false;
    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_alphanumeric() {
            prev_hyphen = false;
        } else if b == b'-' {
            if i == 0 || i + 1 == bytes.len() || prev_hyphen {
                return false;
            }
            prev_hyphen = true;
        } else {
            return false;
        }
    }
    true
}

pub fn valid_github_repo(repo: &str) -> bool {
    let bytes = repo.as_bytes();
    if bytes.is_empty() || bytes.len() > 100 || repo == "." || repo == ".." {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

pub fn normalize_repository(raw: &str) -> Result<String, CatalogError> {
    let mut cleaned = raw.trim();
    if cleaned.is_empty() {
        return Err(CatalogError::invalid_repository("Repository is required"));
    }
    for prefix in [
        "https://github.com/",
        "http://github.com/",
        "github.com/",
        "git@github.com:",
    ] {
        if cleaned.len() >= prefix.len()
            && cleaned[..prefix.len()].eq_ignore_ascii_case(prefix)
        {
            cleaned = &cleaned[prefix.len()..];
            break;
        }
    }
    if cleaned.len() >= 4 && cleaned[cleaned.len() - 4..].eq_ignore_ascii_case(".git") {
        cleaned = &cleaned[..cleaned.len() - 4];
    }

    let parts: Vec<&str> = cleaned.split('/').collect();
    if parts.len() != 2 {
        return Err(CatalogError::invalid_repository(format!(
            "Invalid repository format: {raw}"
        )));
    }
    let (owner, repo) = (parts[0], parts[1]);
    if !valid_github_owner(owner) || !valid_github_repo(repo) {
        return Err(CatalogError::invalid_repository(format!(
            "Invalid repository slug: {raw}"
        )));
    }
    Ok(format!("{owner}/{repo}"))
}

pub fn parse_git_identity(raw: Option<&str>) -> Result<Option<JsonValue>, CatalogError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let Some(lt) = trimmed.find('<') else {
        return Err(CatalogError::invalid_catalog(format!(
            "Git identity must have the form 'Name <email>': {raw:?}"
        )));
    };
    if !trimmed.ends_with('>') {
        return Err(CatalogError::invalid_catalog(format!(
            "Git identity must have the form 'Name <email>': {raw:?}"
        )));
    }
    let name = trimmed[..lt].trim();
    let email = &trimmed[lt + 1..trimmed.len() - 1];
    if name.is_empty()
        || name.contains(['<', '>', '\r', '\n', '\0'])
        || email.is_empty()
        || !email.contains('@')
        || email.contains(['<', '>', '\r', '\n', '\0'])
        || email.chars().any(char::is_whitespace)
    {
        return Err(CatalogError::invalid_catalog(format!(
            "Git identity must have the form 'Name <email>': {raw:?}"
        )));
    }
    if name.len() > 256 || email.len() > 256 {
        return Err(CatalogError::invalid_catalog(format!(
            "Git identity exceeds maximum length: {raw:?}"
        )));
    }
    Ok(Some(json!({ "name": name, "email": email })))
}

pub fn detect_plaintext_secret(raw: &str) -> Option<&'static str> {
    if raw.contains("-----BEGIN ") && raw.contains("PRIVATE KEY-----") {
        return Some("PEM private key");
    }
    for token in raw.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '[' | ']' | '{' | '}')
    }) {
        if let Some(rest) = token.strip_prefix("github_pat_")
            && rest.len() >= 20
            && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Some("GitHub fine-grained PAT");
        }
        for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
            if let Some(rest) = token.strip_prefix(prefix)
                && rest.len() >= 20
                && rest.chars().all(|c| c.is_ascii_alphanumeric())
            {
                return Some("GitHub token");
            }
        }
        for prefix in ["sk-ant-", "sk-proj-", "sk-live-", "sk-test-"] {
            if let Some(rest) = token.strip_prefix(prefix)
                && rest.len() >= 16
                && rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Some("API key");
            }
        }
        if let Some(rest) = token.strip_prefix("sk-")
            && rest.len() >= 20
            && rest.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return Some("API key");
        }
        if let Some(after_scheme) = token
            .strip_prefix("https://")
            .or_else(|| token.strip_prefix("http://"))
        {
            let authority = after_scheme.split('/').next().unwrap_or("");
            if let Some((userinfo, host)) = authority.split_once('@')
                && !host.is_empty()
                && let Some((user, pass)) = userinfo.split_once(':')
                && !user.is_empty()
                && !pass.is_empty()
            {
                return Some("URL with embedded credentials");
            }
        }
    }
    None
}

pub fn check_revision(
    path: &str,
    git: bool,
    accepted_revisions: &[String],
    candidate: &str,
) -> (bool, bool) {
    let current = accepted_revisions.iter().any(|r| r == candidate);
    if current {
        return (true, false);
    }
    if !git || !valid_revision_string(candidate) {
        return (false, false);
    }
    let exists = git_commit_exists(Path::new(path), candidate);
    (false, exists)
}

pub fn is_git_repo(dir: &Path) -> bool {
    Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "rev-parse", "--git-dir"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn git_resolve_commit(dir: &Path, rev: &str) -> Result<String, CatalogError> {
    let output = Command::new("git")
        .args([
            "-C",
            &dir.to_string_lossy(),
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{rev}^{{commit}}"),
        ])
        .output()
        .map_err(|_| CatalogError::unknown_revision(format!("Unknown catalog revision: {rev}")))?;
    if !output.status.success() {
        return Err(CatalogError::unknown_revision(format!(
            "Unknown catalog revision: {rev}"
        )));
    }
    let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if sha.len() != 40 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CatalogError::unknown_revision(format!(
            "Invalid commit SHA for revision: {rev}"
        )));
    }
    Ok(sha)
}

fn git_commit_exists(dir: &Path, rev: &str) -> bool {
    Command::new("git")
        .args([
            "-C",
            &dir.to_string_lossy(),
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{rev}^{{commit}}"),
        ])
        .output()
        .is_ok_and(|o| o.status.success())
}

struct Loader {
    path: PathBuf,
    canonical_root: PathBuf,
    git: bool,
    resolved_revision: String,
    options: LoadOptions,
}

impl Loader {
    fn read_catalog_file(&self, relpath: &str, required: bool) -> Result<Option<String>, CatalogError> {
        if self.git {
            let output = Command::new("git")
                .args([
                    "-C",
                    &self.path.to_string_lossy(),
                    "show",
                    &format!("{}:{relpath}", self.resolved_revision),
                ])
                .output()
                .map_err(|e| CatalogError::invalid_catalog(format!("git show failed: {e}")))?;
            if output.status.success() {
                return String::from_utf8(output.stdout)
                    .map(Some)
                    .map_err(|_| CatalogError::invalid_catalog(format!("{relpath} is not valid UTF-8")));
            }
            if required {
                return Err(CatalogError::invalid_catalog(format!(
                    "Missing required catalog file: {relpath}"
                )));
            }
            Ok(None)
        } else {
            let full = self.path.join(relpath);
            if full.is_file() {
                let content = fs::read_to_string(&full).map_err(|e| {
                    CatalogError::invalid_catalog(format!("Failed reading {relpath}: {e}"))
                })?;
                return Ok(Some(content));
            }
            if required {
                return Err(CatalogError::invalid_catalog(format!(
                    "Missing required catalog file: {relpath}"
                )));
            }
            Ok(None)
        }
    }

    fn list_template_files(&self) -> Result<Vec<String>, CatalogError> {
        if self.git {
            let output = Command::new("git")
                .args([
                    "-C",
                    &self.path.to_string_lossy(),
                    "ls-tree",
                    "--name-only",
                    &self.resolved_revision,
                    "templates/",
                ])
                .output()
                .map_err(|e| CatalogError::invalid_catalog(format!("git ls-tree failed: {e}")))?;
            if !output.status.success() {
                return Ok(Vec::new());
            }
            let mut files: Vec<String> = String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(str::trim)
                .filter(|entry| entry.ends_with(".yml") || entry.ends_with(".yaml"))
                .map(str::to_owned)
                .collect();
            files.sort();
            Ok(files)
        } else {
            let dir = self.path.join("templates");
            if !dir.is_dir() {
                return Ok(Vec::new());
            }
            let mut files = Vec::new();
            for entry in fs::read_dir(&dir)
                .map_err(|e| CatalogError::invalid_catalog(format!("reading templates/: {e}")))?
            {
                let entry = entry.map_err(|e| CatalogError::invalid_catalog(e.to_string()))?;
                let path = entry.path();
                if path.is_file()
                    && let Some(name) = path.file_name().and_then(|n| n.to_str())
                    && (name.ends_with(".yml") || name.ends_with(".yaml"))
                {
                    files.push(format!("templates/{name}"));
                }
            }
            files.sort();
            Ok(files)
        }
    }

    fn list_project_files(&self) -> Result<Vec<String>, CatalogError> {
        if self.git {
            let output = Command::new("git")
                .args([
                    "-C",
                    &self.path.to_string_lossy(),
                    "ls-tree",
                    "-r",
                    "--name-only",
                    &self.resolved_revision,
                    "projects/",
                ])
                .output()
                .map_err(|e| CatalogError::invalid_catalog(format!("git ls-tree failed: {e}")))?;
            if !output.status.success() {
                return Ok(Vec::new());
            }
            let mut files: Vec<String> = String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(str::trim)
                .filter(|entry| {
                    let parts: Vec<&str> = entry.split('/').collect();
                    parts.len() == 3
                        && parts[0] == "projects"
                        && !parts[1].is_empty()
                        && (parts[2] == "project.yml" || parts[2] == "project.yaml")
                })
                .map(str::to_owned)
                .collect();
            files.sort();
            Ok(files)
        } else {
            let dir = self.path.join("projects");
            if !dir.is_dir() {
                return Ok(Vec::new());
            }
            let mut slugs: Vec<String> = Vec::new();
            for entry in fs::read_dir(&dir)
                .map_err(|e| CatalogError::invalid_catalog(format!("reading projects/: {e}")))?
            {
                let entry = entry.map_err(|e| CatalogError::invalid_catalog(e.to_string()))?;
                let path = entry.path();
                if path.is_dir()
                    && let Some(slug) = path.file_name().and_then(|n| n.to_str())
                {
                    slugs.push(slug.to_owned());
                }
            }
            slugs.sort();
            let mut files = Vec::new();
            for slug in slugs {
                let subdir = dir.join(&slug);
                if subdir.join("project.yml").is_file() {
                    files.push(format!("projects/{slug}/project.yml"));
                } else if subdir.join("project.yaml").is_file() {
                    files.push(format!("projects/{slug}/project.yaml"));
                }
            }
            Ok(files)
        }
    }

    fn list_project_template_files(&self, slug: &str) -> Result<Vec<String>, CatalogError> {
        let prefix = format!("projects/{slug}/templates/");
        if self.git {
            let output = Command::new("git")
                .args([
                    "-C",
                    &self.path.to_string_lossy(),
                    "ls-tree",
                    "--name-only",
                    &self.resolved_revision,
                    &prefix,
                ])
                .output()
                .map_err(|e| CatalogError::invalid_catalog(format!("git ls-tree failed: {e}")))?;
            if !output.status.success() {
                return Ok(Vec::new());
            }
            let mut files: Vec<String> = String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(str::trim)
                .filter(|entry| entry.ends_with(".yml") || entry.ends_with(".yaml"))
                .map(str::to_owned)
                .collect();
            files.sort();
            Ok(files)
        } else {
            let dir = self.path.join("projects").join(slug).join("templates");
            if !dir.is_dir() {
                return Ok(Vec::new());
            }
            let mut files = Vec::new();
            for entry in fs::read_dir(&dir)
                .map_err(|e| CatalogError::invalid_catalog(format!("reading {prefix}: {e}")))?
            {
                let entry = entry.map_err(|e| CatalogError::invalid_catalog(e.to_string()))?;
                let path = entry.path();
                if path.is_file()
                    && let Some(name) = path.file_name().and_then(|n| n.to_str())
                    && (name.ends_with(".yml") || name.ends_with(".yaml"))
                {
                    files.push(format!("{prefix}{name}"));
                }
            }
            files.sort();
            Ok(files)
        }
    }

    fn list_rule_files(&self) -> Vec<String> {
        if self.git {
            let Ok(output) = Command::new("git")
                .args([
                    "-C",
                    &self.path.to_string_lossy(),
                    "ls-tree",
                    "--name-only",
                    &self.resolved_revision,
                    "rules/",
                ])
                .output()
            else {
                return Vec::new();
            };
            if !output.status.success() {
                return Vec::new();
            }
            let mut files: Vec<String> = String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(str::trim)
                .filter(|entry| entry.ends_with(".star"))
                .map(str::to_owned)
                .collect();
            files.sort();
            files
        } else {
            let dir = self.path.join("rules");
            if !dir.is_dir() {
                return Vec::new();
            }
            let Ok(entries) = fs::read_dir(&dir) else {
                return Vec::new();
            };
            let mut files = Vec::new();
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file()
                    && let Some(name) = path.file_name().and_then(|n| n.to_str())
                    && name.ends_with(".star")
                {
                    files.push(format!("rules/{name}"));
                }
            }
            files.sort();
            files
        }
    }

    fn catalog_file_exists(&self, relpath: &str) -> Result<bool, CatalogError> {
        if self.git {
            let output = Command::new("git")
                .args([
                    "-C",
                    &self.path.to_string_lossy(),
                    "ls-tree",
                    &self.resolved_revision,
                    "--",
                    relpath,
                ])
                .output()
                .map_err(|e| CatalogError::invalid_catalog(e.to_string()))?;
            if !output.status.success() {
                return Ok(false);
            }
            let line = String::from_utf8_lossy(&output.stdout);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return Ok(false);
            }
            let mode = trimmed.split_whitespace().next().unwrap_or("");
            if mode == "120000" {
                return Err(CatalogError::invalid_catalog(format!(
                    "Symlink not permitted in catalog include/extends: {relpath}"
                )));
            }
            Ok(true)
        } else {
            let full = self.path.join(relpath);
            if !full.exists() && fs::symlink_metadata(&full).is_err() {
                return Ok(false);
            }
            let real = match fs::canonicalize(&full) {
                Ok(r) => r,
                Err(_) => return Ok(false),
            };
            if !real.starts_with(&self.canonical_root) || real == self.canonical_root {
                return Err(CatalogError::invalid_catalog(format!(
                    "Catalog path escapes catalog root: {relpath}"
                )));
            }
            Ok(real.is_file())
        }
    }

    fn read_confined_catalog_file(&self, relpath: &str) -> Result<String, CatalogError> {
        if self.git {
            let output = Command::new("git")
                .args([
                    "-C",
                    &self.path.to_string_lossy(),
                    "ls-tree",
                    &self.resolved_revision,
                    "--",
                    relpath,
                ])
                .output()
                .map_err(|e| CatalogError::invalid_catalog(e.to_string()))?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            let trimmed = stdout.trim();
            if !output.status.success() || trimmed.is_empty() {
                return Err(CatalogError::invalid_catalog(format!(
                    "Missing required catalog file: {relpath}"
                )));
            }
            let mode = trimmed.split_whitespace().next().unwrap_or("");
            if mode == "120000" {
                return Err(CatalogError::invalid_catalog(format!(
                    "Symlink not permitted in catalog: {relpath}"
                )));
            }
            self.read_catalog_file(relpath, true)?
                .ok_or_else(|| CatalogError::invalid_catalog(format!("Missing required catalog file: {relpath}")))
        } else {
            let full = self.path.join(relpath);
            let real = fs::canonicalize(&full).map_err(|_| {
                CatalogError::invalid_catalog(format!("Missing required catalog file: {relpath}"))
            })?;
            if !real.starts_with(&self.canonical_root) || real == self.canonical_root {
                return Err(CatalogError::invalid_catalog(format!(
                    "Catalog path escapes catalog root: {relpath}"
                )));
            }
            if !real.is_file() {
                return Err(CatalogError::invalid_catalog(format!(
                    "Missing required catalog file: {relpath}"
                )));
            }
            fs::read_to_string(&real)
                .map_err(|e| CatalogError::invalid_catalog(format!("Failed reading {relpath}: {e}")))
        }
    }

    fn load_composed_yaml(
        &self,
        relpath: &str,
        stack: &mut Vec<String>,
        allow_extends: bool,
    ) -> Result<YamlValue, CatalogError> {
        let canonical_rel = clean_confined_relpath(relpath, relpath)?;
        if stack.contains(&canonical_rel) {
            let mut chain = stack.clone();
            chain.push(canonical_rel);
            return Err(CatalogError::include_cycle(format!(
                "Include cycle detected: {}",
                chain.join(" -> ")
            )));
        }
        let content = self.read_confined_catalog_file(&canonical_rel)?;
        let parsed = parse_yaml_any(&content, &canonical_rel)?;
        stack.push(canonical_rel.clone());
        let res = self.resolve_yaml_composition(parsed, &canonical_rel, stack, allow_extends);
        stack.pop();
        res
    }

    fn resolve_yaml_composition(
        &self,
        value: YamlValue,
        current_relpath: &str,
        stack: &mut Vec<String>,
        allow_extends: bool,
    ) -> Result<YamlValue, CatalogError> {
        match value {
            YamlValue::Mapping(mut map) => {
                let mut base_map: Option<Mapping> = None;

                let extends_key = YamlValue::String("extends".to_owned());
                if allow_extends && let Some(ext_val) = map.remove(&extends_key) {
                    let paths = extract_composition_paths(&ext_val, "extends", current_relpath)?;
                    let mut acc = Mapping::new();
                    for ref_path in paths {
                        let target_rel = self.resolve_relative_catalog_path(current_relpath, &ref_path)?;
                        let parent = self.load_composed_yaml(&target_rel, stack, true)?;
                        let Some(parent_map) = parent.as_mapping() else {
                            return Err(CatalogError::invalid_catalog(format!(
                                "extends target {ref_path:?} in {current_relpath} must be a YAML mapping"
                            )));
                        };
                        acc = deep_merge_mappings(acc, parent_map.clone());
                    }
                    base_map = Some(acc);
                }

                let include_key = YamlValue::String("$include".to_owned());
                if let Some(inc_val) = map.remove(&include_key) {
                    let paths = extract_composition_paths(&inc_val, "$include", current_relpath)?;
                    let has_siblings = !map.is_empty() || base_map.is_some();
                    if paths.len() == 1 && !has_siblings {
                        let target_rel = self.resolve_relative_catalog_path(current_relpath, &paths[0])?;
                        return self.load_composed_yaml(&target_rel, stack, false);
                    }
                    let mut inc_acc = Mapping::new();
                    for ref_path in paths {
                        let target_rel = self.resolve_relative_catalog_path(current_relpath, &ref_path)?;
                        let included = self.load_composed_yaml(&target_rel, stack, false)?;
                        let Some(inc_map) = included.as_mapping() else {
                            return Err(CatalogError::invalid_catalog(format!(
                                "$include target {ref_path:?} in {current_relpath} must be a YAML mapping when merged with sibling keys"
                            )));
                        };
                        inc_acc = deep_merge_mappings(inc_acc, inc_map.clone());
                    }
                    base_map = Some(match base_map {
                        Some(existing) => deep_merge_mappings(existing, inc_acc),
                        None => inc_acc,
                    });
                }

                let mut resolved_map = Mapping::new();
                for (k, v) in map {
                    let rv = self.resolve_yaml_composition(v, current_relpath, stack, false)?;
                    resolved_map.insert(k, rv);
                }

                let final_map = match base_map {
                    Some(base) => deep_merge_mappings(base, resolved_map),
                    None => resolved_map,
                };
                Ok(YamlValue::Mapping(final_map))
            }
            YamlValue::Sequence(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.resolve_yaml_composition(item, current_relpath, stack, false)?);
                }
                Ok(YamlValue::Sequence(out))
            }
            other => Ok(other),
        }
    }

    fn resolve_relative_catalog_path(
        &self,
        current_relpath: &str,
        raw_ref: &str,
    ) -> Result<String, CatalogError> {
        if raw_ref.contains('\0') || raw_ref.starts_with('/') || raw_ref.starts_with('\\') {
            return Err(CatalogError::invalid_catalog(format!(
                "Include/extends path must be relative inside catalog root: {raw_ref:?}"
            )));
        }

        let current_dir = Path::new(current_relpath)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or("");
        let candidate = if current_dir.is_empty() || current_dir == "." {
            raw_ref.to_owned()
        } else {
            format!("{current_dir}/{raw_ref}")
        };
        let cleaned = clean_confined_relpath(&candidate, raw_ref)?;
        if self.catalog_file_exists(&cleaned)? {
            return Ok(cleaned);
        }

        if !raw_ref.starts_with('.') {
            let from_root = clean_confined_relpath(raw_ref, raw_ref)?;
            if self.catalog_file_exists(&from_root)? {
                return Ok(from_root);
            }
        }

        Err(CatalogError::invalid_catalog(format!(
            "Included catalog file not found: {raw_ref:?}"
        )))
    }
}

pub fn clean_confined_relpath(relpath: &str, raw_ref: &str) -> Result<String, CatalogError> {
    if relpath.contains('\0') || relpath.starts_with('/') || relpath.starts_with('\\') {
        return Err(CatalogError::invalid_catalog(format!(
            "Catalog path escapes catalog root: {raw_ref:?}"
        )));
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in Path::new(relpath).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(s) => {
                parts.push(s.to_string_lossy().into_owned());
            }
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(CatalogError::invalid_catalog(format!(
                        "Catalog path escapes catalog root: {raw_ref:?}"
                    )));
                }
            }
            _ => {
                return Err(CatalogError::invalid_catalog(format!(
                    "Catalog path escapes catalog root: {raw_ref:?}"
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(CatalogError::invalid_catalog(format!(
            "Catalog path escapes catalog root: {raw_ref:?}"
        )));
    }
    Ok(parts.join("/"))
}

fn extract_composition_paths(
    raw: &YamlValue,
    directive: &str,
    source: &str,
) -> Result<Vec<String>, CatalogError> {
    match raw {
        YamlValue::String(s) if !s.trim().is_empty() => Ok(vec![s.trim().to_owned()]),
        YamlValue::Sequence(seq) if !seq.is_empty() => {
            let mut out = Vec::with_capacity(seq.len());
            for item in seq {
                let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    return Err(CatalogError::invalid_catalog(format!(
                        "{directive} in {source} must be a relative path string or non-empty array of paths"
                    )));
                };
                out.push(s.to_owned());
            }
            Ok(out)
        }
        _ => Err(CatalogError::invalid_catalog(format!(
            "{directive} in {source} must be a relative path string or non-empty array of paths"
        ))),
    }
}

pub fn deep_merge_mappings(mut base: Mapping, overlay: Mapping) -> Mapping {
    for (k, v) in overlay {
        match (base.get(&k).cloned(), v) {
            (Some(YamlValue::Mapping(b_sub)), YamlValue::Mapping(o_sub)) => {
                base.insert(k, YamlValue::Mapping(deep_merge_mappings(b_sub, o_sub)));
            }
            (_, val) => {
                base.insert(k, val);
            }
        }
    }
    base
}

fn parse_yaml_any(content: &str, source: &str) -> Result<YamlValue, CatalogError> {
    serde_yaml_ng::from_str::<YamlValue>(content)
        .map_err(|e| CatalogError::invalid_catalog(format!("Invalid YAML in {source}: {e}")))
}

fn parse_yaml_object(content: &str, source: &str) -> Result<JsonMap<String, JsonValue>, CatalogError> {
    let val = parse_yaml_any(content, source)?;
    let json = serde_json::to_value(val)
        .map_err(|e| CatalogError::invalid_catalog(format!("Invalid YAML in {source}: {e}")))?;
    match json {
        JsonValue::Object(map) => Ok(map),
        _ => Err(CatalogError::invalid_catalog(format!(
            "{source} must parse as a YAML mapping"
        ))),
    }
}

pub fn load_catalog(
    path: &str,
    revision: &str,
    options: LoadOptions,
) -> Result<CatalogSnapshot, CatalogError> {
    let path_obj = Path::new(path);
    if !path_obj.is_dir() {
        return Err(CatalogError::invalid_catalog(format!(
            "Catalog path does not exist: {path}"
        )));
    }
    if revision.trim().is_empty() || !valid_revision_string(revision) {
        return Err(CatalogError::unknown_revision(format!(
            "Invalid catalog revision: {revision:?}"
        )));
    }

    let canonical_root = fs::canonicalize(path_obj)
        .map_err(|e| CatalogError::invalid_catalog(format!("Catalog path error: {e}")))?;
    let git = is_git_repo(path_obj);
    let resolved_revision = if git {
        git_resolve_commit(path_obj, revision)?
    } else {
        revision.to_owned()
    };

    let loader = Loader {
        path: path_obj.to_path_buf(),
        canonical_root,
        git,
        resolved_revision: resolved_revision.clone(),
        options,
    };

    // 1. Optional routes.yml
    let routes = match loader.read_catalog_file("routes.yml", false)? {
        None => BTreeMap::new(),
        Some(content) => {
            let obj = parse_yaml_object(&content, "routes.yml")?;
            let mut out = BTreeMap::new();
            for (k, v) in obj {
                if !v.is_object() {
                    return Err(CatalogError::invalid_catalog(
                        "Invalid route entry in routes.yml",
                    ));
                }
                out.insert(k, v);
            }
            out
        }
    };

    // 2. Optional models.yml
    let models = match loader.read_catalog_file("models.yml", false)? {
        None => Vec::new(),
        Some(content) => {
            let obj = parse_yaml_object(&content, "models.yml")?;
            let Some(JsonValue::Array(list)) = obj.get("models") else {
                return Err(CatalogError::invalid_catalog(
                    "models.yml must define a models array",
                ));
            };
            for entry in list {
                let valid = entry
                    .as_object()
                    .and_then(|m| m.get("id"))
                    .and_then(JsonValue::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                if !valid {
                    return Err(CatalogError::invalid_catalog(
                        "Invalid model entry in models.yml",
                    ));
                }
            }
            list.clone()
        }
    };

    // 3. Optional rules/*.star
    let mut rules = Vec::new();
    for relpath in loader.list_rule_files() {
        let source = loader.read_confined_catalog_file(&relpath)?;
        let name = Path::new(&relpath)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("rule")
            .to_owned();
        rules.push(SerializableRule { name, source });
    }

    // 4. Templates
    let template_files = loader.list_template_files()?;
    let mut templates = BTreeMap::new();
    let mut raw_templates = BTreeMap::new();
    let mut template_sources = BTreeMap::new();
    for relpath in template_files {
        let mut stack = Vec::new();
        let composed = loader.load_composed_yaml(&relpath, &mut stack, true)?;
        let json_val = serde_json::to_value(composed).map_err(|e| {
            CatalogError::invalid_catalog(format!("Invalid YAML in {relpath}: {e}"))
        })?;
        let Some(data) = json_val.as_object() else {
            return Err(CatalogError::invalid_catalog(format!(
                "{relpath} must parse as a YAML mapping"
            )));
        };
        let tpl = build_template(data, &relpath, loader.options.validate_scripts)?;
        if templates.contains_key(&tpl.name) {
            return Err(CatalogError::invalid_catalog(format!(
                "Duplicate template name: {}",
                tpl.name
            )));
        }
        raw_templates.insert(tpl.name.clone(), json_val);
        template_sources.insert(
            tpl.name.clone(),
            TemplateSource {
                path: relpath,
                inline: false,
            },
        );
        templates.insert(tpl.name.clone(), tpl);
    }

    // 5. Projects (repo_rules.yml + projects/<slug>/ + legacy projects.yml)
    let mut project_slugs = BTreeMap::new();
    let (projects, project_rules) = load_projects(
        &loader,
        &mut templates,
        &mut raw_templates,
        &mut template_sources,
        &mut project_slugs,
    )?;

    if templates.is_empty() {
        return Err(CatalogError::invalid_catalog(
            "Catalog must define at least one template",
        ));
    }

    let snapshot = CatalogSnapshot {
        path: path.to_owned(),
        revision: revision.to_owned(),
        resolved_revision,
        git,
        projects,
        project_rules,
        templates,
        routes,
        models,
        rules,
        raw_templates,
        project_slugs,
        template_sources,
    };

    validate_snapshot(&snapshot, loader.options.enforce_starlark_rules)?;
    Ok(snapshot)
}

fn is_blank(val: Option<&JsonValue>) -> bool {
    match val {
        Some(JsonValue::String(s)) => s.trim().is_empty(),
        _ => true,
    }
}

fn opt_str<'a>(map: &'a JsonMap<String, JsonValue>, key: &str) -> Option<&'a str> {
    map.get(key)
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
}

fn build_template(
    data: &JsonMap<String, JsonValue>,
    source: &str,
    validate_scripts: bool,
) -> Result<Template, CatalogError> {
    let Some(name) = opt_str(data, "name") else {
        return Err(CatalogError::invalid_catalog(format!(
            "Template in {source} missing required name"
        )));
    };

    let scope = match data.get("scope") {
        None | Some(JsonValue::Null) => "reusable",
        Some(JsonValue::String(s)) => s.as_str(),
        Some(other) => {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {name} has invalid scope: {other}"
            )));
        }
    };
    if !ALLOWED_SCOPES.contains(&scope) {
        return Err(CatalogError::invalid_catalog(format!(
            "Template {name} has invalid scope: {scope}"
        )));
    }

    let empty_obj = JsonMap::new();
    let inference: &JsonMap<String, JsonValue> = match data.get("inference") {
        Some(JsonValue::Object(m)) => m,
        Some(JsonValue::Null) | None => data
            .get("grants")
            .and_then(JsonValue::as_object)
            .and_then(|g| g.get("inference"))
            .and_then(JsonValue::as_object)
            .unwrap_or(&empty_obj),
        Some(_) => {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {name} inference must be a mapping"
            )));
        }
    };

    let harnesses: Vec<String> = match data.get("harnesses") {
        None | Some(JsonValue::Null) => Vec::new(),
        Some(JsonValue::Array(arr)) if !arr.is_empty() => {
            let mut out = Vec::new();
            let mut seen = HashSet::new();
            let mut invalid = Vec::new();
            for item in arr {
                let Some(s) = item.as_str().filter(|s| !s.trim().is_empty()) else {
                    return Err(CatalogError::invalid_catalog(format!(
                        "Template {name} harnesses must be a non-empty array of harness names"
                    )));
                };
                if !SUPPORTED_HARNESSES.contains(&s) {
                    invalid.push(s);
                } else if seen.insert(s.to_owned()) {
                    out.push(s.to_owned());
                }
            }
            if !invalid.is_empty() {
                return Err(CatalogError::invalid_catalog(format!(
                    "Template {name} has unsupported harnesses: {}",
                    invalid.join(", ")
                )));
            }
            out
        }
        _ => {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {name} harnesses must be a non-empty array of harness names"
            )));
        }
    };

    if let Some(h) = opt_str(data, "harness")
        && !SUPPORTED_HARNESSES.contains(&h)
    {
        return Err(CatalogError::invalid_catalog(format!(
            "Template {name} has unsupported harness: {h}"
        )));
    }
    let default_harness = opt_str(data, "harness")
        .map(str::to_owned)
        .or_else(|| harnesses.first().cloned());

    let (inf_default_model, inf_default_thinking) = match inference.get("default") {
        None | Some(JsonValue::Null) => (None, None),
        Some(JsonValue::String(s)) => (Some(s.as_str()), None),
        Some(JsonValue::Object(m)) => (
            m.get("model").and_then(JsonValue::as_str),
            m.get("thinking")
                .or_else(|| m.get("thinking_level"))
                .and_then(JsonValue::as_str),
        ),
        Some(_) => {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {name} inference.default must be a mapping or model string"
            )));
        }
    };

    let default_model = inf_default_model
        .filter(|s| !s.trim().is_empty())
        .or_else(|| opt_str(data, "default_model"))
        .or_else(|| opt_str(data, "model"))
        .ok_or_else(|| {
            CatalogError::invalid_catalog(format!(
                "Template {name} missing required model/default_model"
            ))
        })?
        .to_owned();

    let raw_models = if inference.contains_key("models") {
        inference.get("models")
    } else if data.contains_key("model_set") {
        data.get("model_set")
    } else {
        data.get("models")
    };
    let model_set: Vec<String> = match raw_models {
        None | Some(JsonValue::Null) => vec![default_model.clone()],
        Some(JsonValue::Array(arr)) if !arr.is_empty() => {
            let mut out = Vec::new();
            let mut seen = HashSet::new();
            for item in arr {
                let Some(s) = item.as_str().filter(|s| !s.trim().is_empty()) else {
                    return Err(CatalogError::invalid_catalog(format!(
                        "Template {name} model_set must be a non-empty array of model IDs"
                    )));
                };
                if seen.insert(s.to_owned()) {
                    out.push(s.to_owned());
                }
            }
            out
        }
        _ => {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {name} model_set must be a non-empty array of model IDs"
            )));
        }
    };

    if !model_set
        .iter()
        .any(|p| p == &default_model || fnmatch(p, &default_model))
    {
        return Err(CatalogError::invalid_catalog(format!(
            "Template {name} default model {default_model} is not in its model set"
        )));
    }

    let raw_thinking = inf_default_thinking
        .map(|s| JsonValue::String(s.to_owned()))
        .or_else(|| data.get("default_thinking_level").cloned())
        .or_else(|| data.get("thinking_level").cloned());
    let default_thinking_level = match raw_thinking {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s),
        _ => {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {name} default_thinking_level must be a non-blank string"
            )));
        }
    };

    let raw_routes = if inference.contains_key("routes") {
        inference.get("routes")
    } else {
        data.get("model_routes")
    };
    let allowed_routes: Vec<String> = match raw_routes {
        None | Some(JsonValue::Null) => Vec::new(),
        Some(JsonValue::Array(arr)) if !arr.is_empty() => {
            let mut out = Vec::new();
            let mut seen = HashSet::new();
            for item in arr {
                let Some(s) = item.as_str().filter(|s| !s.trim().is_empty()) else {
                    return Err(CatalogError::invalid_catalog(format!(
                        "Template {name} inference.routes must be a non-empty array of route names"
                    )));
                };
                if seen.insert(s.to_owned()) {
                    out.push(s.to_owned());
                }
            }
            out
        }
        _ => {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {name} inference.routes must be a non-empty array of route names"
            )));
        }
    };

    let model_route = opt_str(data, "model_route")
        .map(str::to_owned)
        .or_else(|| allowed_routes.first().cloned());

    let singular_project = if scope == "project-pinned" || data.get("compartment").is_none_or(JsonValue::is_null) {
        data.get("project")
    } else {
        None
    };
    let allowed_projects = normalize_string_list(
        data.get("allowed_projects"),
        singular_project,
        "allowed_projects",
        name,
    )?;
    let allowed_compartments = normalize_string_list(
        data.get("allowed_compartments"),
        data.get("compartment"),
        "allowed_compartments",
        name,
    )?;

    if scope == "project-pinned" && allowed_projects.is_empty() {
        return Err(CatalogError::invalid_catalog(format!(
            "Project-pinned template {name} must declare project or allowed_projects"
        )));
    }
    if scope == "compartment-pinned" && allowed_compartments.is_empty() {
        return Err(CatalogError::invalid_catalog(format!(
            "Compartment-pinned template {name} must declare compartment or allowed_compartments"
        )));
    }

    let inference_policy = opt_str(inference, "policy")
        .or_else(|| opt_str(data, "inference_policy"))
        .unwrap_or("unrestricted")
        .to_owned();

    let grants = validate_template_grants(data.get("grants"), name)?;
    let (token_budget, spend_budget_usd_micros, request_limit) =
        parse_template_budgets(data, inference, name)?;
    let lifecycle = validate_template_lifecycle(data.get("lifecycle"), name)?;
    let skills = data
        .get("skills")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();
    let agents_md = opt_str(data, "agents_md").map(|s| s.trim().to_owned());

    let description = data.get("description").and_then(|v| match v {
        JsonValue::Null => None,
        JsonValue::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    });
    let setup_script = validate_optional_script(
        data.get("setup"),
        "setup",
        &format!("template {name}"),
        validate_scripts,
    )?;

    Ok(Template {
        name: name.to_owned(),
        scope: scope.to_owned(),
        description,
        inference_policy,
        harness: default_harness,
        harnesses,
        default_model,
        default_thinking_level,
        model_set,
        model_route,
        allowed_routes,
        allowed_projects,
        allowed_compartments,
        grants,
        token_budget,
        spend_budget_usd_micros,
        request_limit,
        skills,
        agents_md,
        lifecycle,
        setup_script,
    })
}

type TemplateBudgets = (Option<i64>, Option<i64>, Option<i64>);

fn parse_template_budgets(
    data: &JsonMap<String, JsonValue>,
    inference: &JsonMap<String, JsonValue>,
    template_name: &str,
) -> Result<TemplateBudgets, CatalogError> {
    let empty_obj = JsonMap::new();
    let raw_budgets = match inference.get("budgets").or_else(|| data.get("budgets")) {
        None | Some(JsonValue::Null) => &empty_obj,
        Some(JsonValue::Object(m)) => m,
        Some(_) => {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {template_name} budgets must be a mapping"
            )));
        }
    };

    let raw_tokens = raw_budgets
        .get("max_tokens")
        .or_else(|| raw_budgets.get("token_budget"))
        .or_else(|| inference.get("max_tokens"))
        .or_else(|| inference.get("token_budget"));
    let token_budget = match raw_tokens {
        None | Some(JsonValue::Null) => None,
        Some(v) => match v.as_i64() {
            Some(n) if (1..=1_000_000_000).contains(&n) => Some(n),
            _ => {
                return Err(CatalogError::invalid_catalog(format!(
                    "Template {template_name} token budget must be a positive integer"
                )));
            }
        },
    };

    let raw_micros = raw_budgets
        .get("max_cost_usd_micros")
        .or_else(|| raw_budgets.get("spend_budget_usd_micros"))
        .or_else(|| inference.get("max_cost_usd_micros"));
    let raw_usd = raw_budgets
        .get("max_cost_usd")
        .or_else(|| raw_budgets.get("max_spend_usd"))
        .or_else(|| raw_budgets.get("spend_budget_usd"))
        .or_else(|| inference.get("max_cost_usd"));

    let spend_budget = match raw_micros {
        Some(v) if !v.is_null() => match v.as_i64() {
            Some(n) if (1..=10_000_000_000).contains(&n) => Some(n),
            _ => {
                return Err(CatalogError::invalid_catalog(format!(
                    "Template {template_name} spend budget micros must be a positive integer"
                )));
            }
        },
        _ => match raw_usd {
            Some(v) if !v.is_null() => {
                let s = match v {
                    JsonValue::Number(n) => n.to_string(),
                    JsonValue::String(s) => s.trim().to_owned(),
                    _ => {
                        return Err(CatalogError::invalid_catalog(format!(
                            "Template {template_name} spend budget USD must be a positive number"
                        )));
                    }
                };
                let micros = parse_usd_to_micros(&s).ok_or_else(|| {
                    CatalogError::invalid_catalog(format!(
                        "Template {template_name} spend budget USD must be a positive number"
                    ))
                })?;
                if !(1..=10_000_000_000).contains(&micros) {
                    return Err(CatalogError::invalid_catalog(format!(
                        "Template {template_name} spend budget USD must be > 0"
                    )));
                }
                Some(micros)
            }
            _ => None,
        },
    };

    let raw_requests = raw_budgets
        .get("max_requests")
        .or_else(|| raw_budgets.get("request_limit"))
        .or_else(|| inference.get("max_requests"))
        .or_else(|| inference.get("request_limit"));
    let request_limit = match raw_requests {
        None | Some(JsonValue::Null) => None,
        Some(v) => match v.as_i64() {
            Some(n) if (1..=1_000_000).contains(&n) => Some(n),
            _ => {
                return Err(CatalogError::invalid_catalog(format!(
                    "Template {template_name} request limit must be a positive integer"
                )));
            }
        },
    };

    Ok((token_budget, spend_budget, request_limit))
}

fn parse_usd_to_micros(s: &str) -> Option<i64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (int_part, frac_part) = match trimmed.split_once('.') {
        Some((i, f)) => {
            if i.is_empty()
                || f.is_empty()
                || !i.bytes().all(|b| b.is_ascii_digit())
                || !f.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            (i, f)
        }
        None => {
            if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (trimmed, "")
        }
    };
    let int_val: i128 = int_part.parse().ok()?;
    let mut micros: i128 = int_val.checked_mul(1_000_000)?;
    let frac_bytes = frac_part.as_bytes();
    let mut frac_val: i128 = 0;
    for i in 0..6 {
        let digit = if i < frac_bytes.len() {
            (frac_bytes[i] - b'0') as i128
        } else {
            0
        };
        frac_val = frac_val * 10 + digit;
    }
    if frac_bytes.len() > 6 && frac_bytes[6] >= b'5' {
        frac_val += 1;
    }
    micros = micros.checked_add(frac_val)?;
    i64::try_from(micros).ok()
}

fn validate_template_lifecycle(
    raw: Option<&JsonValue>,
    template_name: &str,
) -> Result<JsonValue, CatalogError> {
    let Some(raw) = raw else {
        return Ok(json!({}));
    };
    if raw.is_null() {
        return Ok(json!({}));
    }
    let Some(map) = raw.as_object() else {
        return Err(CatalogError::invalid_catalog(format!(
            "Template {template_name} lifecycle must be a mapping"
        )));
    };

    const ALLOWED_KEYS: &[&str] = &[
        "sandbox_idle_suspend_seconds",
        "harness_idle_suspend_seconds",
        "archive_after_seconds",
        "disk_high_water_percent",
        "archived_reinvocation",
        "archived_session_reinvocation_policy",
    ];
    let unknown: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|k| !ALLOWED_KEYS.contains(k))
        .collect();
    if !unknown.is_empty() {
        return Err(CatalogError::invalid_catalog(format!(
            "Template {template_name} lifecycle has unknown keys: {}",
            unknown.join(", ")
        )));
    }

    let mut normalized = JsonMap::new();
    for key in [
        "sandbox_idle_suspend_seconds",
        "harness_idle_suspend_seconds",
        "archive_after_seconds",
    ] {
        if let Some(val) = map.get(key)
            && !val.is_null()
        {
            match val.as_i64() {
                Some(n) if n > 0 => {
                    normalized.insert(key.to_owned(), JsonValue::from(n));
                }
                _ => {
                    return Err(CatalogError::invalid_catalog(format!(
                        "Template {template_name} lifecycle.{key} must be a positive integer"
                    )));
                }
            }
        }
    }

    if let Some(val) = map.get("disk_high_water_percent")
        && !val.is_null()
    {
        match val.as_i64() {
            Some(n) if (1..=100).contains(&n) => {
                normalized.insert("disk_high_water_percent".to_owned(), JsonValue::from(n));
            }
            _ => {
                return Err(CatalogError::invalid_catalog(format!(
                    "Template {template_name} lifecycle.disk_high_water_percent must be an integer between 1 and 100"
                )));
            }
        }
    }

    let raw_policy = map
        .get("archived_session_reinvocation_policy")
        .or_else(|| map.get("archived_reinvocation"));
    if let Some(val) = raw_policy
        && !val.is_null()
    {
        let policy = match val {
            JsonValue::String(s) => s.trim().to_ascii_lowercase(),
            other => other.to_string().trim().to_ascii_lowercase(),
        };
        if policy != "refuse" && policy != "resume" {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {template_name} lifecycle.archived_reinvocation must be 'refuse' or 'resume'"
            )));
        }
        normalized.insert(
            "archived_session_reinvocation_policy".to_owned(),
            JsonValue::String(policy),
        );
    }

    Ok(JsonValue::Object(normalized))
}

fn validate_template_grants(
    raw: Option<&JsonValue>,
    template_name: &str,
) -> Result<JsonValue, CatalogError> {
    match raw {
        None | Some(JsonValue::Null) => Ok(json!({
            "sandbox": { "granted": { "network": default_policy() } }
        })),
        Some(JsonValue::Array(arr)) => Ok(json!({
            "legacy": arr,
            "sandbox": { "granted": { "network": default_policy() } }
        })),
        Some(JsonValue::Object(raw_map)) => {
            let mut grants = raw_map.clone();

            if let Some(env_val) = grants.get("env")
                && !env_val.is_null()
            {
                let Some(env_map) = env_val.as_object() else {
                    return Err(CatalogError::invalid_catalog(format!(
                        "Template {template_name} grants.env must be a mapping"
                    )));
                };
                for (var_name, entry) in env_map {
                    let Some(entry_map) = entry.as_object() else {
                        return Err(CatalogError::invalid_catalog(format!(
                            "Template {template_name} grants.env.{var_name} must be a mapping"
                        )));
                    };
                    if entry_map.contains_key("requestable") {
                        return Err(CatalogError::invalid_catalog(format!(
                            "Template {template_name} grants.env.{var_name} cannot declare requestable"
                        )));
                    }
                }
            }

            if let Some(mcp_val) = grants.get("mcp")
                && !mcp_val.is_null()
            {
                let Some(mcp_map) = mcp_val.as_object() else {
                    return Err(CatalogError::invalid_catalog(format!(
                        "Template {template_name} grants.mcp must be a mapping"
                    )));
                };
                for (toolkit, entry) in mcp_map {
                    if !entry.is_object() {
                        return Err(CatalogError::invalid_catalog(format!(
                            "Template {template_name} grants.mcp.{toolkit} must be a mapping"
                        )));
                    }
                }
            }

            if let Some(prop) = grants.get("propose_catalog_change")
                && !prop.is_boolean()
            {
                return Err(CatalogError::invalid_catalog(format!(
                    "Template {template_name} grants.propose_catalog_change must be a boolean"
                )));
            }

            if let Some(share) = grants.get("share_transcript")
                && !share.is_boolean()
            {
                return Err(CatalogError::invalid_catalog(format!(
                    "Template {template_name} grants.share_transcript must be a boolean"
                )));
            }

            for section in ["catalog", "dispatcher"] {
                if let Some(sec_val) = grants.get(section)
                    && !sec_val.is_null()
                {
                    let Some(sec_map) = sec_val.as_object() else {
                        return Err(CatalogError::invalid_catalog(format!(
                            "Template {template_name} grants.{section} must be a mapping"
                        )));
                    };
                    if let Some(granted_val) = sec_map.get("granted")
                        && !granted_val.is_null()
                    {
                        let valid = granted_val.as_array().is_some_and(|arr| {
                            arr.iter()
                                .all(|item| item.as_str().is_some_and(|s| !s.trim().is_empty()))
                        });
                        if !valid {
                            return Err(CatalogError::invalid_catalog(format!(
                                "Template {template_name} grants.{section}.granted must be an array of non-empty strings"
                            )));
                        }
                    }
                }
            }

            let sandbox = validate_sandbox_grants(grants.get("sandbox"), template_name)?;
            grants.insert("sandbox".to_owned(), sandbox);
            Ok(JsonValue::Object(grants))
        }
        Some(_) => Err(CatalogError::invalid_catalog(format!(
            "Template {template_name} grants must be a mapping"
        ))),
    }
}

fn validate_sandbox_grants(
    raw: Option<&JsonValue>,
    template_name: &str,
) -> Result<JsonValue, CatalogError> {
    let Some(raw) = raw else {
        return Ok(json!({ "granted": { "network": default_policy() } }));
    };
    if raw.is_null() {
        return Ok(json!({ "granted": { "network": default_policy() } }));
    }
    let Some(raw_map) = raw.as_object() else {
        return Err(CatalogError::invalid_catalog(format!(
            "Template {template_name} grants.sandbox must be a mapping"
        )));
    };
    let mut sandbox = raw_map.clone();

    match sandbox.get("granted").cloned() {
        None | Some(JsonValue::Null) => {
            sandbox.insert(
                "granted".to_owned(),
                json!({ "network": default_policy() }),
            );
        }
        Some(JsonValue::Object(mut granted)) => {
            let net = parse_network_policy(granted.get("network")).map_err(|msg| {
                CatalogError::invalid_catalog(format!(
                    "Template {template_name} grants.sandbox.granted.network is invalid: {msg}"
                ))
            })?;
            granted.insert("network".to_owned(), net);
            sandbox.insert("granted".to_owned(), JsonValue::Object(granted));
        }
        Some(_) => {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {template_name} grants.sandbox.granted must be a mapping"
            )));
        }
    }

    if let Some(req_val) = sandbox.get("requestable").cloned()
        && !req_val.is_null()
    {
        let Some(mut req_map) = req_val.as_object().cloned() else {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {template_name} grants.sandbox.requestable must be a mapping"
            )));
        };
        if req_map.contains_key("network") {
            let net = parse_network_policy(req_map.get("network")).map_err(|msg| {
                CatalogError::invalid_catalog(format!(
                    "Template {template_name} grants.sandbox.requestable.network is invalid: {msg}"
                ))
            })?;
            req_map.insert("network".to_owned(), net);
        }
        sandbox.insert("requestable".to_owned(), JsonValue::Object(req_map));
    }

    Ok(JsonValue::Object(sandbox))
}

fn load_projects(
    loader: &Loader,
    templates: &mut BTreeMap<String, Template>,
    raw_templates: &mut BTreeMap<String, JsonValue>,
    template_sources: &mut BTreeMap<String, TemplateSource>,
    project_slugs: &mut BTreeMap<String, String>,
) -> Result<(BTreeMap<String, DeclaredProject>, Vec<ProjectRule>), CatalogError> {
    let mut projects = BTreeMap::new();
    let mut rules = Vec::new();
    let mut global_default: Option<String> = None;

    // 1. Optional repo_rules.yml or repo_rules.yaml
    let (rr_source, repo_rules_content) = match loader.read_catalog_file("repo_rules.yml", false)? {
        Some(c) => (Some("repo_rules.yml"), Some(c)),
        None => match loader.read_catalog_file("repo_rules.yaml", false)? {
            Some(c) => (Some("repo_rules.yaml"), Some(c)),
            None => (None, None),
        },
    };
    if let (Some(src), Some(content)) = (rr_source, repo_rules_content.as_deref()) {
        let rr_data = parse_yaml_object(content, src)?;
        if let Some(gd) = opt_str(&rr_data, "default_template") {
            global_default = Some(gd.to_owned());
        }
        let raw_rules = rr_data
            .get("rules")
            .or_else(|| rr_data.get("project_rules"));
        rules.extend(parse_project_rules(raw_rules, global_default.as_deref(), src)?);
    }

    // 2. Folder-based projects/<slug>/project.{yml,yaml}
    let project_files = loader.list_project_files()?;
    for relpath in &project_files {
        let slug = relpath.split('/').nth(1).unwrap_or("").to_owned();
        let mut stack = Vec::new();
        let composed = loader.load_composed_yaml(relpath, &mut stack, false)?;
        let json_val = serde_json::to_value(composed)
            .map_err(|e| CatalogError::invalid_catalog(format!("Invalid YAML in {relpath}: {e}")))?;
        let Some(map) = json_val.as_object() else {
            return Err(CatalogError::invalid_catalog(format!(
                "{relpath} must parse as a YAML mapping"
            )));
        };

        let name = opt_str(map, "name").unwrap_or(&slug).to_owned();
        let Some(compartment) = opt_str(map, "compartment") else {
            return Err(CatalogError::invalid_catalog(format!(
                "Declared project {name} missing compartment"
            )));
        };
        if projects.contains_key(&name) {
            return Err(CatalogError::invalid_catalog(format!(
                "Duplicate declared project: {name}"
            )));
        }

        let repos = parse_project_repositories(map.get("repositories"), &name)?;

        let mut inline_tpl_name: Option<String> = None;
        let mut inline_tpl_policy: Option<String> = None;
        if let Some(raw_tpl) = map.get("template")
            && !raw_tpl.is_null()
        {
            let Some(raw_tpl_obj) = raw_tpl.as_object() else {
                return Err(CatalogError::invalid_catalog(format!(
                    "{relpath} template must be a YAML mapping"
                )));
            };
            let mut tpl_data = raw_tpl_obj.clone();
            if opt_str(&tpl_data, "name").is_none() {
                tpl_data.insert("name".to_owned(), JsonValue::String(slug.clone()));
            }
            if opt_str(&tpl_data, "scope").is_none() {
                tpl_data.insert(
                    "scope".to_owned(),
                    JsonValue::String("project-pinned".to_owned()),
                );
            }
            let has_allowed_projects = tpl_data
                .get("allowed_projects")
                .and_then(JsonValue::as_array)
                .is_some_and(|a| !a.is_empty());
            if opt_str(&tpl_data, "project").is_none() && !has_allowed_projects {
                tpl_data.insert("project".to_owned(), JsonValue::String(name.clone()));
            }
            let has_allowed_compartments = tpl_data
                .get("allowed_compartments")
                .and_then(JsonValue::as_array)
                .is_some_and(|a| !a.is_empty());
            if opt_str(&tpl_data, "compartment").is_none() && !has_allowed_compartments {
                tpl_data.insert(
                    "compartment".to_owned(),
                    JsonValue::String(compartment.to_owned()),
                );
            }
            if !tpl_data.contains_key("repositories") && !repos.is_empty() {
                tpl_data.insert("repositories".to_owned(), json!(repos));
            }

            if let Some(ext_json) = tpl_data.remove("extends") {
                let ext_yaml: YamlValue = serde_json::from_value(ext_json).map_err(|e| {
                    CatalogError::invalid_catalog(format!("Invalid extends in {relpath}: {e}"))
                })?;
                let ext_paths = extract_composition_paths(&ext_yaml, "extends", relpath)?;
                let mut base_map: Option<Mapping> = None;
                for ext_path in ext_paths {
                    let target = loader.resolve_relative_catalog_path(relpath, &ext_path)?;
                    let mut ext_stack = vec![relpath.clone()];
                    let loaded = loader.load_composed_yaml(&target, &mut ext_stack, true)?;
                    let Some(loaded_map) = loaded.as_mapping() else {
                        return Err(CatalogError::invalid_catalog(format!(
                            "extends target {ext_path} in {relpath} must be a YAML mapping"
                        )));
                    };
                    base_map = Some(match base_map {
                        Some(b) => deep_merge_mappings(b, loaded_map.clone()),
                        None => loaded_map.clone(),
                    });
                }
                if let Some(base) = base_map {
                    let overlay_yaml: YamlValue =
                        serde_json::from_value(JsonValue::Object(tpl_data)).map_err(|e| {
                            CatalogError::invalid_catalog(format!("Invalid template in {relpath}: {e}"))
                        })?;
                    let merged = deep_merge_mappings(
                        base,
                        overlay_yaml.as_mapping().cloned().unwrap_or_default(),
                    );
                    let merged_json = serde_json::to_value(YamlValue::Mapping(merged)).map_err(|e| {
                        CatalogError::invalid_catalog(format!("Invalid template in {relpath}: {e}"))
                    })?;
                    tpl_data = merged_json.as_object().cloned().unwrap_or_default();
                }
            }

            let tpl = build_template(&tpl_data, relpath, loader.options.validate_scripts)?;
            if templates.contains_key(&tpl.name) {
                return Err(CatalogError::invalid_catalog(format!(
                    "Duplicate template name: {}",
                    tpl.name
                )));
            }
            inline_tpl_name = Some(tpl.name.clone());
            inline_tpl_policy = Some(tpl.inference_policy.clone());
            raw_templates.insert(tpl.name.clone(), JsonValue::Object(tpl_data));
            template_sources.insert(
                tpl.name.clone(),
                TemplateSource {
                    path: relpath.clone(),
                    inline: true,
                },
            );
            templates.insert(tpl.name.clone(), tpl);
        }

        for tpl_relpath in loader.list_project_template_files(&slug)? {
            let mut t_stack = Vec::new();
            let composed_t = loader.load_composed_yaml(&tpl_relpath, &mut t_stack, true)?;
            let t_json = serde_json::to_value(composed_t).map_err(|e| {
                CatalogError::invalid_catalog(format!("Invalid YAML in {tpl_relpath}: {e}"))
            })?;
            let Some(mut t_data) = t_json.as_object().cloned() else {
                return Err(CatalogError::invalid_catalog(format!(
                    "{tpl_relpath} must parse as a YAML mapping"
                )));
            };
            if opt_str(&t_data, "scope").is_none() {
                t_data.insert(
                    "scope".to_owned(),
                    JsonValue::String("project-pinned".to_owned()),
                );
            }
            let has_allowed_projects = t_data
                .get("allowed_projects")
                .and_then(JsonValue::as_array)
                .is_some_and(|a| !a.is_empty());
            if opt_str(&t_data, "project").is_none() && !has_allowed_projects {
                t_data.insert("project".to_owned(), JsonValue::String(name.clone()));
            }
            let has_allowed_compartments = t_data
                .get("allowed_compartments")
                .and_then(JsonValue::as_array)
                .is_some_and(|a| !a.is_empty());
            if opt_str(&t_data, "compartment").is_none() && !has_allowed_compartments {
                t_data.insert(
                    "compartment".to_owned(),
                    JsonValue::String(compartment.to_owned()),
                );
            }

            let tpl = build_template(&t_data, &tpl_relpath, loader.options.validate_scripts)?;
            if templates.contains_key(&tpl.name) {
                return Err(CatalogError::invalid_catalog(format!(
                    "Duplicate template name: {}",
                    tpl.name
                )));
            }
            raw_templates.insert(tpl.name.clone(), JsonValue::Object(t_data));
            template_sources.insert(
                tpl.name.clone(),
                TemplateSource {
                    path: tpl_relpath,
                    inline: false,
                },
            );
            templates.insert(tpl.name.clone(), tpl);
        }

        let raw_policy = opt_str(map, "inference_policy")
            .map(str::to_owned)
            .or(inline_tpl_policy);
        if name == "scratch" && raw_policy.as_deref().is_none_or(|s| s.trim().is_empty()) {
            return Err(CatalogError::invalid_catalog(
                "Declared scratch project must specify an explicit inference_policy",
            ));
        }
        let inference_policy = raw_policy.unwrap_or_else(|| "unrestricted".to_owned());
        let default_template = opt_str(map, "default_template")
            .map(str::to_owned)
            .or(inline_tpl_name)
            .or_else(|| global_default.clone())
            .ok_or_else(|| {
                CatalogError::invalid_catalog(format!(
                    "Declared project {name} missing default_template"
                ))
            })?;

        let raw_setup_owned = if map.contains_key("setup") {
            map.get("setup").cloned()
        } else {
            loader
                .read_catalog_file(&format!("projects/{slug}/setup"), false)?
                .map(JsonValue::String)
        };
        let raw_resume_owned = if map.contains_key("resume") {
            map.get("resume").cloned()
        } else {
            loader
                .read_catalog_file(&format!("projects/{slug}/resume"), false)?
                .map(JsonValue::String)
        };

        let title = map
            .get("title")
            .and_then(|v| match v {
                JsonValue::Null => None,
                JsonValue::String(s) => Some(s.clone()),
                other => Some(other.to_string()),
            })
            .unwrap_or_else(|| name.clone());
        let snapshot_template = map.get("snapshot_template").and_then(|v| match v {
            JsonValue::Null => None,
            JsonValue::String(s) => Some(s.clone()),
            other => Some(other.to_string()),
        });
        let setup_script = validate_optional_script(
            raw_setup_owned.as_ref(),
            "setup",
            &format!("project {name}"),
            loader.options.validate_scripts,
        )?;
        let resume_script = validate_optional_script(
            raw_resume_owned.as_ref(),
            "resume",
            &format!("project {name}"),
            loader.options.validate_scripts,
        )?;
        let git_author =
            validate_optional_git_author(map.get("git_author"), &format!("project {name}"))?;
        let pinned = map
            .get("pinned")
            .is_some_and(|v| !matches!(v, JsonValue::Null | JsonValue::Bool(false)));

        project_slugs.insert(name.clone(), slug);
        projects.insert(
            name.clone(),
            DeclaredProject {
                name,
                title,
                compartment: compartment.to_owned(),
                inference_policy,
                default_template,
                snapshot_template,
                repositories: repos,
                setup_script,
                resume_script,
                git_author,
                pinned,
            },
        );
    }

    // 3. Optional legacy projects.yml
    if let Some(legacy_content) = loader.read_catalog_file("projects.yml", false)? {
        let data = parse_yaml_object(&legacy_content, "projects.yml")?;
        let legacy_default = opt_str(&data, "default_template")
            .map(str::to_owned)
            .or_else(|| global_default.clone());

        if let Some(proj_val) = data.get("projects")
            && !proj_val.is_null()
        {
            let arr = match proj_val {
                JsonValue::Array(a) => a.as_slice(),
                _ => std::slice::from_ref(proj_val),
            };
            for entry in arr {
                let Some(map) = entry.as_object() else {
                    return Err(CatalogError::invalid_catalog(
                        "Project entry in projects.yml must be a mapping",
                    ));
                };
                let Some(name) = opt_str(map, "name") else {
                    return Err(CatalogError::invalid_catalog(
                        "Declared project missing name",
                    ));
                };
                let Some(compartment) = opt_str(map, "compartment") else {
                    return Err(CatalogError::invalid_catalog(format!(
                        "Declared project {name} missing compartment"
                    )));
                };
                if projects.contains_key(name) {
                    return Err(CatalogError::invalid_catalog(format!(
                        "Duplicate declared project: {name}"
                    )));
                }
                let raw_policy = opt_str(map, "inference_policy");
                if name == "scratch" && raw_policy.is_none() {
                    return Err(CatalogError::invalid_catalog(
                        "Declared scratch project must specify an explicit inference_policy",
                    ));
                }
                let inference_policy = raw_policy.unwrap_or("unrestricted").to_owned();
                let default_template = opt_str(map, "default_template")
                    .or(legacy_default.as_deref())
                    .ok_or_else(|| {
                        CatalogError::invalid_catalog(format!(
                            "Declared project {name} missing default_template"
                        ))
                    })?
                    .to_owned();

                let repos = parse_project_repositories(map.get("repositories"), name)?;
                let title = map
                    .get("title")
                    .and_then(|v| match v {
                        JsonValue::Null => None,
                        JsonValue::String(s) => Some(s.clone()),
                        other => Some(other.to_string()),
                    })
                    .unwrap_or_else(|| name.to_owned());
                let snapshot_template = map.get("snapshot_template").and_then(|v| match v {
                    JsonValue::Null => None,
                    JsonValue::String(s) => Some(s.clone()),
                    other => Some(other.to_string()),
                });
                let setup_script = validate_optional_script(
                    map.get("setup"),
                    "setup",
                    &format!("project {name}"),
                    loader.options.validate_scripts,
                )?;
                let resume_script = validate_optional_script(
                    map.get("resume"),
                    "resume",
                    &format!("project {name}"),
                    loader.options.validate_scripts,
                )?;
                let git_author = validate_optional_git_author(
                    map.get("git_author"),
                    &format!("project {name}"),
                )?;
                let pinned = map
                    .get("pinned")
                    .is_some_and(|v| !matches!(v, JsonValue::Null | JsonValue::Bool(false)));

                projects.insert(
                    name.to_owned(),
                    DeclaredProject {
                        name: name.to_owned(),
                        title,
                        compartment: compartment.to_owned(),
                        inference_policy,
                        default_template,
                        snapshot_template,
                        repositories: repos,
                        setup_script,
                        resume_script,
                        git_author,
                        pinned,
                    },
                );
            }
        }

        rules.extend(parse_project_rules(
            data.get("project_rules"),
            legacy_default.as_deref(),
            "projects.yml",
        )?);
    } else if project_files.is_empty() && repo_rules_content.is_none() {
        return Err(CatalogError::invalid_catalog(
            "Missing required catalog file: projects.yml (or projects/*/project.yml / repo_rules.yml)",
        ));
    }

    Ok((projects, rules))
}

fn parse_project_rules(
    raw_rules: Option<&JsonValue>,
    global_default: Option<&str>,
    source: &str,
) -> Result<Vec<ProjectRule>, CatalogError> {
    let mut rules = Vec::new();
    let Some(rules_val) = raw_rules.filter(|v| !v.is_null()) else {
        return Ok(rules);
    };
    let arr = match rules_val {
        JsonValue::Array(a) => a.as_slice(),
        _ => std::slice::from_ref(rules_val),
    };
    for entry in arr {
        let Some(map) = entry.as_object() else {
            return Err(CatalogError::invalid_catalog(format!(
                "Project rule in {source} must be a mapping"
            )));
        };
        let Some(owner) = opt_str(map, "owner") else {
            return Err(CatalogError::invalid_catalog("Project rule missing owner"));
        };
        if owner != "*" && !valid_github_owner(owner) {
            return Err(CatalogError::invalid_catalog(format!(
                "Project rule has invalid owner: {owner}"
            )));
        }
        let Some(compartment) = opt_str(map, "compartment") else {
            return Err(CatalogError::invalid_catalog(format!(
                "Project rule for {owner} missing compartment"
            )));
        };
        let visibility = match map.get("visibility") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(v)) if ALLOWED_VISIBILITIES.contains(&v.as_str()) => {
                Some(v.clone())
            }
            Some(other) => {
                return Err(CatalogError::invalid_catalog(format!(
                    "Project rule for {owner} has invalid visibility: {other}"
                )));
            }
        };
        let default_template = opt_str(map, "default_template")
            .or(global_default)
            .ok_or_else(|| {
                CatalogError::invalid_catalog(format!(
                    "Project rule for {owner} missing default_template"
                ))
            })?
            .to_owned();
        let inference_policy = opt_str(map, "inference_policy")
            .unwrap_or("unrestricted")
            .to_owned();
        let snapshot_template = map.get("snapshot_template").and_then(|v| match v {
            JsonValue::Null => None,
            JsonValue::String(s) => Some(s.clone()),
            other => Some(other.to_string()),
        });
        let git_author = validate_optional_git_author(
            map.get("git_author"),
            &format!("project rule for {owner}"),
        )?;

        rules.push(ProjectRule {
            owner: owner.to_owned(),
            visibility,
            compartment: compartment.to_owned(),
            inference_policy,
            default_template,
            snapshot_template,
            git_author,
        });
    }
    Ok(rules)
}

fn parse_project_repositories(
    raw: Option<&JsonValue>,
    project: &str,
) -> Result<Vec<String>, CatalogError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = raw.as_array() else {
        return Err(CatalogError::invalid_catalog(format!(
            "Project {project} repositories must be an array"
        )));
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in arr {
        let url = match item {
            JsonValue::Object(m) => m.get("url").and_then(JsonValue::as_str).unwrap_or(""),
            JsonValue::String(s) => s.as_str(),
            _ => "",
        };
        let norm = normalize_repository(url).map_err(|e| {
            CatalogError::invalid_catalog(format!(
                "Project {project} has invalid repository: {}",
                e.message
            ))
        })?;
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    Ok(out)
}

fn normalize_string_list(
    list: Option<&JsonValue>,
    singular: Option<&JsonValue>,
    field: &str,
    source: &str,
) -> Result<Vec<String>, CatalogError> {
    let mut values = Vec::new();
    let mut seen = HashSet::new();
    if let Some(l) = list
        && !l.is_null()
    {
        let Some(arr) = l.as_array() else {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {source} {field} must be an array"
            )));
        };
        for item in arr {
            if is_blank(Some(item)) {
                return Err(CatalogError::invalid_catalog(format!(
                    "Template {source} {field} entries must be non-blank strings"
                )));
            }
            let Some(s) = item.as_str().map(str::to_owned) else {
                return Err(CatalogError::invalid_catalog(format!(
                    "Template {source} {field} entries must be non-blank strings"
                )));
            };
            if seen.insert(s.clone()) {
                values.push(s);
            }
        }
    }
    if let Some(s_val) = singular
        && !s_val.is_null()
    {
        if is_blank(Some(s_val)) {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {source} singular {field} must be a non-blank string"
            )));
        }
        let Some(s) = s_val.as_str().map(str::to_owned) else {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {source} singular {field} must be a non-blank string"
            )));
        };
        if seen.insert(s.clone()) {
            values.push(s);
        }
    }
    Ok(values)
}

fn validate_optional_git_author(
    raw: Option<&JsonValue>,
    context: &str,
) -> Result<Option<String>, CatalogError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    let Some(s) = raw.as_str() else {
        return Err(CatalogError::invalid_catalog(format!(
            "{context} has invalid git_author: Git identity must be a string"
        )));
    };
    let parsed = parse_git_identity(Some(s)).map_err(|e| {
        CatalogError::invalid_catalog(format!("{context} has invalid git_author: {}", e.message))
    })?;
    Ok(parsed.map(|p| {
        format!(
            "{} <{}>",
            p["name"].as_str().unwrap_or(""),
            p["email"].as_str().unwrap_or("")
        )
    }))
}

fn validate_optional_script(
    raw: Option<&JsonValue>,
    field: &str,
    context: &str,
    strict: bool,
) -> Result<Option<String>, CatalogError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    if !strict {
        return Ok(Some(match raw {
            JsonValue::String(s) => s.clone(),
            other => other.to_string(),
        }));
    }
    let Some(s) = raw.as_str() else {
        return Err(CatalogError::invalid_catalog(format!(
            "{context} {field} must be a string"
        )));
    };
    if s.trim().is_empty() {
        return Err(CatalogError::invalid_catalog(format!(
            "{context} {field} must be a non-empty string"
        )));
    }
    if s.len() > MAX_SCRIPT_BYTES {
        return Err(CatalogError::invalid_catalog(format!(
            "{context} {field} exceeds maximum size of {MAX_SCRIPT_BYTES} bytes"
        )));
    }
    if s.contains('\0') {
        return Err(CatalogError::invalid_catalog(format!(
            "{context} {field} must not contain NUL bytes"
        )));
    }
    Ok(Some(s.to_owned()))
}

pub fn route_accepts(route: &JsonValue, policy: &str, harness: Option<&str>) -> bool {
    let Some(map) = route.as_object() else {
        return false;
    };
    if map.get("enabled").and_then(JsonValue::as_bool) == Some(false) {
        return false;
    }
    if map.get("status").and_then(JsonValue::as_str) == Some("revoked") {
        return false;
    }
    if let Some(JsonValue::Array(policies)) = map.get("inference_policies")
        && !policies.is_empty()
        && !policies.iter().any(|p| p.as_str() == Some(policy))
    {
        return false;
    }
    if let Some(h) = harness
        && let Some(JsonValue::Array(allowed)) = map.get("allowed_harnesses")
        && !allowed.is_empty()
        && !allowed.iter().any(|ah| ah.as_str() == Some(h))
    {
        return false;
    }
    true
}

fn validate_snapshot(
    snapshot: &CatalogSnapshot,
    enforce_starlark_rules: bool,
) -> Result<(), CatalogError> {
    for tpl in snapshot.templates.values() {
        if !snapshot.routes.is_empty() {
            let routes_to_check: Vec<&str> = if tpl.allowed_routes.is_empty() {
                tpl.model_route.as_deref().into_iter().collect()
            } else {
                tpl.allowed_routes.iter().map(String::as_str).collect()
            };
            for route_name in routes_to_check {
                let Some(route) = snapshot.routes.get(route_name) else {
                    return Err(CatalogError::invalid_catalog(format!(
                        "Template {} references unknown model_route: {route_name}",
                        tpl.name
                    )));
                };
                if !tpl.allowed_routes.is_empty()
                    && !route_accepts(route, &tpl.inference_policy, None)
                {
                    return Err(CatalogError::invalid_catalog(format!(
                        "Template {} route {route_name} does not accept policy {}",
                        tpl.name, tpl.inference_policy
                    )));
                }
            }
        }

        if snapshot.models.is_empty() {
            continue;
        }

        let candidate_harnesses: Vec<&str> = if tpl.harnesses.is_empty() {
            tpl.harness.as_deref().into_iter().collect()
        } else {
            tpl.harnesses.iter().map(String::as_str).collect()
        };

        for pattern in &tpl.model_set {
            let candidates: Vec<&JsonValue> = snapshot
                .models
                .iter()
                .filter(|entry| {
                    entry
                        .get("id")
                        .and_then(JsonValue::as_str)
                        .is_some_and(|id| pattern == id || fnmatch(pattern, id))
                })
                .collect();
            if candidates.is_empty() {
                return Err(CatalogError::invalid_catalog(format!(
                    "Template {} model {pattern} is not defined in models.yml",
                    tpl.name
                )));
            }
            if !any_candidate_allowed(tpl, &candidates, &candidate_harnesses, &snapshot.routes) {
                return Err(CatalogError::invalid_catalog(format!(
                    "Template {} model {pattern} has no allowed route for harnesses {} and policy {}",
                    tpl.name,
                    candidate_harnesses.join(","),
                    tpl.inference_policy
                )));
            }
        }

        let default_candidates: Vec<&JsonValue> = snapshot
            .models
            .iter()
            .filter(|entry| entry.get("id").and_then(JsonValue::as_str) == Some(&tpl.default_model))
            .collect();
        if default_candidates.is_empty() {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {} default model {} is not defined in models.yml",
                tpl.name, tpl.default_model
            )));
        }
        if !any_candidate_allowed(
            tpl,
            &default_candidates,
            &candidate_harnesses,
            &snapshot.routes,
        ) {
            return Err(CatalogError::invalid_catalog(format!(
                "Template {} default model {} has no allowed route for harnesses {} and policy {}",
                tpl.name,
                tpl.default_model,
                candidate_harnesses.join(","),
                tpl.inference_policy
            )));
        }
    }

    for proj in snapshot.projects.values() {
        validate_template_ref(
            snapshot,
            &proj.default_template,
            &proj.name,
            &proj.compartment,
            &format!("project {}", proj.name),
        )?;
        if let Some(snap_tpl) = &proj.snapshot_template {
            validate_template_ref(
                snapshot,
                snap_tpl,
                &proj.name,
                &proj.compartment,
                &format!("project {} snapshot_template", proj.name),
            )?;
        }
    }

    for rule in &snapshot.project_rules {
        let Some(tpl) = snapshot.templates.get(&rule.default_template) else {
            return Err(CatalogError::invalid_catalog(format!(
                "Project rule for {} references unknown template: {}",
                rule.owner, rule.default_template
            )));
        };
        if !tpl.allowed_projects.is_empty() {
            return Err(CatalogError::invalid_catalog(format!(
                "Project rule for {} cannot use project-pinned template {}",
                rule.owner, tpl.name
            )));
        }
        if !tpl.allowed_compartments.is_empty()
            && !tpl
                .allowed_compartments
                .iter()
                .any(|c| c == &rule.compartment)
        {
            return Err(CatalogError::invalid_catalog(format!(
                "Project rule for {} template {} is not allowed in compartment {}",
                rule.owner, tpl.name, rule.compartment
            )));
        }
    }

    if enforce_starlark_rules && !snapshot.rules.is_empty() {
        let routes_json = JsonValue::Object(
            snapshot
                .routes
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        );
        let rule_sources: Vec<RuleSource> = snapshot.rules.iter().map(RuleSource::from).collect();
        for (tpl_name, raw_tpl) in &snapshot.raw_templates {
            let violations =
                starlark_policy::check_template_rules(&rule_sources, raw_tpl, &routes_json);
            if let Some(v) = violations.into_iter().next() {
                let msg = match &v.field {
                    Some(field) => format!(
                        "Template {:?} violated rule {:?} (field {field}): {}",
                        tpl_name, v.rule, v.message
                    ),
                    None => format!(
                        "Template {:?} violated rule {:?}: {}",
                        tpl_name, v.rule, v.message
                    ),
                };
                return Err(CatalogError::policy_violation(
                    msg,
                    v.rule,
                    tpl_name.clone(),
                    v.field,
                ));
            }
        }
    }

    Ok(())
}

fn any_candidate_allowed(
    tpl: &Template,
    candidates: &[&JsonValue],
    candidate_harnesses: &[&str],
    routes: &BTreeMap<String, JsonValue>,
) -> bool {
    candidates.iter().any(|entry| {
        let route_name = entry.get("route").and_then(JsonValue::as_str);
        if !tpl.allows_route(route_name) {
            return false;
        }
        let route = route_name.and_then(|rn| routes.get(rn));
        if candidate_harnesses.is_empty() {
            if routes.is_empty() {
                return true;
            }
            return route.is_some_and(|r| route_accepts(r, &tpl.inference_policy, None));
        }
        candidate_harnesses.iter().any(|&h| {
            if let Some(JsonValue::Array(entry_harnesses)) = entry.get("harnesses")
                && !entry_harnesses.is_empty()
                && !entry_harnesses.iter().any(|eh| eh.as_str() == Some(h))
            {
                return false;
            }
            if routes.is_empty() {
                return true;
            }
            route.is_some_and(|r| route_accepts(r, &tpl.inference_policy, Some(h)))
        })
    })
}

fn validate_template_ref(
    snapshot: &CatalogSnapshot,
    template_name: &str,
    project: &str,
    compartment: &str,
    context: &str,
) -> Result<(), CatalogError> {
    let Some(tpl) = snapshot.templates.get(template_name) else {
        return Err(CatalogError::invalid_catalog(format!(
            "{context} references unknown template: {template_name}"
        )));
    };
    if !tpl.allowed_for(project, compartment) {
        return Err(CatalogError::invalid_catalog(format!(
            "{context} template {template_name} is not allowed in compartment {compartment}"
        )));
    }
    Ok(())
}
