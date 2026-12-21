use super::LoadOptions;
use crate::types::CatalogError;
use serde_json::{Map as JsonMap, Value as JsonValue};
use serde_yaml_ng::{Mapping, Value as YamlValue};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

pub(super) struct Loader {
    pub(super) path: PathBuf,
    pub(super) canonical_root: PathBuf,
    pub(super) git: bool,
    pub(super) resolved_revision: String,
    pub(super) options: LoadOptions,
}

impl Loader {
    pub(super) fn read_catalog_file(
        &self,
        relpath: &str,
        required: bool,
    ) -> Result<Option<String>, CatalogError> {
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
                return String::from_utf8(output.stdout).map(Some).map_err(|_| {
                    CatalogError::invalid_catalog(format!("{relpath} is not valid UTF-8"))
                });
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

    pub(super) fn list_template_files(&self) -> Result<Vec<String>, CatalogError> {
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

    pub(super) fn list_project_files(&self) -> Result<Vec<String>, CatalogError> {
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

    pub(super) fn list_project_template_files(&self, slug: &str) -> Result<Vec<String>, CatalogError> {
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

    pub(super) fn list_rule_files(&self) -> Vec<String> {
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

    pub(super) fn read_confined_catalog_file(&self, relpath: &str) -> Result<String, CatalogError> {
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
            self.read_catalog_file(relpath, true)?.ok_or_else(|| {
                CatalogError::invalid_catalog(format!("Missing required catalog file: {relpath}"))
            })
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

    pub(super) fn load_composed_yaml(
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
                        let target_rel =
                            self.resolve_relative_catalog_path(current_relpath, &ref_path)?;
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
                        let target_rel =
                            self.resolve_relative_catalog_path(current_relpath, &paths[0])?;
                        return self.load_composed_yaml(&target_rel, stack, false);
                    }
                    let mut inc_acc = Mapping::new();
                    for ref_path in paths {
                        let target_rel =
                            self.resolve_relative_catalog_path(current_relpath, &ref_path)?;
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

    pub(super) fn resolve_relative_catalog_path(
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

pub(super) fn extract_composition_paths(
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

pub(super) fn parse_yaml_object(
    content: &str,
    source: &str,
) -> Result<JsonMap<String, JsonValue>, CatalogError> {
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
