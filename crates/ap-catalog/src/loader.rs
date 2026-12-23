mod identifiers;
mod projects;
mod source;
mod template;
mod validate;

pub use identifiers::{
    check_revision, detect_plaintext_secret, is_git_repo, normalize_repository, parse_git_identity,
    valid_github_owner, valid_github_repo, valid_revision_string,
};
pub use source::{clean_confined_relpath, deep_merge_mappings};
pub use validate::route_accepts;

use crate::types::{
    CatalogError, CatalogSnapshot, MAX_SCRIPT_BYTES, SerializableRule, TemplateSource,
};
use identifiers::git_resolve_commit;
use projects::load_projects;
use serde_json::{Map as JsonMap, Value as JsonValue};
use source::{Loader, parse_yaml_object};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use template::build_template;
use validate::validate_snapshot;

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

fn catalog_loader(
    path: &str,
    revision: &str,
    options: LoadOptions,
) -> Result<Loader, CatalogError> {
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

    Ok(Loader {
        path: path_obj.to_path_buf(),
        canonical_root,
        git,
        resolved_revision,
        options,
    })
}

pub fn load_template_for_plan(path: &str, name: &str) -> Result<JsonValue, CatalogError> {
    let root = Path::new(path);
    let loader = Loader {
        path: root.to_path_buf(),
        canonical_root: fs::canonicalize(root)
            .map_err(|error| CatalogError::invalid_catalog(error.to_string()))?,
        git: false,
        resolved_revision: "working-tree".to_owned(),
        options: LoadOptions::default(),
    };
    for relpath in loader.list_template_files()? {
        if Path::new(&relpath)
            .file_stem()
            .and_then(|stem| stem.to_str())
            == Some(name)
        {
            let composed = loader.load_composed_yaml(&relpath, &mut Vec::new(), true)?;
            return serde_json::to_value(composed)
                .map_err(|error| CatalogError::invalid_catalog(error.to_string()));
        }
    }
    load_snapshot(path, "working-tree", loader)?
        .raw_templates
        .remove(name)
        .ok_or_else(|| {
            CatalogError::invalid_catalog(format!("template '{name}' not found under {path}"))
        })
}

pub fn load_catalog(
    path: &str,
    revision: &str,
    options: LoadOptions,
) -> Result<CatalogSnapshot, CatalogError> {
    load_snapshot(path, revision, catalog_loader(path, revision, options)?)
}

fn load_snapshot(
    path: &str,
    revision: &str,
    loader: Loader,
) -> Result<CatalogSnapshot, CatalogError> {
    let git = loader.git;
    let resolved_revision = loader.resolved_revision.clone();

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
