use super::identifiers::{normalize_repository, valid_github_owner};
use super::source::{
    Loader, deep_merge_mappings, extract_composition_paths, parse_yaml_object,
};
use super::template::{build_template, parse_config_files};
use super::{opt_str, validate_optional_git_author, validate_optional_script};
use crate::types::{
    ALLOWED_VISIBILITIES, CatalogError, DeclaredProject, ProjectRule, Template, TemplateSource,
};
use serde_json::{Value as JsonValue, json};
use serde_yaml_ng::{Mapping, Value as YamlValue};
use std::collections::{BTreeMap, HashSet};

pub(super) fn load_projects(
    loader: &Loader,
    templates: &mut BTreeMap<String, Template>,
    raw_templates: &mut BTreeMap<String, JsonValue>,
    template_sources: &mut BTreeMap<String, TemplateSource>,
    project_slugs: &mut BTreeMap<String, String>,
) -> Result<(BTreeMap<String, DeclaredProject>, Vec<ProjectRule>), CatalogError> {
    let mut projects = BTreeMap::new();
    let mut rules = Vec::new();
    let mut global_default: Option<String> = None;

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
        let files = parse_config_files(map.get("files"), &format!("Project {name}"))?;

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
                files,
            },
        );
    }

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
                let files = parse_config_files(map.get("files"), &format!("Project {name}"))?;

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
                        files,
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
