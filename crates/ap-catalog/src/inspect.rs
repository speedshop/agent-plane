use crate::loader::{
    deep_merge_mappings, detect_plaintext_secret, valid_github_owner, valid_github_repo,
};
use crate::starlark_policy::{self, PolicyViolation, RuleSource};
use crate::types::{
    ALLOWED_SCOPES, FORBIDDEN_CEILING_ACTIONS, SUPPORTED_HARNESSES, valid_config_file_dest_path,
    valid_static_upstream_header_name, valid_static_upstream_header_value,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use serde_yaml_ng::{Mapping, Value as YamlValue};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const ALLOWED_THINKING: &[&str] = &["low", "medium", "high", "xhigh"];

#[derive(Debug, Clone)]
struct TemplateMeta {
    scope: String,
    allowed_projects: BTreeSet<String>,
    allowed_compartments: BTreeSet<String>,
    policy: String,
    routes: Vec<String>,
    grants_gh_token: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectReport {
    pub ok: bool,
    pub validated_files: Vec<String>,
    pub templates_checked: usize,
    #[serde(default)]
    pub routes_checked: usize,
    #[serde(default)]
    pub projects_checked: usize,
    pub rules_loaded: usize,
    pub errors: Vec<String>,
    pub violations: Vec<PolicyViolation>,
    #[serde(skip)]
    pub resolved_templates: Vec<JsonValue>,
}

pub fn inspect_catalog(dir: &Path) -> Result<InspectReport> {
    ensure!(
        dir.is_dir(),
        "catalog directory does not exist: {}",
        dir.display()
    );
    let canonical_root = dir
        .canonicalize()
        .with_context(|| format!("canonicalizing catalog directory {}", dir.display()))?;

    let mut errors: Vec<String> = Vec::new();
    let mut validated_files: Vec<String> = Vec::new();

    let mut routes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut routes_checked: usize = 0;
    let mut projects_checked: usize = 0;
    let mut routes_json = JsonValue::Object(serde_json::Map::new());
    let routes_path = dir.join("routes.yml");
    if routes_path.is_file() {
        match load_yaml_checked(&routes_path, "routes.yml") {
            Ok(doc) => match doc.as_mapping() {
                Some(map) if !map.is_empty() => {
                    for (k, v) in map {
                        routes_checked += 1;
                        let Some(name) = k.as_str() else {
                            errors.push("routes.yml: route key must be a string".to_owned());
                            continue;
                        };
                        let Some(entry) = v.as_mapping() else {
                            errors.push(format!("routes.yml: route {name} must be a mapping"));
                            continue;
                        };
                        let policies: BTreeSet<String> = yaml_string_list(entry, "inference_policies")
                            .into_iter()
                            .collect();
                        for h in yaml_string_list(entry, "allowed_harnesses") {
                            if !SUPPORTED_HARNESSES.contains(&h.as_str()) {
                                errors.push(format!(
                                    "routes.yml: route {name} lists unsupported harness {h:?}"
                                ));
                            }
                        }
                        routes.insert(name.to_owned(), policies);
                    }
                    if let Ok(val) = serde_json::to_value(&doc) {
                        routes_json = val;
                    }
                    validated_files.push("routes.yml".to_owned());
                }
                _ => errors.push("routes.yml must be a non-empty YAML mapping".to_owned()),
            },
            Err(err) => errors.push(err.to_string()),
        }
    }

    let models_path = dir.join("models.yml");
    if models_path.is_file() {
        match load_yaml_checked(&models_path, "models.yml") {
            Ok(doc) => match doc.as_mapping().and_then(|m| yaml_seq(m, "models")) {
                Some(list) => {
                    for (idx, item) in list.iter().enumerate() {
                        let Some(entry) = item.as_mapping() else {
                            errors.push(format!("models.yml: entry #{idx} must be a mapping"));
                            continue;
                        };
                        let id = yaml_str(entry, "id").unwrap_or("");
                        if id.is_empty() {
                            errors.push(format!("models.yml: entry #{idx} missing required id"));
                        }
                        if let Some(route_name) = yaml_str(entry, "route")
                            && !routes.is_empty()
                            && !routes.contains_key(route_name)
                        {
                            errors.push(format!(
                                "models.yml: model {id:?} references unknown route {route_name:?}"
                            ));
                        }
                        for h in yaml_string_list(entry, "harnesses") {
                            if !SUPPORTED_HARNESSES.contains(&h.as_str()) {
                                errors.push(format!(
                                    "models.yml: model {id:?} lists unsupported harness {h:?}"
                                ));
                            }
                        }
                    }
                    validated_files.push("models.yml".to_owned());
                }
                None => errors.push("models.yml must define a models array".to_owned()),
            },
            Err(err) => errors.push(err.to_string()),
        }
    }

    let templates_dir = dir.join("templates");
    let mut template_files: Vec<PathBuf> = Vec::new();
    if templates_dir.is_dir() {
        for entry in fs::read_dir(&templates_dir)
            .with_context(|| format!("reading {}", templates_dir.display()))?
        {
            let path = entry?.path();
            if path.is_file()
                && matches!(
                    path.extension().and_then(|e| e.to_str()),
                    Some("yml" | "yaml")
                )
            {
                template_files.push(path);
            }
        }
        template_files.sort();
    }

    let mut template_names: BTreeSet<String> = BTreeSet::new();
    let mut templates_meta: BTreeMap<String, TemplateMeta> = BTreeMap::new();
    let mut resolved_templates: Vec<JsonValue> = Vec::new();
    let mut templates_checked: usize = 0;
    for path in &template_files {
        let rel = path
            .strip_prefix(dir)
            .unwrap_or(path)
            .display()
            .to_string();
        match load_template_composed(&canonical_root, path, &rel) {
            Ok(doc) => match doc.as_mapping() {
                Some(map) => {
                    validate_template(
                        &canonical_root,
                        map,
                        &rel,
                        &routes,
                        &mut template_names,
                        &mut templates_meta,
                        &mut errors,
                    );
                    templates_checked += 1;
                    if let Ok(val) = serde_json::to_value(&doc) {
                        resolved_templates.push(val);
                    }
                }
                None => errors.push(format!("{rel} must be a YAML mapping")),
            },
            Err(err) => errors.push(err.to_string()),
        }
    }

    let mut global_default_owned: Option<String> = None;
    struct RepoRuleCheck {
        label: String,
        owner: String,
        compartment: Option<String>,
        policy: Option<String>,
        template: Option<String>,
    }
    let mut repo_rules_entries: Vec<RepoRuleCheck> = Vec::new();
    let repo_rules_path = if dir.join("repo_rules.yml").is_file() {
        Some((dir.join("repo_rules.yml"), "repo_rules.yml"))
    } else if dir.join("repo_rules.yaml").is_file() {
        Some((dir.join("repo_rules.yaml"), "repo_rules.yaml"))
    } else {
        None
    };
    if let Some((rr_path, rr_label)) = repo_rules_path {
        match load_yaml_checked(&rr_path, rr_label) {
            Ok(doc) => match doc.as_mapping() {
                Some(map) => {
                    if let Some(gd) = yaml_str(map, "default_template") {
                        global_default_owned = Some(gd.to_owned());
                    }
                    let rules_seq =
                        yaml_seq(map, "rules").or_else(|| yaml_seq(map, "project_rules"));
                    if let Some(rules) = rules_seq {
                        for item in rules {
                            let Some(entry) = item.as_mapping() else {
                                errors.push(format!("{rr_label}: rule entry must be a mapping"));
                                continue;
                            };
                            let owner = yaml_str(entry, "owner").unwrap_or("<unnamed>").to_owned();
                            let compartment = yaml_str(entry, "compartment").map(str::to_owned);
                            let policy = yaml_str(entry, "inference_policy").map(str::to_owned);
                            let tpl = yaml_str(entry, "default_template")
                                .map(str::to_owned)
                                .or_else(|| global_default_owned.clone());
                            repo_rules_entries.push(RepoRuleCheck {
                                label: rr_label.to_owned(),
                                owner,
                                compartment,
                                policy,
                                template: tpl,
                            });
                        }
                    }
                    validated_files.push(rr_label.to_owned());
                }
                None => errors.push(format!("{rr_label} must be a YAML mapping")),
            },
            Err(err) => errors.push(err.to_string()),
        }
    }

    struct ProjectRefCheck {
        rel: String,
        name: String,
        compartment: Option<String>,
        policy: Option<String>,
        default_tpl: Option<String>,
        snap_tpl: Option<String>,
        setup_source: Option<(String, String)>,
    }
    let projects_dir = dir.join("projects");
    let mut project_refs_to_check: Vec<ProjectRefCheck> = Vec::new();
    let mut seen_projects: BTreeSet<String> = BTreeSet::new();
    if projects_dir.is_dir() {
        let mut slug_dirs: Vec<(String, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&projects_dir)
            .with_context(|| format!("reading {}", projects_dir.display()))?
        {
            let path = entry?.path();
            if path.is_dir()
                && let Some(slug) = path.file_name().and_then(|s| s.to_str())
            {
                slug_dirs.push((slug.to_owned(), path));
            }
        }
        slug_dirs.sort_by(|a, b| a.0.cmp(&b.0));

        let mut found_any_project = false;
        for (slug, proj_dir) in &slug_dirs {
            let proj_file = if proj_dir.join("project.yml").is_file() {
                proj_dir.join("project.yml")
            } else if proj_dir.join("project.yaml").is_file() {
                proj_dir.join("project.yaml")
            } else {
                continue;
            };
            found_any_project = true;
            let rel = proj_file
                .strip_prefix(dir)
                .unwrap_or(&proj_file)
                .display()
                .to_string();
            let canonical_proj = match confine_path(&canonical_root, &proj_file) {
                Ok(c) => c,
                Err(err) => {
                    errors.push(err.to_string());
                    continue;
                }
            };
            let mut stack = vec![canonical_proj.clone()];
            let loaded = load_yaml_checked(&canonical_proj, &rel).and_then(|raw| {
                resolve_yaml_composition(&canonical_root, &canonical_proj, raw, &mut stack, false)
            });
            match loaded {
                Ok(doc) => match doc.as_mapping() {
                    Some(map) => {
                        projects_checked += 1;
                        let pname = yaml_str(map, "name").unwrap_or(slug.as_str()).to_owned();
                        if !seen_projects.insert(pname.clone()) {
                            errors.push(format!("{rel}: duplicate project name {pname:?}"));
                        }
                        let compartment = yaml_str(map, "compartment").map(str::to_owned);
                        let mut proj_policy = yaml_str(map, "inference_policy").map(str::to_owned);
                        if let Some(repos) = yaml_seq(map, "repositories") {
                            for (ridx, item) in repos.iter().enumerate() {
                                if let Some(repo) = item.as_mapping() {
                                    let url = yaml_str(repo, "url").unwrap_or("");
                                    if !valid_github_repo_url(url) {
                                        errors.push(format!(
                                            "{rel}: project {pname} repositories[{ridx}].url invalid: {url:?}"
                                        ));
                                    }
                                    let rpath = yaml_str(repo, "path").unwrap_or("");
                                    if !rpath.starts_with("/work/") {
                                        errors.push(format!(
                                            "{rel}: project {pname} repositories[{ridx}].path must start with /work/: {rpath:?}"
                                        ));
                                    }
                                }
                            }
                        }
                        let mut inline_tpl_name: Option<String> = None;

                        if let Some(raw_tpl) = map.get(YamlValue::String("template".to_owned()))
                            && !raw_tpl.is_null()
                        {
                            let mut tpl_stack = vec![canonical_proj.clone()];
                            match resolve_yaml_composition(
                                &canonical_root,
                                &canonical_proj,
                                raw_tpl.clone(),
                                &mut tpl_stack,
                                true,
                            ) {
                                Ok(resolved_tpl) => match resolved_tpl.as_mapping() {
                                    Some(raw_tpl_map) => {
                                        let mut tpl_map = raw_tpl_map.clone();
                                        if yaml_str(&tpl_map, "name").is_none() {
                                            tpl_map.insert(
                                                YamlValue::String("name".to_owned()),
                                                YamlValue::String(slug.clone()),
                                            );
                                        }
                                        if yaml_str(&tpl_map, "scope").is_none() {
                                            tpl_map.insert(
                                                YamlValue::String("scope".to_owned()),
                                                YamlValue::String("project-pinned".to_owned()),
                                            );
                                        }
                                        if yaml_str(&tpl_map, "project").is_none()
                                            && yaml_string_list(&tpl_map, "allowed_projects")
                                                .is_empty()
                                        {
                                            tpl_map.insert(
                                                YamlValue::String("project".to_owned()),
                                                YamlValue::String(pname.clone()),
                                            );
                                        }
                                        if let Some(ref comp) = compartment
                                            && yaml_str(&tpl_map, "compartment").is_none()
                                            && yaml_string_list(&tpl_map, "allowed_compartments")
                                                .is_empty()
                                        {
                                            tpl_map.insert(
                                                YamlValue::String("compartment".to_owned()),
                                                YamlValue::String(comp.clone()),
                                            );
                                        }
                                        inline_tpl_name =
                                            yaml_str(&tpl_map, "name").map(str::to_owned);
                                        if proj_policy.is_none() {
                                            proj_policy = yaml_mapping(&tpl_map, "grants")
                                                .and_then(|g| yaml_mapping(g, "inference"))
                                                .and_then(|inf| yaml_str(inf, "policy"))
                                                .map(str::to_owned);
                                        }
                                        validate_template(
                                            &canonical_root,
                                            &tpl_map,
                                            &rel,
                                            &routes,
                                            &mut template_names,
                                            &mut templates_meta,
                                            &mut errors,
                                        );
                                        templates_checked += 1;
                                        if let Ok(val) =
                                            serde_json::to_value(YamlValue::Mapping(tpl_map))
                                        {
                                            resolved_templates.push(val);
                                        }
                                    }
                                    None => {
                                        errors.push(format!("{rel}: template must be a YAML mapping"))
                                    }
                                },
                                Err(err) => errors.push(err.to_string()),
                            }
                        }

                        let proj_tpls_dir = proj_dir.join("templates");
                        if proj_tpls_dir.is_dir() {
                            let mut extra_tpls: Vec<PathBuf> = Vec::new();
                            for t_entry in fs::read_dir(&proj_tpls_dir).with_context(|| {
                                format!("reading {}", proj_tpls_dir.display())
                            })? {
                                let t_path = t_entry?.path();
                                if t_path.is_file()
                                    && matches!(
                                        t_path.extension().and_then(|e| e.to_str()),
                                        Some("yml" | "yaml")
                                    )
                                {
                                    extra_tpls.push(t_path);
                                }
                            }
                            extra_tpls.sort();
                            for t_path in extra_tpls {
                                let t_rel = t_path
                                    .strip_prefix(dir)
                                    .unwrap_or(&t_path)
                                    .display()
                                    .to_string();
                                match load_template_composed(&canonical_root, &t_path, &t_rel) {
                                    Ok(t_doc) => match t_doc.as_mapping() {
                                        Some(raw_t_map) => {
                                            let mut t_map = raw_t_map.clone();
                                            if yaml_str(&t_map, "scope").is_none() {
                                                t_map.insert(
                                                    YamlValue::String("scope".to_owned()),
                                                    YamlValue::String("project-pinned".to_owned()),
                                                );
                                            }
                                            if yaml_str(&t_map, "project").is_none()
                                                && yaml_string_list(&t_map, "allowed_projects")
                                                    .is_empty()
                                            {
                                                t_map.insert(
                                                    YamlValue::String("project".to_owned()),
                                                    YamlValue::String(pname.clone()),
                                                );
                                            }
                                            if let Some(ref comp) = compartment
                                                && yaml_str(&t_map, "compartment").is_none()
                                                && yaml_string_list(
                                                    &t_map,
                                                    "allowed_compartments",
                                                )
                                                .is_empty()
                                            {
                                                t_map.insert(
                                                    YamlValue::String("compartment".to_owned()),
                                                    YamlValue::String(comp.clone()),
                                                );
                                            }
                                            validate_template(
                                                &canonical_root,
                                                &t_map,
                                                &t_rel,
                                                &routes,
                                                &mut template_names,
                                                &mut templates_meta,
                                                &mut errors,
                                            );
                                            templates_checked += 1;
                                            if let Ok(val) =
                                                serde_json::to_value(YamlValue::Mapping(t_map))
                                            {
                                                resolved_templates.push(val);
                                            }
                                        }
                                        None => {
                                            errors.push(format!("{t_rel} must be a YAML mapping"))
                                        }
                                    },
                                    Err(err) => errors.push(err.to_string()),
                                }
                            }
                        }

                        let default_tpl = yaml_str(map, "default_template")
                            .map(str::to_owned)
                            .or(inline_tpl_name)
                            .or_else(|| global_default_owned.clone());
                        let snap_tpl = yaml_str(map, "snapshot_template").map(str::to_owned);
                        let mut setup_source: Option<(String, String)> = None;

                        for script_field in ["setup", "resume"] {
                            let (source_label, script_body) =
                                if let Some(inline) = yaml_str(map, script_field) {
                                    (format!("{rel}: project {pname} inline {script_field}"), Some(inline.to_owned()))
                                } else {
                                    let script_file = proj_dir.join(script_field);
                                    if script_file.is_file() {
                                        let label = script_file
                                            .strip_prefix(dir)
                                            .unwrap_or(&script_file)
                                            .display()
                                            .to_string();
                                        (label, fs::read_to_string(&script_file).ok())
                                    } else {
                                        (String::new(), None)
                                    }
                                };
                            if let Some(script) = script_body {
                                if let Err(reason) = validate_shell_script_syntax(&script) {
                                    errors.push(format!(
                                        "{rel}: project {pname} {script_field} script has invalid shell syntax: {reason}"
                                    ));
                                }
                                if script_field == "setup" {
                                    setup_source = Some((source_label, script));
                                }
                            }
                        }

                        validate_config_files(
                            &canonical_root,
                            &rel,
                            &format!("project {pname}"),
                            map,
                            &mut errors,
                        );
                        let proj_files_dir = proj_dir.join("files");
                        if proj_files_dir.is_dir() {
                            validate_config_files_dir(
                                &canonical_root,
                                &proj_files_dir,
                                &format!("{rel} (projects/{slug}/files)"),
                                &mut errors,
                            );
                        }

                        project_refs_to_check.push(ProjectRefCheck {
                            rel: rel.clone(),
                            name: pname.clone(),
                            compartment,
                            policy: proj_policy,
                            default_tpl,
                            snap_tpl,
                            setup_source,
                        });
                    }
                    None => errors.push(format!("{rel} must be a YAML mapping")),
                },
                Err(err) => errors.push(err.to_string()),
            }
        }
        if found_any_project {
            validated_files.push("projects/".to_owned());
        }
    }

    if templates_checked == 0 {
        errors.push("No templates found in templates/ or projects/".to_owned());
    }

    for proj in project_refs_to_check {
        if let Some(ref tpl_name) = proj.default_tpl {
            validate_project_template_ref(
                &proj.rel,
                &proj.name,
                proj.compartment.as_deref(),
                proj.policy.as_deref(),
                tpl_name,
                "default_template",
                &templates_meta,
                &routes,
                &mut errors,
            );
            if let Some(meta) = templates_meta.get(tpl_name)
                && meta.grants_gh_token
                && let Some((ref src, ref body)) = proj.setup_source
                && !contains_word(body, "gh")
            {
                errors.push(format!(
                    "{src}: overrides setup for GH_TOKEN template {tpl_name:?} without installing gh"
                ));
            }
        } else {
            errors.push(format!(
                "{}: project {} missing default_template",
                proj.rel, proj.name
            ));
        }
        if let Some(ref snap_name) = proj.snap_tpl {
            validate_project_template_ref(
                &proj.rel,
                &proj.name,
                proj.compartment.as_deref(),
                proj.policy.as_deref(),
                snap_name,
                "snapshot_template",
                &templates_meta,
                &routes,
                &mut errors,
            );
        }
    }

    for rule in repo_rules_entries {
        if let Some(ref tpl_name) = rule.template {
            match templates_meta.get(tpl_name) {
                None => errors.push(format!(
                    "{}: rule {} references unknown default_template {tpl_name:?}",
                    rule.label, rule.owner
                )),
                Some(meta) => {
                    if !meta.allowed_projects.is_empty() {
                        errors.push(format!(
                            "{}: rule {} cannot use project-pinned template {tpl_name:?}",
                            rule.label, rule.owner
                        ));
                    }
                    if let Some(ref comp) = rule.compartment
                        && !meta.allowed_compartments.is_empty()
                        && !meta.allowed_compartments.contains(comp)
                    {
                        errors.push(format!(
                            "{}: rule {} template {tpl_name:?} is not allowed in compartment {comp:?}",
                            rule.label, rule.owner
                        ));
                    }
                    if rule.policy.as_deref() == Some("usa-no-train")
                        && meta.policy == "unrestricted"
                    {
                        if meta.scope != "reusable" {
                            errors.push(format!(
                                "{}: rule {} requires usa-no-train but non-reusable template {tpl_name:?} is unrestricted",
                                rule.label, rule.owner
                            ));
                        } else if !routes.is_empty()
                            && !meta.routes.iter().any(|r| {
                                routes
                                    .get(r)
                                    .is_some_and(|p| p.contains("usa-no-train"))
                            })
                        {
                            errors.push(format!(
                                "{}: rule {} requires usa-no-train but template {tpl_name:?} has no usa-no-train routes",
                                rule.label, rule.owner
                            ));
                        }
                    }
                }
            }
        }
    }

    let projects_path = dir.join("projects.yml");
    if projects_path.is_file() {
        match load_yaml_checked(&projects_path, "projects.yml") {
            Ok(doc) => match doc.as_mapping() {
                Some(map) => {
                    let global_default = yaml_str(map, "default_template");
                    if let Some(projects) = yaml_seq(map, "projects") {
                        projects_checked += projects.len();
                        for item in projects {
                            let Some(entry) = item.as_mapping() else {
                                errors.push(
                                    "projects.yml: project entry must be a mapping".to_owned(),
                                );
                                continue;
                            };
                            let pname = yaml_str(entry, "name").unwrap_or("<unnamed>");
                            let tpl = yaml_str(entry, "default_template").or(global_default);
                            if let Some(tpl_name) = tpl {
                                if !template_names.contains(tpl_name) {
                                    errors.push(format!(
                                        "projects.yml: project {pname} references unknown default_template {tpl_name:?}"
                                    ));
                                }
                            } else {
                                errors.push(format!(
                                    "projects.yml: project {pname} missing default_template"
                                ));
                            }
                            if let Some(snap_tpl) = yaml_str(entry, "snapshot_template")
                                && !template_names.contains(snap_tpl)
                            {
                                errors.push(format!(
                                    "projects.yml: project {pname} references unknown snapshot_template {snap_tpl:?}"
                                ));
                            }
                            validate_config_files(
                                &canonical_root,
                                "projects.yml",
                                &format!("project {pname}"),
                                entry,
                                &mut errors,
                            );
                            for script_field in ["setup", "resume"] {
                                if let Some(script) = yaml_str(entry, script_field)
                                    && let Err(reason) = validate_shell_script_syntax(script)
                                {
                                    errors.push(format!(
                                        "projects.yml: project {pname} {script_field} script has invalid shell syntax: {reason}"
                                    ));
                                }
                            }
                        }
                    }
                    if let Some(rules) = yaml_seq(map, "project_rules") {
                        for item in rules {
                            let Some(entry) = item.as_mapping() else {
                                errors.push(
                                    "projects.yml: project_rule entry must be a mapping".to_owned(),
                                );
                                continue;
                            };
                            let owner = yaml_str(entry, "owner").unwrap_or("<unnamed>");
                            let tpl = yaml_str(entry, "default_template").or(global_default);
                            if let Some(tpl_name) = tpl
                                && !template_names.contains(tpl_name)
                            {
                                errors.push(format!(
                                    "projects.yml: project_rule {owner} references unknown default_template {tpl_name:?}"
                                ));
                            }
                        }
                    }
                    validated_files.push("projects.yml".to_owned());
                }
                None => errors.push("projects.yml must be a YAML mapping".to_owned()),
            },
            Err(err) => errors.push(err.to_string()),
        }
    }

    let rules = load_starlark_rules(&canonical_root, dir, &mut errors)?;
    let mut violations = Vec::new();
    if !rules.is_empty() {
        for tpl_json in &resolved_templates {
            violations.extend(starlark_policy::check_template_rules(
                &rules,
                tpl_json,
                &routes_json,
            ));
        }
    }

    let ok = errors.is_empty() && violations.is_empty();
    Ok(InspectReport {
        ok,
        validated_files,
        templates_checked,
        routes_checked,
        projects_checked,
        rules_loaded: rules.len(),
        errors,
        violations,
        resolved_templates,
    })
}

fn load_starlark_rules(
    canonical_root: &Path,
    dir: &Path,
    errors: &mut Vec<String>,
) -> Result<Vec<RuleSource>> {
    let rules_dir = dir.join("rules");
    if !rules_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    for entry in
        fs::read_dir(&rules_dir).with_context(|| format!("reading {}", rules_dir.display()))?
    {
        let path = entry?.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("star") {
            paths.push(path);
        }
    }
    paths.sort();

    let mut rules = Vec::new();
    for path in paths {
        let canonical = match path.canonicalize() {
            Ok(p) => p,
            Err(err) => {
                errors.push(format!("rules file {}: {err}", path.display()));
                continue;
            }
        };
        if !canonical.starts_with(canonical_root) {
            errors.push(format!("rule file escapes catalog root: {}", path.display()));
            continue;
        }
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("rule")
            .to_owned();
        let source = fs::read_to_string(&canonical)
            .with_context(|| format!("reading rule {}", path.display()))?;
        rules.push(RuleSource { name, source });
    }
    Ok(rules)
}

fn load_template_composed(canonical_root: &Path, path: &Path, rel: &str) -> Result<YamlValue> {
    let canonical = confine_path(canonical_root, path)?;
    let mut stack = vec![canonical.clone()];
    let raw = load_yaml_checked(&canonical, rel)?;
    resolve_yaml_composition(canonical_root, &canonical, raw, &mut stack, true)
}

fn confine_path(canonical_root: &Path, target: &Path) -> Result<PathBuf> {
    let canonical = target
        .canonicalize()
        .with_context(|| format!("resolving catalog file {}", target.display()))?;
    ensure!(
        canonical.starts_with(canonical_root),
        "Catalog include/extends path escapes catalog root: {}",
        target.display()
    );
    ensure!(
        canonical.is_file(),
        "Catalog include/extends target is not a file: {}",
        target.display()
    );
    Ok(canonical)
}

fn resolve_include_target(
    canonical_root: &Path,
    current_file: &Path,
    raw_ref: &str,
) -> Result<PathBuf> {
    let trimmed = raw_ref.trim();
    ensure!(
        !trimmed.is_empty() && !trimmed.contains('\0'),
        "Invalid include/extends path: {raw_ref:?}"
    );
    ensure!(
        !trimmed.starts_with('/') && !trimmed.starts_with('\\'),
        "Include/extends path must be relative: {raw_ref:?}"
    );
    let base_dir = current_file.parent().unwrap_or(canonical_root);
    let candidate = base_dir.join(trimmed);
    if candidate.exists() {
        return confine_path(canonical_root, &candidate);
    }
    if !trimmed.starts_with('.') {
        let from_root = canonical_root.join(trimmed);
        if from_root.exists() {
            return confine_path(canonical_root, &from_root);
        }
    }
    let mut normalized = base_dir.to_path_buf();
    for comp in Path::new(trimmed).components() {
        match comp {
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            std::path::Component::CurDir => {}
            std::path::Component::Normal(p) => normalized.push(p),
            _ => bail!("Include/extends path escapes catalog root: {raw_ref:?}"),
        }
    }
    if !normalized.starts_with(canonical_root) {
        bail!("Include/extends path escapes catalog root: {raw_ref:?}");
    }
    bail!("Included catalog file not found: {raw_ref:?}");
}

fn resolve_yaml_composition(
    canonical_root: &Path,
    current_file: &Path,
    value: YamlValue,
    stack: &mut Vec<PathBuf>,
    allow_extends: bool,
) -> Result<YamlValue> {
    match value {
        YamlValue::Mapping(mut map) => {
            let extends_key = YamlValue::String("extends".to_owned());
            let mut base_map: Option<Mapping> = None;
            if allow_extends && let Some(ext_val) = map.remove(&extends_key) {
                let paths = extract_path_list(&ext_val, "extends")?;
                let mut acc = Mapping::new();
                for p in paths {
                    let target = resolve_include_target(canonical_root, current_file, &p)?;
                    if stack.contains(&target) {
                        bail!("Include cycle detected: {} -> {}", current_file.display(), p);
                    }
                    stack.push(target.clone());
                    let rel = target
                        .strip_prefix(canonical_root)
                        .unwrap_or(&target)
                        .display()
                        .to_string();
                    let loaded = load_yaml_checked(&target, &rel)?;
                    let resolved =
                        resolve_yaml_composition(canonical_root, &target, loaded, stack, true)?;
                    stack.pop();
                    let Some(parent_map) = resolved.as_mapping() else {
                        bail!("extends target {p:?} must be a YAML mapping");
                    };
                    acc = deep_merge_mappings(acc, parent_map.clone());
                }
                base_map = Some(acc);
            }

            let include_key = YamlValue::String("$include".to_owned());
            if let Some(inc_val) = map.remove(&include_key) {
                let paths = extract_path_list(&inc_val, "$include")?;
                let has_siblings = !map.is_empty() || base_map.is_some();
                if paths.len() == 1 && !has_siblings {
                    let p = &paths[0];
                    let target = resolve_include_target(canonical_root, current_file, p)?;
                    if stack.contains(&target) {
                        bail!("Include cycle detected: {} -> {}", current_file.display(), p);
                    }
                    stack.push(target.clone());
                    let rel = target
                        .strip_prefix(canonical_root)
                        .unwrap_or(&target)
                        .display()
                        .to_string();
                    let loaded = load_yaml_checked(&target, &rel)?;
                    let resolved =
                        resolve_yaml_composition(canonical_root, &target, loaded, stack, false)?;
                    stack.pop();
                    return Ok(resolved);
                }

                let mut inc_acc = Mapping::new();
                for p in paths {
                    let target = resolve_include_target(canonical_root, current_file, &p)?;
                    if stack.contains(&target) {
                        bail!("Include cycle detected: {} -> {}", current_file.display(), p);
                    }
                    stack.push(target.clone());
                    let rel = target
                        .strip_prefix(canonical_root)
                        .unwrap_or(&target)
                        .display()
                        .to_string();
                    let loaded = load_yaml_checked(&target, &rel)?;
                    let resolved =
                        resolve_yaml_composition(canonical_root, &target, loaded, stack, false)?;
                    stack.pop();
                    let Some(inc_map) = resolved.as_mapping() else {
                        bail!(
                            "$include target {p:?} must be a YAML mapping when merged with sibling keys"
                        );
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
                let rv = resolve_yaml_composition(canonical_root, current_file, v, stack, false)?;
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
                out.push(resolve_yaml_composition(
                    canonical_root,
                    current_file,
                    item,
                    stack,
                    false,
                )?);
            }
            Ok(YamlValue::Sequence(out))
        }
        other => Ok(other),
    }
}

fn extract_path_list(val: &YamlValue, directive: &str) -> Result<Vec<String>> {
    match val {
        YamlValue::String(s) => Ok(vec![s.clone()]),
        YamlValue::Sequence(seq) if !seq.is_empty() => {
            let mut out = Vec::with_capacity(seq.len());
            for item in seq {
                let Some(s) = item.as_str() else {
                    bail!("{directive} list entries must be strings");
                };
                out.push(s.to_owned());
            }
            Ok(out)
        }
        _ => bail!("{directive} must be a relative path string or non-empty list of paths"),
    }
}

fn validate_template(
    canonical_root: &Path,
    map: &Mapping,
    rel: &str,
    routes: &BTreeMap<String, BTreeSet<String>>,
    seen_names: &mut BTreeSet<String>,
    templates_meta: &mut BTreeMap<String, TemplateMeta>,
    errors: &mut Vec<String>,
) {
    let Some(name) = yaml_str(map, "name") else {
        errors.push(format!("{rel} missing required field: name"));
        return;
    };
    if !seen_names.insert(name.to_owned()) {
        errors.push(format!("{rel} duplicates template name {name:?}"));
    }

    let scope = yaml_str(map, "scope").unwrap_or("reusable");
    if !ALLOWED_SCOPES.contains(&scope) {
        errors.push(format!("{rel} has invalid scope {scope:?}"));
    }

    let mut allowed_projects: BTreeSet<String> = yaml_string_list(map, "allowed_projects")
        .into_iter()
        .collect();
    if (scope == "project-pinned" || yaml_str(map, "compartment").is_none())
        && let Some(p) = yaml_str(map, "project")
    {
        allowed_projects.insert(p.to_owned());
    }

    let mut allowed_compartments: BTreeSet<String> = yaml_string_list(map, "allowed_compartments")
        .into_iter()
        .collect();
    if let Some(c) = yaml_str(map, "compartment") {
        allowed_compartments.insert(c.to_owned());
    }

    if scope == "project-pinned" && allowed_projects.is_empty() {
        errors.push(format!(
            "{rel} is project-pinned but missing project or allowed_projects"
        ));
    }
    if scope == "compartment-pinned" && allowed_compartments.is_empty() {
        errors.push(format!(
            "{rel} is compartment-pinned but missing compartment or allowed_compartments"
        ));
    }

    let harnesses = yaml_string_list(map, "harnesses");
    let legacy_harness = yaml_str(map, "harness");
    if harnesses.is_empty() && legacy_harness.is_none() {
        errors.push(format!("{rel} missing required field: harnesses (or harness)"));
    }
    for h in &harnesses {
        if !SUPPORTED_HARNESSES.contains(&h.as_str()) {
            errors.push(format!("{rel} lists unsupported harness {h:?}"));
        }
    }
    if let Some(h) = legacy_harness
        && !SUPPORTED_HARNESSES.contains(&h)
    {
        errors.push(format!("{rel} has unsupported harness {h:?}"));
    }

    validate_template_agents_md(canonical_root, rel, name, map, errors);
    validate_template_skills(canonical_root, rel, name, map, errors);
    validate_config_files(canonical_root, rel, &format!("template {name}"), map, errors);
    let local_files_dir = canonical_root.join("templates").join(name).join("files");
    if local_files_dir.is_dir() {
        validate_config_files_dir(
            canonical_root,
            &local_files_dir,
            &format!("{rel} (templates/{name}/files)"),
            errors,
        );
    }

    let grants_inference = yaml_mapping(map, "grants").and_then(|g| yaml_mapping(g, "inference"));
    let inference = yaml_mapping(map, "inference").or(grants_inference);
    if map.contains_key(YamlValue::String("inference".to_owned()))
        && yaml_mapping(map, "inference").is_none()
    {
        errors.push(format!("{rel} inference must be a mapping"));
    }

    let policy = inference
        .and_then(|inf| yaml_str(inf, "policy"))
        .or_else(|| yaml_str(map, "inference_policy"));
    let Some(policy) = policy else {
        errors.push(format!(
            "{rel} missing required field: inference.policy (or inference_policy)"
        ));
        return;
    };

    let default_model = inference
        .and_then(|inf| {
            inf.get(YamlValue::String("default".to_owned())).and_then(|v| {
                if let Some(m) = v.as_mapping() {
                    if let Some(thinking) = yaml_str(m, "thinking")
                        && !ALLOWED_THINKING.contains(&thinking)
                    {
                        errors.push(format!(
                            "{rel} inference.default.thinking must be one of {} (got {thinking:?})",
                            ALLOWED_THINKING.join(", ")
                        ));
                    }
                    yaml_str(m, "model")
                } else {
                    v.as_str().map(str::trim).filter(|s| !s.is_empty())
                }
            })
        })
        .or_else(|| yaml_str(map, "default_model"))
        .or_else(|| yaml_str(map, "model"));
    if default_model.is_none() {
        errors.push(format!(
            "{rel} missing required field: inference.default.model (or model)"
        ));
    }

    let mut template_routes = inference
        .map(|inf| yaml_string_list(inf, "routes"))
        .unwrap_or_default();
    if template_routes.is_empty() {
        template_routes = yaml_string_list(map, "model_routes");
    }
    if let Some(legacy_route) = yaml_str(map, "model_route")
        && !template_routes.iter().any(|r| r == legacy_route)
    {
        template_routes.push(legacy_route.to_owned());
    }
    if template_routes.is_empty() {
        errors.push(format!(
            "{rel} missing required field: inference.routes (or model_route)"
        ));
    }

    if !routes.is_empty() {
        for route_name in &template_routes {
            match routes.get(route_name) {
                None => errors.push(format!(
                    "{rel} references unknown model route {route_name:?}"
                )),
                Some(route_policies)
                    if !route_policies.is_empty() && !route_policies.contains(policy) =>
                {
                    errors.push(format!(
                        "{rel} requires policy {policy:?} but route {route_name:?} lacks it"
                    ));
                }
                Some(_) => {}
            }
        }
    }

    let mut grants_gh_token = false;
    if let Some(grants_val) = map.get(YamlValue::String("grants".to_owned())) {
        if let Some(grants_map) = grants_val.as_mapping() {
            if let Some(env_val) = grants_map.get(YamlValue::String("env".to_owned())) {
                match env_val.as_mapping() {
                    Some(env_map) => {
                        for (k, v) in env_map {
                            let var_name = k.as_str().unwrap_or("<non-string>");
                            if var_name == "GH_TOKEN" && !v.is_null() {
                                grants_gh_token = true;
                            }
                            match v.as_mapping() {
                                Some(entry) => {
                                    if entry
                                        .contains_key(YamlValue::String("requestable".to_owned()))
                                    {
                                        errors.push(format!(
                                            "{rel} grants.env.{var_name} cannot declare requestable"
                                        ));
                                    }
                                    if let Some(conn) = yaml_str(entry, "connection")
                                        && !valid_connection_slug(conn)
                                    {
                                        errors.push(format!(
                                            "{rel} grants.env.{var_name}.connection must be a valid connection slug (got {conn:?})"
                                        ));
                                    }
                                    if let Some(repos_val) =
                                        entry.get(YamlValue::String("repositories".to_owned()))
                                    {
                                        match repos_val.as_sequence() {
                                            Some(repos) => {
                                                for (idx, repo) in repos.iter().enumerate() {
                                                    let valid = repo
                                                        .as_str()
                                                        .is_some_and(valid_repo_slug);
                                                    if !valid {
                                                        errors.push(format!(
                                                            "{rel} grants.env.{var_name}.repositories[{idx}] must be an owner/repo string"
                                                        ));
                                                    }
                                                }
                                            }
                                            None => errors.push(format!(
                                                "{rel} grants.env.{var_name}.repositories must be an array"
                                            )),
                                        }
                                    }
                                }
                                None => errors.push(format!(
                                    "{rel} grants.env.{var_name} must be a mapping"
                                )),
                            }
                        }
                    }
                    None => errors.push(format!("{rel} grants.env must be a mapping")),
                }
            }

            if let Some(mcp_val) = grants_map.get(YamlValue::String("mcp".to_owned())) {
                match mcp_val.as_mapping() {
                    Some(mcp_map) => {
                        for (k, v) in mcp_map {
                            let tk = k.as_str().unwrap_or("<non-string>");
                            match v.as_mapping() {
                                Some(entry) => {
                                    if let Some(conn) = yaml_str(entry, "connection")
                                        && !valid_connection_slug(conn)
                                    {
                                        errors.push(format!(
                                            "{rel} grants.mcp.{tk}.connection must be a valid connection slug (got {conn:?})"
                                        ));
                                    }
                                    if let Some(url) = yaml_str(entry, "upstream_url")
                                        && !valid_http_url(url)
                                    {
                                        errors.push(format!(
                                            "{rel} grants.mcp.{tk}.upstream_url must be a valid URL (got {url:?})"
                                        ));
                                    }
                                    if let Some(hdrs_val) =
                                        entry.get(YamlValue::String("upstream_headers".to_owned()))
                                        && !hdrs_val.is_null()
                                    {
                                        match hdrs_val.as_mapping() {
                                            Some(hdrs_map) => {
                                                for (hk, hv) in hdrs_map {
                                                    let Some(hname) = hk.as_str() else {
                                                        errors.push(format!(
                                                            "{rel} grants.mcp.{tk}.upstream_headers keys must be strings"
                                                        ));
                                                        continue;
                                                    };
                                                    if !valid_static_upstream_header_name(hname) {
                                                        errors.push(format!(
                                                            "{rel} grants.mcp.{tk}.upstream_headers contains invalid or disallowed header name {hname:?}"
                                                        ));
                                                    }
                                                    match hv.as_str() {
                                                        Some(hval)
                                                            if valid_static_upstream_header_value(
                                                                hval,
                                                            ) => {}
                                                        _ => errors.push(format!(
                                                            "{rel} grants.mcp.{tk}.upstream_headers.{hname} must be a non-empty single-line string"
                                                        )),
                                                    }
                                                }
                                            }
                                            None => errors.push(format!(
                                                "{rel} grants.mcp.{tk}.upstream_headers must be a mapping"
                                            )),
                                        }
                                    }
                                    if let Some(exp_val) = entry.get(YamlValue::String("exposure".to_owned()))
                                        && !exp_val.is_null()
                                    {
                                        match exp_val.as_str().map(|s| s.trim().to_ascii_lowercase()) {
                                            Some(ref s) if s == "direct" || s == "progressive" => {}
                                            _ => errors.push(format!(
                                                "{rel} grants.mcp.{tk}.exposure must be 'direct' or 'progressive'"
                                            )),
                                        }
                                    }
                                    if let Some(direct_val) = entry.get(YamlValue::String("direct".to_owned()))
                                        && !direct_val.is_null()
                                        && !direct_val.is_bool()
                                    {
                                        errors.push(format!(
                                            "{rel} grants.mcp.{tk}.direct must be a boolean"
                                        ));
                                    }
                                    for field in ["granted", "requestable"] {
                                        for action in yaml_string_list(entry, field) {
                                            if FORBIDDEN_CEILING_ACTIONS.contains(&action.as_str())
                                            {
                                                errors.push(format!(
                                                    "{rel} grants.mcp.{tk}.{field} includes forbidden ceiling action {action:?}"
                                                ));
                                            }
                                        }
                                    }
                                }
                                None => errors.push(format!(
                                    "{rel} grants.mcp.{tk} must be a mapping"
                                )),
                            }
                        }
                    }
                    None => errors.push(format!("{rel} grants.mcp must be a mapping")),
                }
            }
        } else if let Some(grants_seq) = grants_val.as_sequence() {
            for item in grants_seq {
                if let Some(entry) = item.as_mapping() {
                    for action in yaml_string_list(entry, "actions") {
                        if FORBIDDEN_CEILING_ACTIONS.contains(&action.as_str()) {
                            errors.push(format!(
                                "{rel} grant includes forbidden ceiling action {action:?}"
                            ));
                        }
                    }
                }
            }
        } else {
            errors.push(format!("{rel} grants must be a mapping"));
        }
    }

    templates_meta.insert(
        name.to_owned(),
        TemplateMeta {
            scope: scope.to_owned(),
            allowed_projects,
            allowed_compartments,
            policy: policy.to_owned(),
            routes: template_routes,
            grants_gh_token,
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn validate_project_template_ref(
    rel: &str,
    project_name: &str,
    compartment: Option<&str>,
    policy: Option<&str>,
    tpl_name: &str,
    field: &str,
    templates_meta: &BTreeMap<String, TemplateMeta>,
    routes: &BTreeMap<String, BTreeSet<String>>,
    errors: &mut Vec<String>,
) {
    let Some(meta) = templates_meta.get(tpl_name) else {
        errors.push(format!(
            "{rel}: project {project_name} references unknown {field} {tpl_name:?}"
        ));
        return;
    };
    if !meta.allowed_projects.is_empty() && !meta.allowed_projects.contains(project_name) {
        errors.push(format!(
            "{rel}: project {project_name} {field} {tpl_name:?} is pinned to other projects"
        ));
    }
    if let Some(comp) = compartment
        && !meta.allowed_compartments.is_empty()
        && !meta.allowed_compartments.contains(comp)
    {
        errors.push(format!(
            "{rel}: project {project_name} {field} {tpl_name:?} is not allowed in compartment {comp:?}"
        ));
    }
    if policy == Some("usa-no-train") && meta.policy == "unrestricted" {
        if meta.scope != "reusable" {
            errors.push(format!(
                "{rel}: project {project_name} requires usa-no-train but non-reusable {field} {tpl_name:?} is unrestricted"
            ));
        } else if !routes.is_empty()
            && !meta
                .routes
                .iter()
                .any(|r| routes.get(r).is_some_and(|p| p.contains("usa-no-train")))
        {
            errors.push(format!(
                "{rel}: project {project_name} requires usa-no-train but {field} {tpl_name:?} has no usa-no-train routes"
            ));
        }
    }
}

fn validate_template_agents_md(
    canonical_root: &Path,
    rel: &str,
    name: &str,
    map: &Mapping,
    errors: &mut Vec<String>,
) {
    let key = YamlValue::String("agents_md".to_owned());
    let Some(val) = map.get(&key) else {
        let conventional = canonical_root.join("templates").join(name).join("AGENTS.md");
        if conventional.is_file() {
            errors.push(format!(
                "{rel}: templates/{name}/AGENTS.md exists on disk but agents_md is not declared in {rel}"
            ));
        }
        return;
    };
    if val.is_null() {
        return;
    }
    let Some(declared) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
        errors.push(format!("{rel}: agents_md must be a non-empty string path"));
        return;
    };
    let candidate = canonical_root.join(declared);
    match candidate.canonicalize() {
        Ok(target) => {
            if !target.starts_with(canonical_root) {
                errors.push(format!(
                    "{rel}: agents_md path escapes catalog root: {declared}"
                ));
            } else if !target.is_file() || fs::metadata(&target).is_ok_and(|m| m.len() == 0) {
                errors.push(format!(
                    "{rel}: agents_md file missing or empty: {declared}"
                ));
            }
        }
        Err(_) => {
            if declared.starts_with('/') || Path::new(declared).components().any(|c| matches!(c, std::path::Component::ParentDir)) {
                errors.push(format!(
                    "{rel}: agents_md path escapes catalog root: {declared}"
                ));
            } else {
                errors.push(format!(
                    "{rel}: agents_md file missing or empty: {declared}"
                ));
            }
        }
    }
}

fn validate_template_skills(
    canonical_root: &Path,
    rel: &str,
    name: &str,
    map: &Mapping,
    errors: &mut Vec<String>,
) {
    let local_skills_dir = canonical_root.join("templates").join(name).join("skills");
    if local_skills_dir.is_dir() {
        validate_local_skills_dir(
            &local_skills_dir,
            &format!("{rel} (templates/{name}/skills)"),
            errors,
        );
    }

    let key = YamlValue::String("skills".to_owned());
    let Some(skills_val) = map.get(&key) else {
        return;
    };
    let Some(skills) = skills_val.as_sequence() else {
        errors.push(format!("{rel}: skills must be an array"));
        return;
    };
    for (idx, item) in skills.iter().enumerate() {
        let Some(entry) = item.as_mapping() else {
            errors.push(format!("{rel}: skills[{idx}] must be a mapping"));
            continue;
        };
        if let Some(inc) = entry.get(YamlValue::String("include".to_owned())) {
            let valid = inc.as_sequence().is_some_and(|seq| {
                !seq.is_empty()
                    && seq
                        .iter()
                        .all(|s| s.as_str().is_some_and(|t| !t.trim().is_empty()))
            });
            if !valid {
                errors.push(format!(
                    "{rel}: skills[{idx}].include must be a non-empty array of strings"
                ));
            }
        }
        let source = yaml_str(entry, "source");
        let subpath = yaml_str(entry, "path");
        if source.is_none() {
            let Some(subpath) = subpath else {
                errors.push(format!(
                    "{rel}: skills[{idx}] must declare either source or local path"
                ));
                continue;
            };
            let candidate = canonical_root.join(subpath);
            match candidate.canonicalize() {
                Ok(target) => {
                    if !target.starts_with(canonical_root) {
                        errors.push(format!(
                            "{rel}: skills[{idx}].path escapes catalog root: {subpath}"
                        ));
                    } else if !target.is_dir() {
                        errors.push(format!(
                            "{rel}: skills[{idx}].path directory does not exist: {subpath}"
                        ));
                    } else {
                        validate_local_skills_dir(
                            &target,
                            &format!("{rel}: skills[{idx}] ({subpath})"),
                            errors,
                        );
                    }
                }
                Err(_) => {
                    if subpath.starts_with('/') || Path::new(subpath).components().any(|c| matches!(c, std::path::Component::ParentDir)) {
                        errors.push(format!(
                            "{rel}: skills[{idx}].path escapes catalog root: {subpath}"
                        ));
                    } else {
                        errors.push(format!(
                            "{rel}: skills[{idx}].path directory does not exist: {subpath}"
                        ));
                    }
                }
            }
        } else if let Some(src) = source {
            if !valid_https_url(src) {
                errors.push(format!(
                    "{rel}: skills[{idx}].source must be a valid https:// URL (got {src:?})"
                ));
            }
            if let Some(subpath) = subpath
                && (subpath.starts_with('/') || subpath.split('/').any(|seg| seg == ".."))
            {
                errors.push(format!(
                    "{rel}: skills[{idx}].path must be a clean relative path (got {subpath:?})"
                ));
            }
        }
    }
}

fn validate_local_skills_dir(dir: &Path, label: &str, errors: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    children.sort();
    if children.is_empty() {
        errors.push(format!(
            "{label}: local skills directory has no skill subdirectories"
        ));
        return;
    }
    for child in children {
        let slug = child
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if !valid_skill_slug(slug) {
            errors.push(format!("{label}: invalid skill directory name {slug:?}"));
        }
        let skill_md = child.join("SKILL.md");
        if !skill_md.is_file() || fs::metadata(&skill_md).is_ok_and(|m| m.len() == 0) {
            errors.push(format!(
                "{label}: skill {slug:?} is missing non-empty SKILL.md"
            ));
        }
    }
}

fn validate_config_files(
    canonical_root: &Path,
    rel: &str,
    label: &str,
    map: &Mapping,
    errors: &mut Vec<String>,
) {
    let key = YamlValue::String("files".to_owned());
    let Some(files_val) = map.get(&key) else {
        return;
    };
    if files_val.is_null() {
        return;
    }
    let Some(files_map) = files_val.as_mapping() else {
        errors.push(format!("{rel}: {label} files must be a mapping"));
        return;
    };
    for (k, v) in files_map {
        let Some(dest) = k.as_str() else {
            errors.push(format!("{rel}: {label} files keys must be strings"));
            continue;
        };
        if !valid_config_file_dest_path(dest) {
            errors.push(format!(
                "{rel}: {label} files destination path is invalid: {dest:?}"
            ));
            continue;
        }
        let Some(src) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            errors.push(format!(
                "{rel}: {label} files[{dest:?}] must be a non-empty catalog-relative path"
            ));
            continue;
        };
        let candidate = canonical_root.join(src);
        match candidate.canonicalize() {
            Ok(target) => {
                if !target.starts_with(canonical_root) {
                    errors.push(format!(
                        "{rel}: {label} files[{dest:?}] path escapes catalog root: {src}"
                    ));
                } else if !target.is_file() {
                    errors.push(format!(
                        "{rel}: {label} files[{dest:?}] target is not a file: {src}"
                    ));
                }
            }
            Err(_) => {
                if src.starts_with('/')
                    || Path::new(src)
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    errors.push(format!(
                        "{rel}: {label} files[{dest:?}] path escapes catalog root: {src}"
                    ));
                } else {
                    errors.push(format!(
                        "{rel}: {label} files[{dest:?}] file missing: {src}"
                    ));
                }
            }
        }
    }
}

fn validate_config_files_dir(
    canonical_root: &Path,
    dir: &Path,
    label: &str,
    errors: &mut Vec<String>,
) {
    validate_config_files_dir_rec(canonical_root, dir, dir, label, errors);
}

fn validate_config_files_dir_rec(
    canonical_root: &Path,
    base_dir: &Path,
    cur_dir: &Path,
    label: &str,
    errors: &mut Vec<String>,
) {
    let Ok(entries) = fs::read_dir(cur_dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        match path.canonicalize() {
            Ok(target) => {
                if !target.starts_with(canonical_root) {
                    errors.push(format!(
                        "{label}: file escapes catalog root: {}",
                        path.display()
                    ));
                    continue;
                }
                if target.is_dir() {
                    validate_config_files_dir_rec(canonical_root, base_dir, &path, label, errors);
                } else if target.is_file() {
                    let rel = path
                        .strip_prefix(base_dir)
                        .ok()
                        .and_then(|p| p.to_str())
                        .unwrap_or("");
                    if !valid_config_file_dest_path(rel) {
                        errors.push(format!(
                            "{label}: invalid config file relative path: {rel:?}"
                        ));
                    }
                }
            }
            Err(_) => {
                errors.push(format!(
                    "{label}: unreadable or broken symlink: {}",
                    path.display()
                ));
            }
        }
    }
}

fn valid_connection_slug(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    if !(bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit()) {
        return false;
    }
    let mut prev_hyphen = false;
    for &b in bytes {
        if b == b'-' {
            if prev_hyphen {
                return false;
            }
            prev_hyphen = true;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_hyphen = false;
        } else {
            return false;
        }
    }
    true
}

fn valid_repo_slug(s: &str) -> bool {
    let Some((owner, repo)) = s.split_once('/') else {
        return false;
    };
    !repo.contains('/') && valid_github_owner(owner) && valid_github_repo(repo)
}

fn valid_skill_slug(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_https_url(s: &str) -> bool {
    s.strip_prefix("https://")
        .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/') && !rest.chars().any(char::is_whitespace))
}

fn valid_http_url(s: &str) -> bool {
    s.strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/') && !rest.chars().any(char::is_whitespace))
}

fn valid_github_repo_url(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://github.com/") else {
        return false;
    };
    let trimmed = rest.strip_suffix(".git").unwrap_or(rest);
    valid_repo_slug(trimmed)
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let wlen = word.len();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let idx = start + pos;
        let before_ok = idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        let after_idx = idx + wlen;
        let after_ok = after_idx == bytes.len()
            || !(bytes[after_idx].is_ascii_alphanumeric() || bytes[after_idx] == b'_');
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn load_yaml_checked(path: &Path, rel: &str) -> Result<YamlValue> {
    let raw = fs::read_to_string(path).with_context(|| format!("reading {rel}"))?;
    if let Some(kind) = detect_plaintext_secret(&raw) {
        bail!("Secret pattern ({kind}) detected in {rel}");
    }
    serde_yaml_ng::from_str::<YamlValue>(&raw).with_context(|| format!("Invalid YAML in {rel}"))
}

fn yaml_str<'a>(map: &'a Mapping, key: &str) -> Option<&'a str> {
    map.get(YamlValue::String(key.to_owned()))
        .and_then(YamlValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn yaml_mapping<'a>(map: &'a Mapping, key: &str) -> Option<&'a Mapping> {
    map.get(YamlValue::String(key.to_owned()))
        .and_then(YamlValue::as_mapping)
}

fn yaml_seq<'a>(map: &'a Mapping, key: &str) -> Option<&'a [YamlValue]> {
    map.get(YamlValue::String(key.to_owned()))
        .and_then(YamlValue::as_sequence)
        .map(Vec::as_slice)
}

fn yaml_string_list(map: &Mapping, key: &str) -> Vec<String> {
    yaml_seq(map, key)
        .map(|seq| {
            seq.iter()
                .filter_map(YamlValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn validate_shell_script_syntax(script: &str) -> Result<(), String> {
    if let Some(first_line) = script.lines().next()
        && let Some(shebang) = first_line.strip_prefix("#!")
    {
        let interp = shebang.trim();
        let is_sh = interp.ends_with("/sh")
            || interp.ends_with(" sh")
            || interp.ends_with("/bash")
            || interp.ends_with(" bash");
        if !is_sh {
            return Ok(());
        }
    }

    let mut child = Command::new("/bin/sh")
        .arg("-n")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to run /bin/sh -n: {err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes());
    }
    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed waiting for /bin/sh -n: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(if err.is_empty() {
            format!("exit {}", output.status.code().unwrap_or(1))
        } else {
            err
        })
    }
}
