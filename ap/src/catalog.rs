use crate::starlark_policy::{self, PolicyViolation, RuleSource};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value as JsonValue;
use serde_yaml_ng::{Mapping, Value as YamlValue};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
};

const SUPPORTED_HARNESSES: &[&str] = &["pi", "claude", "codex", "agy"];
const ALLOWED_SCOPES: &[&str] = &["reusable", "project-pinned", "compartment-pinned"];
const FORBIDDEN_CEILING_ACTIONS: &[&str] = &[
    "merge",
    "deploy",
    "delete",
    "admin",
    "disclose_static_credential",
];

pub enum CatalogCommand {
    Validate { dir: PathBuf },
    Check { dir: PathBuf, json: bool },
}

pub fn run(command: CatalogCommand) -> Result<ExitCode> {
    match command {
        CatalogCommand::Validate { dir } => run_validate(&dir),
        CatalogCommand::Check { dir, json } => run_check(&dir, json),
    }
}

struct CatalogCheckReport {
    validated_files: Vec<&'static str>,
    templates_checked: usize,
    rules_loaded: usize,
    errors: Vec<String>,
    violations: Vec<PolicyViolation>,
}

fn run_validate(dir: &Path) -> Result<ExitCode> {
    let report = inspect_catalog(dir)?;

    if report.errors.is_empty() && report.violations.is_empty() {
        let summary = if report.validated_files.is_empty() {
            format!("Validated {} templates.\n", report.templates_checked)
        } else {
            format!(
                "Validated {}, and {} templates.\n",
                report.validated_files.join(", "),
                report.templates_checked
            )
        };
        let mut stdout = io::stdout().lock();
        stdout.write_all(summary.as_bytes())?;
        Ok(ExitCode::SUCCESS)
    } else {
        let mut stderr = io::stderr().lock();
        for err in &report.errors {
            writeln!(stderr, "ERROR: {err}")?;
        }
        for v in &report.violations {
            writeln!(
                stderr,
                "FAIL template {:?} violated rule {:?}: {}",
                v.template, v.rule, v.message
            )?;
        }
        writeln!(
            stderr,
            "Catalog validation failed with {} error(s).",
            report.errors.len() + report.violations.len()
        )?;
        Ok(ExitCode::FAILURE)
    }
}

fn run_check(dir: &Path, json: bool) -> Result<ExitCode> {
    let report = inspect_catalog(dir)?;
    let ok = report.errors.is_empty() && report.violations.is_empty();

    if json {
        let payload = serde_json::json!({
            "ok": ok,
            "templates_checked": report.templates_checked,
            "rules_loaded": report.rules_loaded,
            "violations": report.violations,
            "errors": report.errors,
        });
        let mut stdout = io::stdout().lock();
        serde_json::to_writer_pretty(&mut stdout, &payload)?;
        stdout.write_all(b"\n")?;
        return Ok(if ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    if ok {
        let mut stdout = io::stdout().lock();
        writeln!(
            stdout,
            "OK: checked {} template(s) against {} rule(s).",
            report.templates_checked, report.rules_loaded
        )?;
        Ok(ExitCode::SUCCESS)
    } else {
        let mut stderr = io::stderr().lock();
        for err in &report.errors {
            writeln!(stderr, "ERROR: {err}")?;
        }
        for v in &report.violations {
            if let Some(field) = &v.field {
                writeln!(
                    stderr,
                    "FAIL template {:?} violated rule {:?} (field {}): {}",
                    v.template, v.rule, field, v.message
                )?;
            } else {
                writeln!(
                    stderr,
                    "FAIL template {:?} violated rule {:?}: {}",
                    v.template, v.rule, v.message
                )?;
            }
        }
        Ok(ExitCode::FAILURE)
    }
}

fn inspect_catalog(dir: &Path) -> Result<CatalogCheckReport> {
    ensure!(
        dir.is_dir(),
        "catalog directory does not exist: {}",
        dir.display()
    );
    let canonical_root = dir
        .canonicalize()
        .with_context(|| format!("canonicalizing catalog directory {}", dir.display()))?;

    let mut errors: Vec<String> = Vec::new();
    let mut validated_files: Vec<&'static str> = Vec::new();

    // 1. Optional routes.yml
    let mut routes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut routes_json = JsonValue::Object(serde_json::Map::new());
    let routes_path = dir.join("routes.yml");
    if routes_path.is_file() {
        match load_yaml_checked(&routes_path, "routes.yml") {
            Ok(doc) => match doc.as_mapping() {
                Some(map) if !map.is_empty() => {
                    for (k, v) in map {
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
                    validated_files.push("routes.yml");
                }
                _ => errors.push("routes.yml must be a non-empty YAML mapping".to_owned()),
            },
            Err(err) => errors.push(err.to_string()),
        }
    }

    // 2. Optional models.yml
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
                    validated_files.push("models.yml");
                }
                None => errors.push("models.yml must define a models array".to_owned()),
            },
            Err(err) => errors.push(err.to_string()),
        }
    }

    // 3. Templates in templates/*.{yml,yaml} (with $include and extends resolution)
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
                    validate_template(map, &rel, &routes, &mut template_names, &mut errors);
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

    // 4a. Optional repo_rules.yml (or repo_rules.yaml)
    let mut global_default_owned: Option<String> = None;
    let mut repo_rules_entries: Vec<(String, String, Option<String>)> = Vec::new();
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
                    let rules_seq = yaml_seq(map, "rules").or_else(|| yaml_seq(map, "project_rules"));
                    if let Some(rules) = rules_seq {
                        for item in rules {
                            let Some(entry) = item.as_mapping() else {
                                errors.push(format!("{rr_label}: rule entry must be a mapping"));
                                continue;
                            };
                            let owner = yaml_str(entry, "owner").unwrap_or("<unnamed>").to_owned();
                            let tpl = yaml_str(entry, "default_template")
                                .map(str::to_owned)
                                .or_else(|| global_default_owned.clone());
                            repo_rules_entries.push((rr_label.to_owned(), owner, tpl));
                        }
                    }
                    validated_files.push(rr_label);
                }
                None => errors.push(format!("{rr_label} must be a YAML mapping")),
            },
            Err(err) => errors.push(err.to_string()),
        }
    }

    // 4b. Optional projects/<slug>/project.{yml,yaml} folders
    let projects_dir = dir.join("projects");
    let mut project_refs_to_check: Vec<(String, String, Option<String>, Option<String>)> = Vec::new();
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

            match load_template_composed(&canonical_root, &proj_file, &rel) {
                Ok(doc) => match doc.as_mapping() {
                    Some(map) => {
                        let pname = yaml_str(map, "name").unwrap_or(slug.as_str()).to_owned();
                        let compartment = yaml_str(map, "compartment").map(str::to_owned);
                        if compartment.as_deref().unwrap_or("").is_empty() {
                            errors.push(format!("{rel}: project {pname} missing compartment"));
                        }

                        let mut inline_tpl_name: Option<String> = None;
                        if let Some(tpl_val) = map.get(YamlValue::String("template".to_owned()))
                            && !tpl_val.is_null()
                        {
                            match tpl_val.as_mapping() {
                                Some(raw_tpl) => {
                                    let mut tpl_map = raw_tpl.clone();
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
                                        && yaml_string_list(&tpl_map, "allowed_projects").is_empty()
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
                                    validate_template(
                                        &tpl_map,
                                        &rel,
                                        &routes,
                                        &mut template_names,
                                        &mut errors,
                                    );
                                    templates_checked += 1;
                                    if let Ok(val) =
                                        serde_json::to_value(YamlValue::Mapping(tpl_map))
                                    {
                                        resolved_templates.push(val);
                                    }
                                }
                                None => errors.push(format!("{rel}: template must be a YAML mapping")),
                            }
                        }

                        // Extra project-pinned templates under projects/<slug>/templates/*.{yml,yaml}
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
                                                && yaml_string_list(&t_map, "allowed_compartments")
                                                    .is_empty()
                                            {
                                                t_map.insert(
                                                    YamlValue::String("compartment".to_owned()),
                                                    YamlValue::String(comp.clone()),
                                                );
                                            }
                                            validate_template(
                                                &t_map,
                                                &t_rel,
                                                &routes,
                                                &mut template_names,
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
                        project_refs_to_check.push((rel.clone(), pname.clone(), default_tpl, snap_tpl));

                        for script_field in ["setup", "resume"] {
                            let script_body = if let Some(inline) = yaml_str(map, script_field) {
                                Some(inline.to_owned())
                            } else {
                                let script_file = proj_dir.join(script_field);
                                if script_file.is_file() {
                                    fs::read_to_string(&script_file).ok()
                                } else {
                                    None
                                }
                            };
                            if let Some(script) = script_body
                                && let Err(reason) = validate_shell_script_syntax(&script)
                            {
                                errors.push(format!(
                                    "{rel}: project {pname} {script_field} script has invalid shell syntax: {reason}"
                                ));
                            }
                        }
                    }
                    None => errors.push(format!("{rel} must be a YAML mapping")),
                },
                Err(err) => errors.push(err.to_string()),
            }
        }
        if found_any_project {
            validated_files.push("projects/");
        }
    }

    if templates_checked == 0 {
        errors.push("No templates found in templates/ or projects/".to_owned());
    }

    for (rel, pname, default_tpl, snap_tpl) in project_refs_to_check {
        if let Some(tpl_name) = default_tpl {
            if !template_names.contains(&tpl_name) {
                errors.push(format!(
                    "{rel}: project {pname} references unknown default_template {tpl_name:?}"
                ));
            }
        } else {
            errors.push(format!("{rel}: project {pname} missing default_template"));
        }
        if let Some(snap_name) = snap_tpl
            && !template_names.contains(&snap_name)
        {
            errors.push(format!(
                "{rel}: project {pname} references unknown snapshot_template {snap_name:?}"
            ));
        }
    }

    for (rr_label, owner, tpl) in repo_rules_entries {
        if let Some(tpl_name) = tpl
            && !template_names.contains(&tpl_name)
        {
            errors.push(format!(
                "{rr_label}: rule {owner} references unknown default_template {tpl_name:?}"
            ));
        }
    }

    // 4c. Optional legacy projects.yml
    let projects_path = dir.join("projects.yml");
    if projects_path.is_file() {
        match load_yaml_checked(&projects_path, "projects.yml") {
            Ok(doc) => match doc.as_mapping() {
                Some(map) => {
                    let global_default = yaml_str(map, "default_template");
                    if let Some(projects) = yaml_seq(map, "projects") {
                        for item in projects {
                            let Some(entry) = item.as_mapping() else {
                                errors.push("projects.yml: project entry must be a mapping".to_owned());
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
                            for script_field in ["setup", "resume"] {
                                if let Some(script) = yaml_str(entry, script_field) {
                                    if let Err(reason) = validate_shell_script_syntax(script) {
                                        errors.push(format!(
                                            "projects.yml: project {pname} {script_field} script has invalid shell syntax: {reason}"
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    if let Some(rules) = yaml_seq(map, "project_rules") {
                        for item in rules {
                            let Some(entry) = item.as_mapping() else {
                                errors.push("projects.yml: project_rule entry must be a mapping".to_owned());
                                continue;
                            };
                            let owner = yaml_str(entry, "owner").unwrap_or("<unnamed>");
                            let tpl = yaml_str(entry, "default_template").or(global_default);
                            if let Some(tpl_name) = tpl {
                                if !template_names.contains(tpl_name) {
                                    errors.push(format!(
                                        "projects.yml: project_rule {owner} references unknown default_template {tpl_name:?}"
                                    ));
                                }
                            }
                        }
                    }
                    validated_files.push("projects.yml");
                }
                None => errors.push("projects.yml must be a YAML mapping".to_owned()),
            },
            Err(err) => errors.push(err.to_string()),
        }
    }

    // 5. Optional Starlark rules in rules/*.star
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

    Ok(CatalogCheckReport {
        validated_files,
        templates_checked,
        rules_loaded: rules.len(),
        errors,
        violations,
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
    for entry in fs::read_dir(&rules_dir)
        .with_context(|| format!("reading {}", rules_dir.display()))?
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
            errors.push(format!(
                "rule file escapes catalog root: {}",
                path.display()
            ));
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

fn load_template_composed(
    canonical_root: &Path,
    path: &Path,
    rel: &str,
) -> Result<YamlValue> {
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
    // Check if it was a path-escape attempt even when non-existent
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
            // 1. Handle top-level `extends` (deep-merge child over parent)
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

            // 2. Handle `$include`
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
                        bail!("$include target {p:?} must be a YAML mapping when merged with sibling keys");
                    };
                    inc_acc = deep_merge_mappings(inc_acc, inc_map.clone());
                }
                base_map = Some(match base_map {
                    Some(existing) => deep_merge_mappings(existing, inc_acc),
                    None => inc_acc,
                });
            }

            // 3. Recursively resolve remaining keys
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

fn deep_merge_mappings(mut base: Mapping, overlay: Mapping) -> Mapping {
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

fn validate_template(
    map: &Mapping,
    rel: &str,
    routes: &BTreeMap<String, BTreeSet<String>>,
    seen_names: &mut BTreeSet<String>,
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

    if scope == "project-pinned"
        && yaml_str(map, "project").is_none()
        && yaml_string_list(map, "allowed_projects").is_empty()
    {
        errors.push(format!(
            "{rel} is project-pinned but missing project or allowed_projects"
        ));
    }
    if scope == "compartment-pinned"
        && yaml_str(map, "compartment").is_none()
        && yaml_string_list(map, "allowed_compartments").is_empty()
    {
        errors.push(format!(
            "{rel} is compartment-pinned but missing compartment or allowed_compartments"
        ));
    }

    // Harnesses (canonical `harnesses: [...]` or legacy `harness: ...`)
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

    // Inference block (canonical `grants.inference` or top-level `inference`) or legacy top-level fields
    let grants_inference = yaml_mapping(map, "grants").and_then(|g| yaml_mapping(g, "inference"));
    let inference = yaml_mapping(map, "inference").or(grants_inference);
    if map.contains_key(YamlValue::String("inference".to_owned())) && yaml_mapping(map, "inference").is_none() {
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
                v.as_mapping()
                    .and_then(|m| yaml_str(m, "model"))
                    .or_else(|| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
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
                Some(route_policies) if !route_policies.is_empty() && !route_policies.contains(policy) => {
                    errors.push(format!(
                        "{rel} requires policy {policy:?} but route {route_name:?} lacks it"
                    ));
                }
                Some(_) => {}
            }
        }
    }

    // Grants: canonical mapping (`grants: { sandbox:, env:, mcp: }`) or legacy list
    if let Some(grants_val) = map.get(YamlValue::String("grants".to_owned())) {
        if let Some(grants_map) = grants_val.as_mapping() {
            if let Some(env_val) = grants_map.get(YamlValue::String("env".to_owned())) {
                match env_val.as_mapping() {
                    Some(env_map) => {
                        for (k, v) in env_map {
                            let var_name = k.as_str().unwrap_or("<non-string>");
                            match v.as_mapping() {
                                Some(entry) => {
                                    if entry.contains_key(YamlValue::String("requestable".to_owned())) {
                                        errors.push(format!(
                                            "{rel} grants.env.{var_name} cannot declare requestable"
                                        ));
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
                                    for field in ["granted", "requestable"] {
                                        for action in yaml_string_list(entry, field) {
                                            if FORBIDDEN_CEILING_ACTIONS.contains(&action.as_str()) {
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
}

fn load_yaml_checked(path: &Path, rel: &str) -> Result<YamlValue> {
    let raw = fs::read_to_string(path).with_context(|| format!("reading {rel}"))?;
    if let Some(kind) = detect_plaintext_secret(&raw) {
        bail!("Secret pattern ({kind}) detected in {rel}");
    }
    serde_yaml_ng::from_str::<YamlValue>(&raw).with_context(|| format!("Invalid YAML in {rel}"))
}

fn detect_plaintext_secret(raw: &str) -> Option<&'static str> {
    if raw.contains("-----BEGIN ") && raw.contains("PRIVATE KEY-----") {
        return Some("PEM private key");
    }
    for token in raw.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '[' | ']' | '{' | '}')) {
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
                && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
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
