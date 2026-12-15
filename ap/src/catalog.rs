use anyhow::{Context, Result, bail, ensure};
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
}

impl CatalogCommand {
    pub fn parse(args: &[String]) -> Result<Self> {
        match args {
            [sub] if sub == "validate" => Ok(Self::Validate {
                dir: PathBuf::from("."),
            }),
            [sub, dir] if sub == "validate" && !dir.starts_with('-') => Ok(Self::Validate {
                dir: PathBuf::from(dir),
            }),
            _ => bail!("Usage: ap catalog validate [DIR]"),
        }
    }
}

pub fn run(command: CatalogCommand) -> Result<ExitCode> {
    match command {
        CatalogCommand::Validate { dir } => run_validate(&dir),
    }
}

fn run_validate(dir: &Path) -> Result<ExitCode> {
    ensure!(
        dir.is_dir(),
        "catalog directory does not exist: {}",
        dir.display()
    );

    let mut errors: Vec<String> = Vec::new();
    let mut validated_files: Vec<&str> = Vec::new();

    // 1. Optional routes.yml
    let mut routes: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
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

    // 3. Templates in templates/*.{yml,yaml}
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

    if template_files.is_empty() {
        errors.push("No templates found in templates/".to_owned());
    }

    let mut template_names: BTreeSet<String> = BTreeSet::new();
    for path in &template_files {
        let rel = path
            .strip_prefix(dir)
            .unwrap_or(path)
            .display()
            .to_string();
        match load_yaml_checked(path, &rel) {
            Ok(doc) => match doc.as_mapping() {
                Some(map) => {
                    validate_template(map, &rel, &routes, &mut template_names, &mut errors);
                }
                None => errors.push(format!("{rel} must be a YAML mapping")),
            },
            Err(err) => errors.push(err.to_string()),
        }
    }

    // 4. Optional projects.yml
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

    if errors.is_empty() {
        let summary = if validated_files.is_empty() {
            format!("Validated {} templates.\n", template_files.len())
        } else {
            format!(
                "Validated {}, and {} templates.\n",
                validated_files.join(", "),
                template_files.len()
            )
        };
        let mut stdout = io::stdout().lock();
        stdout.write_all(summary.as_bytes())?;
        Ok(ExitCode::SUCCESS)
    } else {
        let mut stderr = io::stderr().lock();
        for err in &errors {
            writeln!(stderr, "ERROR: {err}")?;
        }
        writeln!(
            stderr,
            "Catalog validation failed with {} error(s).",
            errors.len()
        )?;
        Ok(ExitCode::FAILURE)
    }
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

    // Inference block (canonical) or legacy top-level fields
    let inference = yaml_mapping(map, "inference");
    if map.contains_key(YamlValue::String("inference".to_owned())) && inference.is_none() {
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
