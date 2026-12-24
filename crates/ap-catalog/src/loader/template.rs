use super::{normalize_string_list, opt_str, validate_optional_script};
use crate::network_policy::{default_policy, parse_network_policy};
use crate::types::{
    ALLOWED_SCOPES, CatalogError, SUPPORTED_HARNESSES, Template, fnmatch, valid_catalog_rel_path,
    valid_config_file_dest_path, valid_static_upstream_header_name,
    valid_static_upstream_header_value,
};
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use std::collections::{BTreeMap, HashSet};

pub(super) fn build_template(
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

    let singular_project =
        if scope == "project-pinned" || data.get("compartment").is_none_or(JsonValue::is_null) {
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
    let files = parse_config_files(data.get("files"), &format!("Template {name}"))?;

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
        files,
        lifecycle,
        setup_script,
    })
}

pub(super) fn parse_config_files(
    raw: Option<&JsonValue>,
    label: &str,
) -> Result<BTreeMap<String, String>, CatalogError> {
    let Some(raw) = raw else {
        return Ok(BTreeMap::new());
    };
    if raw.is_null() {
        return Ok(BTreeMap::new());
    }
    let Some(map) = raw.as_object() else {
        return Err(CatalogError::invalid_catalog(format!(
            "{label} files must be a mapping"
        )));
    };
    let mut out = BTreeMap::new();
    for (dest, val) in map {
        if !valid_config_file_dest_path(dest) {
            return Err(CatalogError::invalid_catalog(format!(
                "{label} files destination path is invalid: {dest:?}"
            )));
        }
        let Some(src) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(CatalogError::invalid_catalog(format!(
                "{label} files[{dest:?}] must be a non-empty catalog-relative path"
            )));
        };
        if !valid_catalog_rel_path(src) {
            return Err(CatalogError::invalid_catalog(format!(
                "{label} files[{dest:?}] path escapes catalog root or is invalid: {src:?}"
            )));
        }
        out.insert(dest.clone(), src.to_owned());
    }
    Ok(out)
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

            if let Some(mcp_val) = grants.get_mut("mcp")
                && !mcp_val.is_null()
            {
                let Some(mcp_map) = mcp_val.as_object_mut() else {
                    return Err(CatalogError::invalid_catalog(format!(
                        "Template {template_name} grants.mcp must be a mapping"
                    )));
                };
                for (toolkit, entry) in mcp_map.iter_mut() {
                    let Some(entry_map) = entry.as_object_mut() else {
                        return Err(CatalogError::invalid_catalog(format!(
                            "Template {template_name} grants.mcp.{toolkit} must be a mapping"
                        )));
                    };
                    let mut explicit_exposure: Option<String> = None;
                    if let Some(exp_val) = entry_map.get("exposure")
                        && !exp_val.is_null()
                    {
                        let Some(exp_str) = exp_val.as_str() else {
                            return Err(CatalogError::invalid_catalog(format!(
                                "Template {template_name} grants.mcp.{toolkit}.exposure must be 'direct' or 'progressive'"
                            )));
                        };
                        let normalized = exp_str.trim().to_ascii_lowercase();
                        if normalized != "direct" && normalized != "progressive" {
                            return Err(CatalogError::invalid_catalog(format!(
                                "Template {template_name} grants.mcp.{toolkit}.exposure must be 'direct' or 'progressive'"
                            )));
                        }
                        explicit_exposure = Some(normalized);
                    }
                    if let Some(direct_val) = entry_map.get("direct")
                        && !direct_val.is_null()
                    {
                        let Some(direct_bool) = direct_val.as_bool() else {
                            return Err(CatalogError::invalid_catalog(format!(
                                "Template {template_name} grants.mcp.{toolkit}.direct must be a boolean"
                            )));
                        };
                        let from_direct = if direct_bool { "direct" } else { "progressive" };
                        if let Some(ref exp) = explicit_exposure
                            && exp != from_direct
                        {
                            return Err(CatalogError::invalid_catalog(format!(
                                "Template {template_name} grants.mcp.{toolkit} has conflicting exposure ({exp}) and direct ({direct_bool})"
                            )));
                        }
                        explicit_exposure = Some(from_direct.to_owned());
                    }
                    if let Some(exp) = explicit_exposure {
                        entry_map.insert("exposure".to_owned(), JsonValue::String(exp));
                    }
                    if let Some(hdrs_val) = entry_map.get("upstream_headers")
                        && !hdrs_val.is_null()
                    {
                        let Some(hdrs_map) = hdrs_val.as_object() else {
                            return Err(CatalogError::invalid_catalog(format!(
                                "Template {template_name} grants.mcp.{toolkit}.upstream_headers must be a mapping"
                            )));
                        };
                        for (hname, hv) in hdrs_map {
                            if !valid_static_upstream_header_name(hname) {
                                return Err(CatalogError::invalid_catalog(format!(
                                    "Template {template_name} grants.mcp.{toolkit}.upstream_headers contains invalid or disallowed header name {hname:?}"
                                )));
                            }
                            let Some(hval) = hv.as_str() else {
                                return Err(CatalogError::invalid_catalog(format!(
                                    "Template {template_name} grants.mcp.{toolkit}.upstream_headers.{hname} must be a non-empty single-line string"
                                )));
                            };
                            if !valid_static_upstream_header_value(hval) {
                                return Err(CatalogError::invalid_catalog(format!(
                                    "Template {template_name} grants.mcp.{toolkit}.upstream_headers.{hname} must be a non-empty single-line string"
                                )));
                            }
                        }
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
            sandbox.insert("granted".to_owned(), json!({ "network": default_policy() }));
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
