#![allow(clippy::result_large_err)]

pub mod harnesses;
pub mod inspect;
pub mod loader;
pub mod network_policy;
pub mod resolver;
pub mod starlark_policy;
pub mod types;

use crate::inspect::inspect_catalog;
use crate::loader::{
    LoadOptions, check_revision, load_catalog, normalize_repository, parse_git_identity,
};
use crate::resolver::{
    DiscoverModelsParams, VerifyBindingParams, check_template_in_snapshot, discover_models,
    preview_models, resolve_project, validate_model_selection, verify_binding,
};
use crate::starlark_policy::RuleSource;
use crate::types::{CatalogError, CatalogSnapshot, ResolvedProject, SerializableRule};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use std::path::Path;

#[derive(Debug, Deserialize)]
pub struct Request {
    pub op: String,
    #[serde(default)]
    pub params: JsonValue,
}

#[derive(Debug, Serialize)]
pub struct Response {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<JsonValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<CatalogError>,
}

impl Response {
    fn success(result: JsonValue) -> Self {
        Self {
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    fn err(error: CatalogError) -> Self {
        Self {
            ok: false,
            result: None,
            error: Some(error),
        }
    }
}

pub fn handle_request(req: Request) -> Response {
    match dispatch(&req.op, &req.params) {
        Ok(val) => Response::success(val),
        Err(err) => Response::err(err),
    }
}

fn dispatch(op: &str, params: &JsonValue) -> Result<JsonValue, CatalogError> {
    match op {
        "load" => {
            let path = req_str(params, "path")?;
            let revision = req_str(params, "revision")?;
            let enforce_starlark_rules = params
                .get("enforce_starlark_rules")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            let validate_scripts = params
                .get("validate_scripts")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            let snap = load_catalog(
                path,
                revision,
                LoadOptions {
                    enforce_starlark_rules,
                    validate_scripts,
                },
            )?;
            serde_json::to_value(snap).map_err(|e| CatalogError::invalid_catalog(e.to_string()))
        }
        "check_revision" => {
            let path = req_str(params, "path")?;
            let git = params.get("git").and_then(JsonValue::as_bool).unwrap_or(false);
            let accepted: Vec<String> = params
                .get("accepted_revisions")
                .and_then(JsonValue::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(JsonValue::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let candidate = params
                .get("candidate")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let (current, superseded) = check_revision(path, git, &accepted, candidate);
            Ok(json!({ "current": current, "superseded": superseded }))
        }
        "resolve_project" => {
            let snapshot: CatalogSnapshot = parse_field(params, "snapshot")?;
            let resolved = resolve_project(
                &snapshot,
                opt_str(params, "repository"),
                opt_str(params, "project"),
                opt_str(params, "visibility"),
                opt_str(params, "template"),
            )?;
            serde_json::to_value(resolved)
                .map_err(|e| CatalogError::invalid_catalog(e.to_string()))
        }
        "discover_models" => {
            let snapshot: CatalogSnapshot = parse_field(params, "snapshot")?;
            let resolved: ResolvedProject = parse_field(params, "resolved")?;
            let active_routes = params.get("active_routes").filter(|v| !v.is_null());
            let discovered_models = params
                .get("discovered_models")
                .and_then(JsonValue::as_array)
                .map(Vec::as_slice);
            let models_dev_entries = params
                .get("models_dev_entries")
                .and_then(JsonValue::as_object);
            let explain = params
                .get("explain")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let apply_starlark_filters = params
                .get("apply_starlark_filters")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            Ok(discover_models(
                &snapshot,
                &resolved,
                DiscoverModelsParams {
                    harness: opt_str(params, "harness"),
                    active_routes,
                    discovered_models,
                    models_dev_entries,
                    explain,
                    apply_starlark_filters,
                },
            ))
        }
        "preview_models" => {
            let snapshot: CatalogSnapshot = parse_field(params, "snapshot")?;
            let template_name = req_str(params, "template_name")?;
            let resolved: Option<ResolvedProject> = match params.get("resolved") {
                None | Some(JsonValue::Null) => None,
                Some(v) => Some(serde_json::from_value(v.clone()).map_err(|e| {
                    CatalogError::invalid_catalog(format!("Invalid resolved project: {e}"))
                })?),
            };
            let active_routes = params.get("active_routes").filter(|v| !v.is_null());
            let discovered_models = params
                .get("discovered_models")
                .and_then(JsonValue::as_array)
                .map(Vec::as_slice);
            let models_dev_entries = params
                .get("models_dev_entries")
                .and_then(JsonValue::as_object);
            let explain = params
                .get("explain")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let apply_starlark_filters = params
                .get("apply_starlark_filters")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            preview_models(
                &snapshot,
                template_name,
                resolved.as_ref(),
                DiscoverModelsParams {
                    harness: opt_str(params, "harness"),
                    active_routes,
                    discovered_models,
                    models_dev_entries,
                    explain,
                    apply_starlark_filters,
                },
            )
        }
        "validate_model_selection" => {
            let snapshot: CatalogSnapshot = parse_field(params, "snapshot")?;
            let resolved: ResolvedProject = parse_field(params, "resolved")?;
            let active_routes = params.get("active_routes").filter(|v| !v.is_null());
            let discovered_models = params
                .get("discovered_models")
                .and_then(JsonValue::as_array)
                .map(Vec::as_slice);
            let models_dev_entries = params
                .get("models_dev_entries")
                .and_then(JsonValue::as_object);
            validate_model_selection(
                &snapshot,
                &resolved,
                opt_str(params, "harness"),
                opt_str(params, "model_id"),
                opt_str(params, "thinking_level"),
                active_routes,
                discovered_models,
                models_dev_entries,
            )
        }
        "verify_binding" => {
            let snapshot: CatalogSnapshot = parse_field(params, "snapshot")?;
            let active_routes = params.get("active_routes").filter(|v| !v.is_null());
            let discovered_models = params
                .get("discovered_models")
                .and_then(JsonValue::as_array)
                .map(Vec::as_slice);
            let enforce_starlark_rules = params
                .get("enforce_starlark_rules")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true);
            let resolved = verify_binding(
                &snapshot,
                VerifyBindingParams {
                    project: opt_str(params, "project"),
                    compartment: opt_str(params, "compartment"),
                    repository: opt_str(params, "repository"),
                    template: opt_str(params, "template"),
                    harness: opt_str(params, "harness"),
                    model_id: opt_str(params, "model_id"),
                    thinking_level: opt_str(params, "thinking_level"),
                    visibility: opt_str(params, "visibility"),
                    active_routes,
                    discovered_models,
                    enforce_starlark_rules,
                },
            )?;
            serde_json::to_value(resolved)
                .map_err(|e| CatalogError::invalid_catalog(e.to_string()))
        }
        "check_template" => {
            if let Some(snap_val) = params.get("snapshot").filter(|v| !v.is_null()) {
                let snapshot: CatalogSnapshot = serde_json::from_value(snap_val.clone())
                    .map_err(|e| CatalogError::invalid_catalog(e.to_string()))?;
                let template_name = req_str(params, "template_name")?;
                let routes = params.get("routes").filter(|v| !v.is_null());
                check_template_in_snapshot(&snapshot, template_name, routes)?;
                Ok(json!({ "ok": true, "violations": [] }))
            } else {
                let rules: Vec<SerializableRule> = parse_field(params, "rules")?;
                let template = params
                    .get("template")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let routes = params
                    .get("routes")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let rule_sources: Vec<RuleSource> = rules.iter().map(RuleSource::from).collect();
                let violations =
                    starlark_policy::check_template_rules(&rule_sources, &template, &routes);
                let ok = violations.is_empty();
                Ok(json!({ "ok": ok, "violations": violations }))
            }
        }
        "filter_models" => {
            let rules: Vec<SerializableRule> = parse_field(params, "rules")?;
            let context = params
                .get("context")
                .or_else(|| params.get("template"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let routes = params
                .get("routes")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let models: Vec<JsonValue> = params
                .get("models")
                .and_then(JsonValue::as_array)
                .cloned()
                .unwrap_or_default();
            let rule_sources: Vec<RuleSource> = rules.iter().map(RuleSource::from).collect();
            match starlark_policy::filter_models_rules(&rule_sources, &models, &context, &routes) {
                Ok(kept) => Ok(json!({ "ok": true, "models": kept })),
                Err(err) => Ok(json!({ "ok": false, "error": err })),
            }
        }
        "rank_surfaces" => {
            let rules: Vec<SerializableRule> = parse_field(params, "rules")?;
            let request = params
                .get("request")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let surfaces: Vec<JsonValue> = params
                .get("surfaces")
                .and_then(JsonValue::as_array)
                .cloned()
                .unwrap_or_default();
            let rule_sources: Vec<RuleSource> = rules.iter().map(RuleSource::from).collect();
            match starlark_policy::rank_surfaces_rules(&rule_sources, &request, &surfaces) {
                Ok(ranked) => Ok(json!({ "ok": true, "surfaces": ranked })),
                Err(err) => Ok(json!({ "ok": false, "error": err })),
            }
        }
        "parse_git_identity" => {
            let raw = match params.get("raw") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) => Some(s.as_str()),
                Some(_) => {
                    return Err(CatalogError::invalid_catalog(
                        "Git identity must be a string",
                    ));
                }
            };
            let parsed = parse_git_identity(raw)?;
            Ok(parsed.unwrap_or(JsonValue::Null))
        }
        "normalize_repository" => {
            let raw = match params.get("raw") {
                Some(JsonValue::String(s)) => s.as_str(),
                _ => {
                    return Err(CatalogError::invalid_repository("Repository is required"));
                }
            };
            let norm = normalize_repository(raw)?;
            Ok(JsonValue::String(norm))
        }
        "harnesses" => serde_json::to_value(harnesses::HARNESS_DESCRIPTORS)
            .map_err(|e| CatalogError::invalid_catalog(e.to_string())),
        "inspect" => {
            let dir = req_str(params, "dir")?;
            let report = inspect_catalog(Path::new(dir))
                .map_err(|e| CatalogError::invalid_catalog(e.to_string()))?;
            serde_json::to_value(report).map_err(|e| CatalogError::invalid_catalog(e.to_string()))
        }
        other => Err(CatalogError::invalid_catalog(format!(
            "Unknown ap-catalog operation: {other}"
        ))),
    }
}

fn req_str<'a>(params: &'a JsonValue, key: &str) -> Result<&'a str, CatalogError> {
    params
        .get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| CatalogError::invalid_catalog(format!("Missing required parameter: {key}")))
}

fn opt_str<'a>(params: &'a JsonValue, key: &str) -> Option<&'a str> {
    params.get(key).and_then(JsonValue::as_str)
}

fn parse_field<T: serde::de::DeserializeOwned>(
    params: &JsonValue,
    key: &str,
) -> Result<T, CatalogError> {
    let val = params
        .get(key)
        .ok_or_else(|| CatalogError::invalid_catalog(format!("Missing required parameter: {key}")))?;
    serde_json::from_value(val.clone())
        .map_err(|e| CatalogError::invalid_catalog(format!("Invalid parameter {key}: {e}")))
}
