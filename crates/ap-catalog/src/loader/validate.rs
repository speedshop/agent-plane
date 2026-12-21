use crate::starlark_policy::{self, RuleSource};
use crate::types::{CatalogError, CatalogSnapshot, Template, fnmatch};
use serde_json::Value as JsonValue;
use std::collections::BTreeMap;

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

pub(super) fn validate_snapshot(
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
