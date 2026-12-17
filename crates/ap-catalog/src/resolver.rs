use crate::loader::{normalize_repository, route_accepts};
use crate::starlark_policy::{self, RuleSource};
use crate::types::{
    CatalogError, CatalogSnapshot, DEFAULT_THINKING_LEVEL, DEFAULT_THINKING_LEVELS,
    DeclaredProject, ProjectRule, ResolvedProject, SUPPORTED_HARNESSES, Template,
};
use serde_json::{Map as JsonMap, Value as JsonValue, json};
use std::collections::BTreeMap;

pub fn effective_inference_policy(project_policy: Option<&str>, template_policy: Option<&str>) -> String {
    let proj = project_policy
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unrestricted");
    let tpl = template_policy
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unrestricted");
    if proj == "unrestricted" {
        tpl.to_owned()
    } else {
        proj.to_owned()
    }
}

pub fn resolve_project(
    snapshot: &CatalogSnapshot,
    repository: Option<&str>,
    project: Option<&str>,
    visibility: Option<&str>,
    template: Option<&str>,
) -> Result<ResolvedProject, CatalogError> {
    if let Some(vis) = visibility
        && !crate::types::ALLOWED_VISIBILITIES.contains(&vis)
    {
        return Err(CatalogError::invalid_repository(
            "Visibility must be public or private",
        ));
    }

    let mut effective_repo = repository;
    let repo_blank = effective_repo.is_none_or(|s| s.trim().is_empty());
    let proj_blank = project.is_none_or(|s| s.trim().is_empty());

    if project == Some("scratch") || effective_repo == Some("scratch") || (repo_blank && proj_blank) {
        let Some(declared) = snapshot.projects.get("scratch") else {
            return Err(CatalogError::unknown_project(
                "Scratch project is not declared in catalog",
            ));
        };
        return build_resolved(snapshot, declared, "declared", template);
    }

    if let Some(proj_name) = project.filter(|s| !s.is_empty()) {
        if let Some(declared) = snapshot.projects.get(proj_name) {
            if let Some(repo) = effective_repo.filter(|s| !s.is_empty()) {
                if declared.repositories.is_empty() {
                    if repo != declared.name {
                        return Err(CatalogError::unmatched_repository(format!(
                            "Project {proj_name} declares no repositories"
                        )));
                    }
                } else {
                    let slug = normalize_repository(repo)?;
                    if !declared.repositories.iter().any(|r| r == &slug) {
                        return Err(CatalogError::unmatched_repository(format!(
                            "Repository {slug} does not belong to project {proj_name}"
                        )));
                    }
                }
            }
            return build_resolved(snapshot, declared, "declared", template);
        }

        if effective_repo.is_none_or(|s| s.is_empty()) {
            if proj_name.contains('/') {
                effective_repo = Some(proj_name);
            } else {
                return Err(CatalogError::unknown_project(format!(
                    "Unknown project: {proj_name}"
                )));
            }
        } else {
            let slug = normalize_repository(effective_repo.unwrap())?;
            let normalized_project = if proj_name.contains('/') {
                normalize_repository(proj_name)?
            } else {
                proj_name.to_owned()
            };
            if normalized_project != slug {
                return Err(CatalogError::unknown_project(format!(
                    "Unknown project: {proj_name}"
                )));
            }
        }
    }

    let slug = normalize_repository(effective_repo.unwrap_or(""))?;
    if let Some(declared) = snapshot
        .projects
        .get(&slug)
        .or_else(|| {
            snapshot
                .projects
                .values()
                .find(|p| p.repositories.len() == 1 && p.repositories[0] == slug)
        })
        .or_else(|| {
            snapshot
                .projects
                .values()
                .find(|p| p.repositories.iter().any(|r| r == &slug))
        })
    {
        return build_resolved(snapshot, declared, "declared", template);
    }

    let owner = slug.split('/').next().unwrap_or("");
    let Some(rule) = match_rule(&snapshot.project_rules, owner, visibility) else {
        return Err(CatalogError::unmatched_repository(format!(
            "Repository {slug} matched no declared project or project rule"
        )));
    };

    let tpl = select_template(
        snapshot,
        &rule.default_template,
        template,
        &slug,
        &rule.compartment,
    )?;

    Ok(ResolvedProject {
        name: Some(slug.clone()),
        title: Some(slug.clone()),
        compartment: Some(rule.compartment.clone()),
        inference_policy: rule.inference_policy.clone(),
        default_template: rule.default_template.clone(),
        snapshot_template: rule.snapshot_template.clone(),
        repositories: vec![slug],
        setup_script: tpl.setup_script.clone(),
        resume_script: None,
        git_author: rule.git_author.clone(),
        source: "rule".to_owned(),
        template: tpl,
        policy_revision: snapshot.resolved_revision.clone(),
    })
}

fn build_resolved(
    snapshot: &CatalogSnapshot,
    declared: &DeclaredProject,
    source: &str,
    requested_template: Option<&str>,
) -> Result<ResolvedProject, CatalogError> {
    let tpl = select_template(
        snapshot,
        &declared.default_template,
        requested_template,
        &declared.name,
        &declared.compartment,
    )?;
    let git_author = declared
        .git_author
        .clone()
        .or_else(|| inherited_rule_git_author(snapshot, declared));

    Ok(ResolvedProject {
        name: Some(declared.name.clone()),
        title: Some(declared.title.clone()),
        compartment: Some(declared.compartment.clone()),
        inference_policy: declared.inference_policy.clone(),
        default_template: declared.default_template.clone(),
        snapshot_template: declared.snapshot_template.clone(),
        repositories: declared.repositories.clone(),
        setup_script: declared
            .setup_script
            .clone()
            .or_else(|| tpl.setup_script.clone()),
        resume_script: declared.resume_script.clone(),
        git_author,
        source: source.to_owned(),
        template: tpl,
        policy_revision: snapshot.resolved_revision.clone(),
    })
}

fn select_template(
    snapshot: &CatalogSnapshot,
    default_name: &str,
    requested_template: Option<&str>,
    project: &str,
    compartment: &str,
) -> Result<Template, CatalogError> {
    let name = requested_template
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(default_name);
    let Some(tpl) = snapshot.templates.get(name) else {
        return Err(CatalogError::template_not_allowed(format!(
            "Unknown template: {name}"
        )));
    };
    if !tpl.allowed_for(project, compartment) {
        return Err(CatalogError::template_not_allowed(format!(
            "Template {name} is not allowed for project {project} in compartment {compartment}"
        )));
    }
    Ok(tpl.clone())
}

fn inherited_rule_git_author(
    snapshot: &CatalogSnapshot,
    declared: &DeclaredProject,
) -> Option<String> {
    let repo = declared.repositories.first()?;
    if repo.trim().is_empty() {
        return None;
    }
    let owner = repo.split('/').next()?;
    match_rule(&snapshot.project_rules, owner, None).and_then(|r| r.git_author.clone())
}

fn match_rule<'a>(
    rules: &'a [ProjectRule],
    owner: &str,
    visibility: Option<&str>,
) -> Option<&'a ProjectRule> {
    rules.iter().find(|rule| {
        let owner_match = rule.owner == "*" || rule.owner.eq_ignore_ascii_case(owner);
        if !owner_match {
            return false;
        }
        match &rule.visibility {
            None => true,
            Some(v) => visibility == Some(v.as_str()),
        }
    })
}

pub fn build_active_routes_map(
    snapshot: &CatalogSnapshot,
    active_routes: Option<&JsonValue>,
) -> BTreeMap<String, JsonValue> {
    let mut out = snapshot.routes.clone();
    let Some(active) = active_routes.filter(|v| !v.is_null()) else {
        return out;
    };
    match active {
        JsonValue::Object(map) => {
            for (name, entry) in map {
                let Some(entry_map) = entry.as_object() else {
                    continue;
                };
                let mut merged = snapshot
                    .routes
                    .get(name)
                    .and_then(JsonValue::as_object)
                    .cloned()
                    .unwrap_or_default();
                for (k, v) in entry_map {
                    merged.insert(k.clone(), v.clone());
                }
                out.insert(name.clone(), JsonValue::Object(merged));
            }
        }
        JsonValue::Array(arr) => {
            for entry in arr {
                let Some(entry_map) = entry.as_object() else {
                    continue;
                };
                let Some(name) = entry_map
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.trim().is_empty())
                else {
                    continue;
                };
                let mut merged = snapshot
                    .routes
                    .get(name)
                    .and_then(JsonValue::as_object)
                    .cloned()
                    .unwrap_or_default();
                for (k, v) in entry_map {
                    merged.insert(k.clone(), v.clone());
                }
                out.insert(name.to_owned(), JsonValue::Object(merged));
            }
        }
        _ => {}
    }
    out
}

fn effective_models(
    snapshot: &CatalogSnapshot,
    discovered_models: Option<&[JsonValue]>,
) -> Vec<JsonValue> {
    let Some(discovered) = discovered_models else {
        return snapshot.models.clone();
    };
    let mut catalog_by_key: BTreeMap<(String, String), &JsonValue> = BTreeMap::new();
    let mut catalog_by_id: BTreeMap<String, &JsonValue> = BTreeMap::new();
    for entry in &snapshot.models {
        if let Some(id) = entry.get("id").and_then(JsonValue::as_str) {
            let route = entry
                .get("route")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_owned();
            catalog_by_key.insert((id.to_owned(), route), entry);
            catalog_by_id.entry(id.to_owned()).or_insert(entry);
        }
    }

    let mut merged = Vec::new();
    let mut seen_keys = std::collections::HashSet::new();
    for item in discovered {
        let Some(map) = item.as_object() else {
            continue;
        };
        let Some(id) = map.get("id").and_then(JsonValue::as_str).filter(|s| !s.trim().is_empty())
        else {
            continue;
        };
        let route = map
            .get("route")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_owned();
        let key = (id.to_owned(), route.clone());
        if !seen_keys.insert(key.clone()) {
            continue;
        }
        let mut combined = catalog_by_key
            .get(&key)
            .or_else(|| catalog_by_id.get(id))
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        for (k, v) in map {
            if !v.is_null() {
                combined.insert(k.clone(), v.clone());
            }
        }
        merged.push(JsonValue::Object(combined));
    }

    for entry in &snapshot.models {
        let Some(id) = entry.get("id").and_then(JsonValue::as_str) else {
            continue;
        };
        let route = entry
            .get("route")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_owned();
        if seen_keys.insert((id.to_owned(), route)) {
            merged.push(entry.clone());
        }
    }

    merged
}

fn route_priority(route: Option<&JsonValue>) -> usize {
    route
        .and_then(|r| r.get("priority"))
        .and_then(JsonValue::as_u64)
        .map(|p| p as usize)
        .unwrap_or(100)
}

fn extract_reasoning_options(val: &JsonValue) -> Vec<String> {
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        if let Some(s) = item.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                out.push(trimmed.to_owned());
            }
        } else if let Some(obj) = item.as_object() {
            let kind = obj.get("type").and_then(JsonValue::as_str);
            if kind.is_some() && kind != Some("effort") {
                continue;
            }
            if let Some(vals) = obj.get("values").and_then(JsonValue::as_array) {
                for v in vals {
                    if let Some(s) = v.as_str() {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                            out.push(trimmed.to_owned());
                        }
                    }
                }
            }
        }
    }
    out
}

fn model_thinking_levels(entry: &JsonValue) -> Vec<String> {
    if let Some(JsonValue::Array(arr)) = entry.get("thinking_levels") {
        let levels: Vec<String> = arr
            .iter()
            .filter_map(JsonValue::as_str)
            .map(str::to_owned)
            .collect();
        if !levels.is_empty() {
            return levels;
        }
    }
    DEFAULT_THINKING_LEVELS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn resolve_default_thinking_level(tpl: &Template, supported: &[String]) -> String {
    if let Some(def) = &tpl.default_thinking_level
        && supported.iter().any(|s| s == def)
    {
        return def.clone();
    }
    if supported.iter().any(|s| s == DEFAULT_THINKING_LEVEL) {
        return DEFAULT_THINKING_LEVEL.to_owned();
    }
    supported
        .first()
        .cloned()
        .unwrap_or_else(|| DEFAULT_THINKING_LEVEL.to_owned())
}

fn effective_harnesses(entry: &JsonValue, route: Option<&JsonValue>) -> Vec<String> {
    let model_h: Vec<String> = entry
        .get("harnesses")
        .and_then(JsonValue::as_array)
        .map(|a| {
            a.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let route_h: Vec<String> = route
        .and_then(|r| r.get("allowed_harnesses"))
        .and_then(JsonValue::as_array)
        .map(|a| {
            a.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    if !model_h.is_empty() && !route_h.is_empty() {
        model_h
            .into_iter()
            .filter(|h| route_h.contains(h))
            .collect()
    } else if !model_h.is_empty() {
        model_h
    } else if !route_h.is_empty() {
        route_h
    } else {
        SUPPORTED_HARNESSES
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    }
}

#[derive(Debug, Default)]
pub struct DiscoverModelsParams<'a> {
    pub harness: Option<&'a str>,
    pub active_routes: Option<&'a JsonValue>,
    pub discovered_models: Option<&'a [JsonValue]>,
    pub models_dev_entries: Option<&'a JsonMap<String, JsonValue>>,
    pub explain: bool,
    pub apply_starlark_filters: bool,
}

pub fn discover_models(
    snapshot: &CatalogSnapshot,
    resolved: &ResolvedProject,
    params: DiscoverModelsParams<'_>,
) -> JsonValue {
    let tpl = &resolved.template;
    let policy = effective_inference_policy(
        Some(&resolved.inference_policy),
        Some(&tpl.inference_policy),
    );
    let routes_map = build_active_routes_map(snapshot, params.active_routes);
    let models_list = effective_models(snapshot, params.discovered_models);

    struct Candidate<'a> {
        entry: &'a JsonValue,
        route_name: Option<String>,
        route: Option<&'a JsonValue>,
        priority: usize,
        index: usize,
    }

    let mut candidates_by_id: BTreeMap<String, Candidate<'_>> = BTreeMap::new();
    let mut excluded_candidates: Vec<(String, JsonValue)> = Vec::new();
    let mut excluded_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

    let mut record_excluded = |id: &str, route_name: Option<&str>, reason: &str| {
        if params.explain && excluded_ids.insert(id.to_owned()) {
            excluded_candidates.push((
                id.to_owned(),
                json!({ "id": id, "route": route_name, "reason": reason }),
            ));
        }
    };

    for (index, entry) in models_list.iter().enumerate() {
        let model_id = entry.get("id").and_then(JsonValue::as_str).unwrap_or("");
        let route_name = entry.get("route").and_then(JsonValue::as_str);

        if !tpl.allows_model(model_id) {
            record_excluded(model_id, route_name, "not_in_model_set");
            continue;
        }
        if let Some(h) = params.harness
            && !tpl.allows_harness(h)
        {
            record_excluded(model_id, route_name, "harness_not_in_template");
            continue;
        }
        if let Some(h) = params.harness
            && let Some(JsonValue::Array(eh)) = entry.get("harnesses")
            && !eh.is_empty()
            && !eh.iter().any(|x| x.as_str() == Some(h))
        {
            record_excluded(model_id, route_name, "harness_not_allowed_for_model");
            continue;
        }
        if !tpl.allows_route(route_name) {
            record_excluded(model_id, route_name, "route_not_in_template");
            continue;
        }

        let route = route_name.and_then(|rn| routes_map.get(rn));
        if (!routes_map.is_empty() || params.active_routes.is_some())
            && !route.is_some_and(|r| route_accepts(r, &policy, params.harness))
        {
            record_excluded(model_id, route_name, "route_rejected_harness_or_policy");
            continue;
        }

        if params.harness.is_none() && !tpl.harnesses.is_empty() {
            let eff = effective_harnesses(entry, route);
            if !eff.iter().any(|h| tpl.harnesses.contains(h)) {
                record_excluded(model_id, route_name, "harness_not_in_template");
                continue;
            }
        }

        let priority = tpl
            .route_rank(route_name)
            .unwrap_or_else(|| route_priority(route));
        let replace = match candidates_by_id.get(model_id) {
            None => true,
            Some(existing) => priority < existing.priority,
        };
        if replace {
            candidates_by_id.insert(
                model_id.to_owned(),
                Candidate {
                    entry,
                    route_name: route_name.map(str::to_owned),
                    route,
                    priority,
                    index,
                },
            );
        }
    }

    if params.explain {
        excluded_candidates.retain(|(id, _)| !candidates_by_id.contains_key(id));
    }

    let mut ordered: Vec<Candidate<'_>> = candidates_by_id.into_values().collect();
    ordered.sort_by_key(|c| (c.priority, c.index));

    let mut available_models: Vec<JsonValue> = ordered
        .into_iter()
        .map(|item| {
            let entry = item.entry;
            let route = item.route;
            let provider = route
                .and_then(|r| r.get("provider").or_else(|| r.get("inference_provider")))
                .and_then(JsonValue::as_str);
            let id_str = entry.get("id").and_then(JsonValue::as_str).unwrap_or("");

            let enriched_meta = params.models_dev_entries.and_then(|m| {
                let key = format!("{}:{id_str}", provider.unwrap_or(""));
                m.get(&key).or_else(|| m.get(id_str)).and_then(JsonValue::as_object)
            });

            let explicit_thinking = entry
                .get("thinking_levels")
                .and_then(JsonValue::as_array)
                .is_some_and(|a| !a.is_empty());
            let thinking_levels: Vec<String> = if explicit_thinking {
                model_thinking_levels(entry)
            } else {
                let from_dev = enriched_meta
                    .and_then(|m| m.get("reasoning_options"))
                    .map(extract_reasoning_options)
                    .unwrap_or_default();
                if !from_dev.is_empty() {
                    from_dev
                } else {
                    model_thinking_levels(entry)
                }
            };

            let eff_h = effective_harnesses(entry, route);
            let final_h: Vec<String> = if tpl.harnesses.is_empty() {
                eff_h
            } else {
                eff_h
                    .into_iter()
                    .filter(|h| tpl.harnesses.contains(h))
                    .collect()
            };

            let tags = entry
                .get("tags")
                .and_then(JsonValue::as_array)
                .cloned()
                .unwrap_or_default();

            let mut model_map = JsonMap::new();
            model_map.insert("id".to_owned(), JsonValue::String(id_str.to_owned()));
            model_map.insert(
                "route".to_owned(),
                item.route_name
                    .map(JsonValue::String)
                    .unwrap_or(JsonValue::Null),
            );
            model_map.insert(
                "provider".to_owned(),
                provider
                    .map(|p| JsonValue::String(p.to_owned()))
                    .unwrap_or(JsonValue::Null),
            );
            model_map.insert(
                "billing".to_owned(),
                route
                    .and_then(|r| r.get("billing"))
                    .cloned()
                    .unwrap_or(JsonValue::Null),
            );
            model_map.insert("priority".to_owned(), JsonValue::from(item.priority as u64));
            model_map.insert("harnesses".to_owned(), json!(final_h));
            model_map.insert("thinking_levels".to_owned(), json!(thinking_levels));
            model_map.insert("tags".to_owned(), JsonValue::Array(tags));

            if let Some(meta) = enriched_meta {
                for (k, v) in meta {
                    model_map.insert(k.clone(), v.clone());
                }
            }
            JsonValue::Object(model_map)
        })
        .collect();

    let mut excluded: Vec<JsonValue> = if params.explain {
        excluded_candidates.into_iter().map(|(_, v)| v).collect()
    } else {
        Vec::new()
    };

    if params.apply_starlark_filters && !snapshot.rules.is_empty() && !available_models.is_empty() {
        let mut context = snapshot
            .raw_templates
            .get(&tpl.name)
            .and_then(JsonValue::as_object)
            .cloned()
            .unwrap_or_else(|| {
                let mut m = JsonMap::new();
                m.insert("name".to_owned(), JsonValue::String(tpl.name.clone()));
                m
            });
        if let Some(comp) = &resolved.compartment {
            context
                .entry("compartment".to_owned())
                .or_insert_with(|| JsonValue::String(comp.clone()));
        }
        if let Some(proj) = &resolved.name {
            context
                .entry("project".to_owned())
                .or_insert_with(|| JsonValue::String(proj.clone()));
        }
        context
            .entry("inference_policy".to_owned())
            .or_insert_with(|| JsonValue::String(policy.clone()));
        let context_val = JsonValue::Object(context);

        let routes_json = JsonValue::Object(
            routes_map
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        );
        for rule in &snapshot.rules {
            let rule_source = RuleSource::from(rule);
            let before = available_models.clone();
            let filtered = match starlark_policy::filter_models_rules(
                &[rule_source],
                &before,
                &context_val,
                &routes_json,
            ) {
                Ok(f) => f,
                Err(_) => continue,
            };
            if params.explain {
                let kept_ids: std::collections::HashSet<&str> = filtered
                    .iter()
                    .filter_map(|m| m.get("id").and_then(JsonValue::as_str))
                    .collect();
                for m in &before {
                    let id = m.get("id").and_then(JsonValue::as_str).unwrap_or("");
                    if !kept_ids.contains(id) {
                        excluded.push(json!({
                            "id": id,
                            "route": m.get("route").and_then(JsonValue::as_str),
                            "reason": format!("filtered_by_rule:{}", rule.name),
                            "rule": rule.name,
                        }));
                    }
                }
            }
            available_models = filtered;
        }
    }

    let default_entry = available_models
        .iter()
        .find(|m| m.get("id").and_then(JsonValue::as_str) == Some(&tpl.default_model))
        .or_else(|| available_models.first());
    let default_model = default_entry
        .and_then(|m| m.get("id"))
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let default_thinking = default_entry.map(|m| {
        let levels = model_thinking_levels(m);
        resolve_default_thinking_level(tpl, &levels)
    });

    let mut resp = json!({
        "project": resolved.name,
        "compartment": resolved.compartment,
        "template": tpl.name,
        "harness": params.harness,
        "inference_policy": policy,
        "policy_revision": resolved.policy_revision,
        "ordered_routes": tpl.allowed_routes,
        "default": {
            "model": default_model,
            "thinking_level": default_thinking,
        },
        "models": available_models,
    });
    if params.explain {
        resp.as_object_mut()
            .unwrap()
            .insert("excluded".to_owned(), JsonValue::Array(excluded));
    }
    resp
}

pub fn preview_models(
    snapshot: &CatalogSnapshot,
    template_name: &str,
    resolved: Option<&ResolvedProject>,
    params: DiscoverModelsParams<'_>,
) -> Result<JsonValue, CatalogError> {
    if let Some(res) = resolved {
        return Ok(discover_models(snapshot, res, params));
    }
    let Some(tpl) = snapshot.templates.get(template_name) else {
        return Err(CatalogError::template_not_allowed(format!(
            "Unknown template: {template_name}"
        )));
    };
    let synthetic = ResolvedProject {
        name: None,
        title: None,
        compartment: tpl.allowed_compartments.first().cloned(),
        inference_policy: tpl.inference_policy.clone(),
        default_template: tpl.name.clone(),
        snapshot_template: None,
        repositories: Vec::new(),
        setup_script: tpl.setup_script.clone(),
        resume_script: None,
        git_author: None,
        source: "template".to_owned(),
        template: tpl.clone(),
        policy_revision: snapshot.resolved_revision.clone(),
    };
    Ok(discover_models(snapshot, &synthetic, params))
}

#[allow(clippy::too_many_arguments)]
pub fn validate_model_selection(
    snapshot: &CatalogSnapshot,
    resolved: &ResolvedProject,
    harness: Option<&str>,
    model_id: Option<&str>,
    thinking_level: Option<&str>,
    active_routes: Option<&JsonValue>,
    discovered_models: Option<&[JsonValue]>,
    models_dev_entries: Option<&JsonMap<String, JsonValue>>,
) -> Result<JsonValue, CatalogError> {
    let Some(harness) = harness.filter(|h| SUPPORTED_HARNESSES.contains(h)) else {
        return Err(CatalogError::invalid_model_selection(
            format!("Unsupported harness: {harness:?}"),
            "invalid_harness",
        ));
    };

    let tpl = &resolved.template;
    if !tpl.allows_harness(harness) {
        return Err(CatalogError::invalid_model_selection(
            format!("Harness {harness} is not allowed in template {}", tpl.name),
            "harness_not_in_template",
        ));
    }

    let selected_model = model_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&tpl.default_model);
    if selected_model.trim().is_empty() {
        return Err(CatalogError::invalid_model_selection(
            "Model must be a non-empty string",
            "invalid_model",
        ));
    }
    if !tpl.allows_model(selected_model) {
        return Err(CatalogError::invalid_model_selection(
            format!(
                "Model {selected_model} is not in template {} model set",
                tpl.name
            ),
            "model_not_in_template",
        ));
    }

    let policy = effective_inference_policy(
        Some(&resolved.inference_policy),
        Some(&tpl.inference_policy),
    );
    let routes_map = build_active_routes_map(snapshot, active_routes);
    let models_list = effective_models(snapshot, discovered_models);

    let mut matched_route_name: Option<String> = None;
    let mut supported_levels: Vec<String> = DEFAULT_THINKING_LEVELS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();

    if !models_list.is_empty() {
        let matching: Vec<&JsonValue> = models_list
            .iter()
            .filter(|e| e.get("id").and_then(JsonValue::as_str) == Some(selected_model))
            .collect();
        if matching.is_empty() {
            return Err(CatalogError::invalid_model_selection(
                format!("Model {selected_model} is not defined in catalog models"),
                "unknown_model",
            ));
        }

        let mut accepted: Vec<(&JsonValue, Option<String>, usize)> = Vec::new();
        for entry in matching {
            if let Some(JsonValue::Array(eh)) = entry.get("harnesses")
                && !eh.is_empty()
                && !eh.iter().any(|h| h.as_str() == Some(harness))
            {
                continue;
            }
            let route_name = entry.get("route").and_then(JsonValue::as_str);
            if !tpl.allows_route(route_name) {
                continue;
            }
            let route = route_name.and_then(|rn| routes_map.get(rn));
            if (!routes_map.is_empty() || active_routes.is_some())
                && !route.is_some_and(|r| route_accepts(r, &policy, Some(harness)))
            {
                continue;
            }
            let prio = tpl
                .route_rank(route_name)
                .unwrap_or_else(|| route_priority(route));
            accepted.push((entry, route_name.map(str::to_owned), prio));
        }

        if accepted.is_empty() {
            return Err(CatalogError::invalid_model_selection(
                format!(
                    "Model {selected_model} is not allowed for harness {harness} under policy {policy}"
                ),
                "route_not_allowed",
            ));
        }

        let best = accepted.into_iter().min_by_key(|(_, _, p)| *p).unwrap();
        matched_route_name = best.1.clone();
        let explicit_thinking = best
            .0
            .get("thinking_levels")
            .and_then(JsonValue::as_array)
            .is_some_and(|a| !a.is_empty());
        if explicit_thinking {
            supported_levels = model_thinking_levels(best.0);
        } else {
            let best_route = best.1.as_deref().and_then(|rn| routes_map.get(rn));
            let provider = best_route
                .and_then(|r| r.get("provider").or_else(|| r.get("inference_provider")))
                .and_then(JsonValue::as_str);
            let from_dev = models_dev_entries
                .and_then(|m| {
                    let key = format!("{}:{selected_model}", provider.unwrap_or(""));
                    m.get(&key)
                        .or_else(|| m.get(selected_model))
                        .and_then(JsonValue::as_object)
                })
                .and_then(|m| m.get("reasoning_options"))
                .map(extract_reasoning_options)
                .unwrap_or_default();
            supported_levels = if !from_dev.is_empty() {
                from_dev
            } else {
                model_thinking_levels(best.0)
            };
        }
    } else if (!tpl.allowed_routes.is_empty() || tpl.model_route.is_some())
        && (!routes_map.is_empty() || active_routes.is_some())
    {
        let candidates: Vec<&str> = if !tpl.allowed_routes.is_empty() {
            tpl.allowed_routes.iter().map(String::as_str).collect()
        } else {
            tpl.model_route.as_deref().into_iter().collect()
        };
        let found = candidates.iter().copied().find(|route_name| {
            routes_map
                .get(*route_name)
                .is_some_and(|r| route_accepts(r, &policy, Some(harness)))
        });
        let Some(route_name) = found else {
            let label = tpl
                .model_route
                .as_deref()
                .unwrap_or_else(|| candidates.first().copied().unwrap_or("unknown"));
            return Err(CatalogError::invalid_model_selection(
                format!("Route {label} does not accept harness {harness} under policy {policy}"),
                "route_not_allowed",
            ));
        };
        matched_route_name = Some(route_name.to_owned());
    }

    let resolved_thinking = match thinking_level {
        None => resolve_default_thinking_level(tpl, &supported_levels),
        Some(level) => {
            if !supported_levels.iter().any(|s| s == level) {
                return Err(CatalogError::invalid_model_selection(
                    format!(
                        "Thinking level {level:?} is not supported for model {selected_model} (supported: {})",
                        supported_levels.join(", ")
                    ),
                    "invalid_thinking_level",
                ));
            }
            level.to_owned()
        }
    };

    Ok(json!({
        "valid": true,
        "project": resolved.name,
        "compartment": resolved.compartment,
        "template": tpl.name,
        "harness": harness,
        "model": selected_model,
        "thinking_level": resolved_thinking,
        "route": matched_route_name,
        "inference_policy": policy,
        "policy_revision": resolved.policy_revision,
    }))
}

#[derive(Debug)]
pub struct VerifyBindingParams<'a> {
    pub project: Option<&'a str>,
    pub compartment: Option<&'a str>,
    pub repository: Option<&'a str>,
    pub template: Option<&'a str>,
    pub harness: Option<&'a str>,
    pub model_id: Option<&'a str>,
    pub thinking_level: Option<&'a str>,
    pub visibility: Option<&'a str>,
    pub active_routes: Option<&'a JsonValue>,
    pub discovered_models: Option<&'a [JsonValue]>,
    pub enforce_starlark_rules: bool,
}

pub fn verify_binding(
    snapshot: &CatalogSnapshot,
    params: VerifyBindingParams<'_>,
) -> Result<ResolvedProject, CatalogError> {
    let project = params
        .project
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| CatalogError::invalid_binding("Missing project or compartment"))?;
    let compartment = params
        .compartment
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| CatalogError::invalid_binding("Missing project or compartment"))?;

    let resolved = if project == "scratch" {
        let Some(declared) = snapshot.projects.get("scratch") else {
            return Err(CatalogError::invalid_binding("Scratch project is not declared"));
        };
        if let Some(repo) = params.repository
            && !repo.is_empty()
            && repo != "scratch"
        {
            return Err(CatalogError::invalid_binding(format!(
                "Scratch project cannot bind to repository {repo}"
            )));
        }
        build_resolved(snapshot, declared, "declared", params.template)
            .map_err(|e| CatalogError::invalid_binding(e.message))?
    } else if let Some(declared) = snapshot.projects.get(project) {
        if !declared.repositories.is_empty() {
            let slug = normalize_repository(params.repository.unwrap_or(""))
                .map_err(|e| CatalogError::invalid_binding(e.message))?;
            if !declared.repositories.iter().any(|r| r == &slug) {
                return Err(CatalogError::invalid_binding(format!(
                    "Repository {slug} is not in declared project {project}"
                )));
            }
        } else if let Some(repo) = params.repository.filter(|s| !s.trim().is_empty())
            && repo != project
        {
            return Err(CatalogError::invalid_binding(format!(
                "Project {project} declares no repositories"
            )));
        }
        build_resolved(snapshot, declared, "declared", params.template)
            .map_err(|e| CatalogError::invalid_binding(e.message))?
    } else {
        let slug = normalize_repository(params.repository.unwrap_or(""))
            .map_err(|e| CatalogError::invalid_binding(e.message))?;
        if project != slug {
            return Err(CatalogError::invalid_binding(format!(
                "Rule-derived project name must match repository {slug}"
            )));
        }
        resolve_project(snapshot, Some(&slug), None, params.visibility, params.template)
            .map_err(|e| CatalogError::invalid_binding(e.message))?
    };

    if resolved.compartment.as_deref() != Some(compartment) {
        return Err(CatalogError::invalid_binding(format!(
            "Compartment mismatch for project {project}"
        )));
    }

    if params.harness.is_some() || params.model_id.is_some() || params.thinking_level.is_some() {
        verify_inference_binding(
            snapshot,
            &resolved,
            params.harness,
            params.model_id,
            params.thinking_level,
            params.active_routes,
            params.discovered_models,
        )?;
    }

    if params.enforce_starlark_rules && !snapshot.rules.is_empty() {
        let routes_map = build_active_routes_map(snapshot, params.active_routes);
        let routes_json = JsonValue::Object(
            routes_map
                .into_iter()
                .collect(),
        );
        check_template_in_snapshot(snapshot, &resolved.template.name, Some(&routes_json))?;
    }

    Ok(resolved)
}

pub fn check_template_in_snapshot(
    snapshot: &CatalogSnapshot,
    template_name: &str,
    routes: Option<&JsonValue>,
) -> Result<(), CatalogError> {
    if snapshot.rules.is_empty() {
        return Ok(());
    }
    let Some(raw_tpl) = snapshot.raw_templates.get(template_name) else {
        return Ok(());
    };
    let default_routes = JsonValue::Object(
        snapshot
            .routes
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    );
    let routes_val = routes.unwrap_or(&default_routes);
    let rule_sources: Vec<RuleSource> = snapshot.rules.iter().map(RuleSource::from).collect();
    let violations = starlark_policy::check_template_rules(&rule_sources, raw_tpl, routes_val);
    if let Some(v) = violations.into_iter().next() {
        let msg = match &v.field {
            Some(field) => format!(
                "Template {:?} violated rule {:?} (field {field}): {}",
                template_name, v.rule, v.message
            ),
            None => format!(
                "Template {:?} violated rule {:?}: {}",
                template_name, v.rule, v.message
            ),
        };
        return Err(CatalogError::policy_violation(
            msg,
            v.rule,
            template_name.to_owned(),
            v.field,
        ));
    }
    Ok(())
}

fn verify_inference_binding(
    snapshot: &CatalogSnapshot,
    resolved: &ResolvedProject,
    harness: Option<&str>,
    model_id: Option<&str>,
    thinking_level: Option<&str>,
    active_routes: Option<&JsonValue>,
    discovered_models: Option<&[JsonValue]>,
) -> Result<(), CatalogError> {
    let tpl = &resolved.template;
    if let Some(h) = harness
        && !tpl.allows_harness(h)
    {
        return Err(CatalogError::invalid_binding(format!(
            "Harness {h} is not allowed in template {}",
            tpl.name
        )));
    }
    let effective_model = model_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&tpl.default_model);
    if !tpl.allows_model(effective_model) {
        return Err(CatalogError::invalid_binding(format!(
            "Model {effective_model} is not in template {} model set",
            tpl.name
        )));
    }

    let routes_map = build_active_routes_map(snapshot, active_routes);
    let models_list = effective_models(snapshot, discovered_models);
    if models_list.is_empty() && routes_map.is_empty() && active_routes.is_none() {
        return Ok(());
    }

    let effective_policy = effective_inference_policy(
        Some(&resolved.inference_policy),
        Some(&tpl.inference_policy),
    );
    let matching: Vec<&JsonValue> = models_list
        .iter()
        .filter(|e| e.get("id").and_then(JsonValue::as_str) == Some(effective_model))
        .collect();
    if !models_list.is_empty() && matching.is_empty() {
        return Err(CatalogError::invalid_binding(format!(
            "Model {effective_model} is not in catalog models"
        )));
    }

    if !matching.is_empty() {
        let accepted: Vec<&JsonValue> = matching
            .into_iter()
            .filter(|entry| {
                if let Some(h) = harness
                    && let Some(JsonValue::Array(eh)) = entry.get("harnesses")
                    && !eh.is_empty()
                    && !eh.iter().any(|x| x.as_str() == Some(h))
                {
                    return false;
                }
                let route_name = entry.get("route").and_then(JsonValue::as_str);
                if !tpl.allows_route(route_name) {
                    return false;
                }
                if routes_map.is_empty() && active_routes.is_none() {
                    return true;
                }
                route_name
                    .and_then(|rn| routes_map.get(rn))
                    .is_some_and(|r| route_accepts(r, &effective_policy, harness))
            })
            .collect();
        if accepted.is_empty() {
            return Err(CatalogError::invalid_binding(format!(
                "Model {effective_model} is not allowed for harness {} under policy {effective_policy}",
                harness.unwrap_or("")
            )));
        }

        if let Some(level) = thinking_level {
            let best = accepted
                .into_iter()
                .min_by_key(|entry| {
                    let rn = entry.get("route").and_then(JsonValue::as_str);
                    tpl.route_rank(rn)
                        .unwrap_or_else(|| route_priority(rn.and_then(|r| routes_map.get(r))))
                })
                .unwrap();
            let supported = model_thinking_levels(best);
            if !supported.iter().any(|s| s == level) {
                return Err(CatalogError::invalid_binding(format!(
                    "Thinking level {level} is not supported for model {effective_model}"
                )));
            }
        }
    } else if (!tpl.allowed_routes.is_empty() || tpl.model_route.is_some())
        && (!routes_map.is_empty() || active_routes.is_some())
    {
        let candidates: Vec<&str> = if !tpl.allowed_routes.is_empty() {
            tpl.allowed_routes.iter().map(String::as_str).collect()
        } else {
            tpl.model_route.as_deref().into_iter().collect()
        };
        let accepted = candidates.iter().copied().any(|route_name| {
            routes_map
                .get(route_name)
                .is_some_and(|r| route_accepts(r, &effective_policy, harness))
        });
        if !accepted {
            let label = tpl
                .model_route
                .as_deref()
                .unwrap_or_else(|| candidates.first().copied().unwrap_or("unknown"));
            return Err(CatalogError::invalid_binding(format!(
                "Route {label} does not accept harness {} under policy {effective_policy}",
                harness.unwrap_or("")
            )));
        }
    }

    Ok(())
}
