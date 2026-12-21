use super::eval::{EvalError, Evaluator};
use super::parser::parse_program;
use super::value::Value;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::{
    io::{self, Read, Write},
    process::ExitCode,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyViolation {
    pub rule: String,
    pub template: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSource {
    pub name: String,
    pub source: String,
}

pub enum PolicyCommand {
    EvalStarlark,
}

#[derive(Debug, Deserialize)]
struct EvalRequest {
    mode: String,
    #[serde(default)]
    rules: Vec<RuleSource>,
    #[serde(default)]
    template: JsonValue,
    #[serde(default)]
    routes: JsonValue,
    #[serde(default)]
    models: Vec<JsonValue>,
    #[serde(default)]
    request: JsonValue,
    #[serde(default)]
    surfaces: Vec<JsonValue>,
    #[serde(default)]
    context: JsonValue,
}

pub fn run(command: PolicyCommand) -> Result<ExitCode> {
    match command {
        PolicyCommand::EvalStarlark => run_eval_starlark_stdin(),
    }
}

fn run_eval_starlark_stdin() -> Result<ExitCode> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .context("reading Starlark eval request from stdin")?;
    let req: EvalRequest =
        serde_json::from_str(&input).context("parsing Starlark eval request JSON")?;

    let output = match req.mode.as_str() {
        "check_template" => {
            let violations = check_template_rules(&req.rules, &req.template, &req.routes);
            serde_json::json!({
                "ok": violations.is_empty(),
                "violations": violations,
            })
        }
        "filter_models" => {
            let ctx = if req.context.is_null() {
                &req.template
            } else {
                &req.context
            };
            match filter_models_rules(&req.rules, &req.models, ctx, &req.routes) {
                Ok(models) => serde_json::json!({ "ok": true, "models": models }),
                Err(err) => serde_json::json!({ "ok": false, "error": err }),
            }
        }
        "rank_surfaces" => match rank_surfaces_rules(&req.rules, &req.request, &req.surfaces) {
            Ok(surfaces) => serde_json::json!({ "ok": true, "surfaces": surfaces }),
            Err(err) => serde_json::json!({ "ok": false, "error": err }),
        },
        other => bail!("unsupported eval-starlark mode: {other}"),
    };

    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &output)?;
    stdout.write_all(b"\n")?;
    Ok(ExitCode::SUCCESS)
}

pub fn check_template_rules(
    rules: &[RuleSource],
    template: &JsonValue,
    routes: &JsonValue,
) -> Vec<PolicyViolation> {
    let tpl_name = template
        .as_object()
        .and_then(|m| m.get("name"))
        .and_then(JsonValue::as_str)
        .unwrap_or("<unnamed>")
        .to_owned();

    let tpl_val = Value::from_json(template);
    let routes_val = Value::from_json(routes);

    let mut violations = Vec::new();
    for rule in rules {
        match eval_rule_check_template(&rule.source, tpl_val.clone(), routes_val.clone()) {
            Ok(None) => {}
            Ok(Some((message, field))) => violations.push(PolicyViolation {
                rule: rule.name.clone(),
                template: tpl_name.clone(),
                message,
                field,
            }),
            Err(message) => violations.push(PolicyViolation {
                rule: rule.name.clone(),
                template: tpl_name.clone(),
                message,
                field: None,
            }),
        }
    }
    violations
}

pub fn filter_models_rules(
    rules: &[RuleSource],
    models: &[JsonValue],
    context: &JsonValue,
    routes: &JsonValue,
) -> Result<Vec<JsonValue>, String> {
    let ctx_val = Value::from_json(context);
    let routes_val = Value::from_json(routes);
    eval_list_pipeline(rules, models, "filter_models", |param_count, current| {
        match param_count {
            0 => vec![],
            1 => vec![current],
            2 => vec![current, ctx_val.clone()],
            _ => vec![current, ctx_val.clone(), routes_val.clone()],
        }
    })
}

pub fn rank_surfaces_rules(
    rules: &[RuleSource],
    request: &JsonValue,
    surfaces: &[JsonValue],
) -> Result<Vec<JsonValue>, String> {
    let req_val = Value::from_json(request);
    eval_list_pipeline(rules, surfaces, "rank_surfaces", |param_count, current| {
        match param_count {
            0 => vec![],
            1 => vec![current],
            _ => vec![req_val.clone(), current],
        }
    })
}

fn load_module(source: &str) -> Result<Evaluator, String> {
    let program = parse_program(source)?;
    let mut env = Evaluator::new();
    env.exec_module(&program)?;
    Ok(env)
}

fn eval_list_pipeline(
    rules: &[RuleSource],
    items: &[JsonValue],
    fn_name: &str,
    build_args: impl Fn(usize, Value) -> Vec<Value>,
) -> Result<Vec<JsonValue>, String> {
    let mut current = Value::List(items.iter().map(Value::from_json).collect());

    for rule in rules {
        let mut env = load_module(&rule.source).map_err(|e| format!("rule {}: {e}", rule.name))?;
        let Some(func) = env.functions.get(fn_name).cloned() else {
            continue;
        };
        let args = build_args(func.params.len(), current);
        current = match env.call_user_func(&func, args) {
            Ok(val @ Value::List(_)) => val,
            Ok(other) => {
                return Err(format!(
                    "rule {}: {fn_name} must return a list, got {}",
                    rule.name,
                    other.type_name()
                ));
            }
            Err(EvalError::Fail { message, .. }) | Err(EvalError::Runtime(message)) => {
                return Err(format!("rule {}: {message}", rule.name));
            }
        };
    }

    match current {
        Value::List(out) => Ok(out.into_iter().map(|v| v.to_json()).collect()),
        other => Err(format!(
            "{fn_name} must return a list, got {}",
            other.type_name()
        )),
    }
}

fn eval_rule_check_template(
    source: &str,
    template: Value,
    routes: Value,
) -> Result<Option<(String, Option<String>)>, String> {
    let mut env = load_module(source)?;
    let Some(func) = env.functions.get("check_template").cloned() else {
        return Ok(None);
    };

    let args = match func.params.len() {
        0 => vec![],
        1 => vec![template],
        _ => vec![template, routes],
    };

    match env.call_user_func(&func, args) {
        Ok(Value::None) | Ok(Value::Bool(true)) => Ok(None),
        Ok(Value::Str(s)) if s.is_empty() => Ok(None),
        Ok(Value::Str(s)) => {
            let field = extract_field_hint(&s);
            Ok(Some((s, field)))
        }
        Ok(Value::Bool(false)) => Ok(Some(("check_template returned False".to_owned(), None))),
        Ok(other) => Ok(Some((
            format!("check_template returned unexpected value: {other}"),
            None,
        ))),
        Err(EvalError::Fail { message, field }) => {
            let inferred = field.or_else(|| extract_field_hint(&message));
            Ok(Some((message, inferred)))
        }
        Err(EvalError::Runtime(msg)) => Err(msg),
    }
}

fn extract_field_hint(message: &str) -> Option<String> {
    for token in message.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | ':' | '"' | '\'' | '(' | ')' | '[' | ']')
    }) {
        if (token.starts_with("grants.")
            || token.starts_with("inference.")
            || token.starts_with("sandbox."))
            && token.len() > 8
            && token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Some(token.to_owned());
        }
    }
    None
}
