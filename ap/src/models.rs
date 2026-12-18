use anyhow::{Context, Result, bail, ensure};
use reqwest::StatusCode;
use serde_json::Value;
use std::{io, path::Path, process::ExitCode};

use crate::client::{
    ClientHome, Dispatcher, DispatcherError, REQUEST_LIMIT, read_response, write_output,
};

const MODELS_PREVIEW_PATH: &str = "/v1/models/preview";

pub enum ModelsCommand<'a> {
    Preview {
        template: &'a str,
        explain: bool,
        json: bool,
        harness: Option<&'a str>,
        project: Option<&'a str>,
        repository: Option<&'a str>,
    },
}

impl<'a> ModelsCommand<'a> {
    pub fn parse(args: &'a [String]) -> Result<Self> {
        let [sub, rest @ ..] = args else {
            bail!(
                "expected: ap models preview <template> [--explain] [--json] [--harness NAME] [--project NAME] [--repository OWNER/REPO]"
            );
        };

        match sub.as_str() {
            "preview" => {
                let mut template: Option<&'a str> = None;
                let mut explain = false;
                let mut json = false;
                let mut harness: Option<&'a str> = None;
                let mut project: Option<&'a str> = None;
                let mut repository: Option<&'a str> = None;

                let mut i = 0;
                while i < rest.len() {
                    match rest[i].as_str() {
                        "--explain" => {
                            explain = true;
                            i += 1;
                        }
                        "--json" => {
                            json = true;
                            i += 1;
                        }
                        "--harness" => {
                            ensure!(harness.is_none(), "duplicate --harness flag");
                            let value = rest.get(i + 1).context("--harness requires a value")?;
                            harness = Some(value.as_str());
                            i += 2;
                        }
                        "--project" => {
                            ensure!(project.is_none(), "duplicate --project flag");
                            let value = rest.get(i + 1).context("--project requires a value")?;
                            project = Some(value.as_str());
                            i += 2;
                        }
                        "--repository" => {
                            ensure!(repository.is_none(), "duplicate --repository flag");
                            let value = rest.get(i + 1).context("--repository requires a value")?;
                            repository = Some(value.as_str());
                            i += 2;
                        }
                        flag if flag.starts_with('-') => {
                            bail!("unknown models preview option: {flag}");
                        }
                        positional => {
                            ensure!(template.is_none(), "unexpected extra argument: {positional}");
                            template = Some(positional);
                            i += 1;
                        }
                    }
                }

                let template = template.context(
                    "expected: ap models preview <template> [--explain] [--json] [--harness NAME]",
                )?;
                validate_token(template, "template")?;
                if let Some(h) = harness {
                    validate_token(h, "harness")?;
                }
                Ok(Self::Preview {
                    template,
                    explain,
                    json,
                    harness,
                    project,
                    repository,
                })
            }
            other => bail!("unknown models subcommand: {other}"),
        }
    }
}

pub fn run(home: &Path, uid: u32, command: ModelsCommand<'_>) -> Result<ExitCode> {
    let home = ClientHome::open(home, uid)?;
    let config = home.config()?;
    let api = Dispatcher::open_url(&home, &config.dispatcher_url)?;

    match command {
        ModelsCommand::Preview {
            template,
            explain,
            json,
            harness,
            project,
            repository,
        } => {
            let mut query_parts = vec![format!("template={}", url_encode(template))];
            if explain {
                query_parts.push("explain=true".to_owned());
            }
            if let Some(h) = harness {
                query_parts.push(format!("harness={}", url_encode(h)));
            }
            if let Some(p) = project {
                query_parts.push(format!("project={}", url_encode(p)));
            }
            if let Some(r) = repository {
                query_parts.push(format!("repository={}", url_encode(r)));
            }

            let path = format!("{MODELS_PREVIEW_PATH}?{}", query_parts.join("&"));
            let response = api.get(&path, REQUEST_LIMIT);
            let body: Value = match read_response(response) {
                Ok(body) => body,
                Err(DispatcherError::Status(StatusCode::NOT_FOUND, Some("template_not_found"))) => {
                    bail!("template {template:?} not found (HTTP 404)");
                }
                Err(DispatcherError::Status(StatusCode::FORBIDDEN, Some("template_not_allowed"))) => {
                    bail!("template {template:?} is not allowed (HTTP 403)");
                }
                Err(DispatcherError::Status(StatusCode::FORBIDDEN, Some("project_not_allowed"))) => {
                    bail!("project is not allowed by the catalog (HTTP 403)");
                }
                Err(DispatcherError::Status(
                    StatusCode::FORBIDDEN,
                    Some("repository_not_allowed"),
                )) => {
                    bail!("repository is not allowed by the catalog (HTTP 403)");
                }
                Err(DispatcherError::Status(
                    StatusCode::SERVICE_UNAVAILABLE,
                    Some("catalog_not_configured"),
                )) => {
                    bail!("Dispatcher has no template catalog configured (HTTP 503)");
                }
                Err(error) => return Err(error.for_operation("models preview")),
            };

            if json {
                let formatted = serde_json::to_string_pretty(&body)?;
                write_output(io::stdout().lock(), &format!("{formatted}\n"))?;
                return Ok(ExitCode::SUCCESS);
            }

            let rendered = format_preview_table(&body, explain);
            write_output(io::stdout().lock(), &rendered)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn format_preview_table(body: &Value, explain: bool) -> String {
    let mut out = String::new();
    let tpl = body
        .get("template")
        .and_then(Value::as_str)
        .unwrap_or("<unknown>");
    let policy = body
        .get("inference_policy")
        .and_then(Value::as_str)
        .unwrap_or("unrestricted");
    out.push_str(&format!("Template: {tpl} (policy: {policy})\n"));

    if let Some(routes) = body.get("ordered_routes").and_then(Value::as_array)
        && !routes.is_empty()
    {
        let names: Vec<&str> = routes.iter().filter_map(Value::as_str).collect();
        out.push_str(&format!("Route preference: {}\n", names.join(" -> ")));
    }

    if let Some(def) = body.get("default").and_then(Value::as_object)
        && let Some(model) = def.get("model").and_then(Value::as_str)
    {
        let thinking = def
            .get("thinking_level")
            .and_then(Value::as_str)
            .unwrap_or("-");
        out.push_str(&format!("Default: {model} (thinking: {thinking})\n"));
    }

    let models = body
        .get("models")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    if models.is_empty() {
        out.push_str("\nNo models available.\n");
    } else {
        let mut rows: Vec<[String; 6]> = Vec::with_capacity(models.len() + 1);
        rows.push([
            "MODEL".to_owned(),
            "ROUTE".to_owned(),
            "PROVIDER".to_owned(),
            "THINKING".to_owned(),
            "CONTEXT".to_owned(),
            "COST (in/out)".to_owned(),
        ]);

        for m in &models {
            let id = m.get("id").and_then(Value::as_str).unwrap_or("-").to_owned();
            let route = m
                .get("route")
                .and_then(Value::as_str)
                .unwrap_or("-")
                .to_owned();
            let provider = m
                .get("provider")
                .and_then(Value::as_str)
                .unwrap_or("-")
                .to_owned();
            let thinking = m
                .get("thinking_levels")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_owned());
            let context = m
                .get("limit")
                .and_then(|l| l.get("context"))
                .and_then(Value::as_u64)
                .map(format_tokens)
                .unwrap_or_else(|| "-".to_owned());
            let cost = format_cost(m.get("cost"));
            rows.push([id, route, provider, thinking, context, cost]);
        }

        let mut widths = [0usize; 6];
        for row in &rows {
            for (idx, cell) in row.iter().enumerate() {
                widths[idx] = widths[idx].max(cell.len());
            }
        }

        out.push('\n');
        for (row_idx, row) in rows.iter().enumerate() {
            out.push_str(&format!(
                "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {}\n",
                row[0],
                row[1],
                row[2],
                row[3],
                row[4],
                row[5],
                w0 = widths[0],
                w1 = widths[1],
                w2 = widths[2],
                w3 = widths[3],
                w4 = widths[4],
            ));
            if row_idx == 0 {
                out.push_str(&format!(
                    "{}  {}  {}  {}  {}  {}\n",
                    "-".repeat(widths[0]),
                    "-".repeat(widths[1]),
                    "-".repeat(widths[2]),
                    "-".repeat(widths[3]),
                    "-".repeat(widths[4]),
                    "-".repeat(widths[5]),
                ));
            }
        }
    }

    if explain {
        let excluded = body
            .get("excluded")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        out.push_str("\nExcluded models:\n");
        if excluded.is_empty() {
            out.push_str("  (none)\n");
        } else {
            for item in &excluded {
                let id = item.get("id").and_then(Value::as_str).unwrap_or("-");
                let route = item.get("route").and_then(Value::as_str).unwrap_or("-");
                let reason = item
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("excluded");
                out.push_str(&format!("  {id} (route={route}): {reason}\n"));
            }
        }
    }

    out
}

fn format_tokens(n: u64) -> String {
    if n >= 1_000_000 && n.is_multiple_of(1_000_000) {
        format!("{}M", n / 1_000_000)
    } else if n >= 1_000 {
        format!("{}k", n / 1_000)
    } else {
        n.to_string()
    }
}

fn format_cost(cost: Option<&Value>) -> String {
    let Some(obj) = cost.and_then(Value::as_object) else {
        return "-".to_owned();
    };
    let input = obj.get("input").and_then(Value::as_f64);
    let output = obj.get("output").and_then(Value::as_f64);
    match (input, output) {
        (Some(i), Some(o)) => format!("${i:.2}/${o:.2}"),
        (Some(i), None) => format!("${i:.2}/-"),
        (None, Some(o)) => format!("-/${o:.2}"),
        (None, None) => "-".to_owned(),
    }
}

fn validate_token(value: &str, label: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 128
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')),
        "invalid {label}: {value}"
    );
    Ok(())
}

fn url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
