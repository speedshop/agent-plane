use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, Read},
    path::Path,
    process::ExitCode,
};

use crate::client::{
    ClientHome, Dispatcher, REQUEST_LIMIT, read_response, valid_repository, write_output,
};
use crate::doctor;
use crate::oauth_login;

const ROUTES_PATH: &str = "/v1/routes";
const CONNECTIONS_PATH: &str = "/v1/connections";
const MAX_SECRET_BYTES: u64 = 16 * 1024;
const DEFAULT_PRIORITY: u32 = 100;

pub enum RouteCommand<'a> {
    Add(AddRoute<'a>),
}

pub enum RouteBilling<'a> {
    ApiKey,
    Subscription { allowed_harnesses: Vec<&'a str> },
}

pub struct AddRoute<'a> {
    pub name: &'a str,
    pub billing: RouteBilling<'a>,
    pub provider: &'a str,
    pub policies: Vec<&'a str>,
    pub priority: u32,
}

pub enum CredentialCommand<'a> {
    Add(AddCredential<'a>),
    Plan(doctor::CredentialPlanOptions<'a>),
    Login(oauth_login::LoginCredentialOptions),
}

pub struct AddCredential<'a> {
    pub name: &'a str,
    pub capability: &'a str,
    pub repo: Option<&'a str>,
}

impl<'a> RouteCommand<'a> {
    pub fn parse(args: &'a [String]) -> Result<Self> {
        let [sub, name, rest @ ..] = args else {
            bail!("expected: ap route add <name> (--api-key --stdin | --subscription) [options]");
        };
        ensure!(sub == "add", "unknown route subcommand: {sub}");
        ensure!(
            valid_slug(name),
            "route name must be lowercase alphanumeric words separated by single hyphens (1-64 chars)"
        );

        let mut api_key = false;
        let mut subscription = false;
        let mut stdin = false;
        let mut provider: Option<&'a str> = None;
        let mut policies: Vec<&'a str> = Vec::new();
        let mut priority: Option<u32> = None;
        let mut allowed_harnesses: Vec<&'a str> = Vec::new();

        let mut i = 0;
        while i < rest.len() {
            match rest[i].as_str() {
                "--api-key" => {
                    ensure!(!api_key, "duplicate --api-key flag");
                    api_key = true;
                    i += 1;
                }
                "--subscription" => {
                    ensure!(!subscription, "duplicate --subscription flag");
                    subscription = true;
                    i += 1;
                }
                "--stdin" => {
                    ensure!(!stdin, "duplicate --stdin flag");
                    stdin = true;
                    i += 1;
                }
                "--provider" => {
                    ensure!(provider.is_none(), "duplicate --provider flag");
                    let value = rest
                        .get(i + 1)
                        .context("--provider requires a provider name")?;
                    ensure!(
                        valid_identifier(value),
                        "provider must be a lowercase identifier"
                    );
                    provider = Some(value.as_str());
                    i += 2;
                }
                "--policy" => {
                    let value = rest.get(i + 1).context("--policy requires a policy name")?;
                    parse_csv_identifiers(value, "policy", &mut policies)?;
                    i += 2;
                }
                "--priority" => {
                    ensure!(priority.is_none(), "duplicate --priority flag");
                    let value = rest
                        .get(i + 1)
                        .context("--priority requires a non-negative integer")?;
                    let parsed: u32 = value
                        .parse()
                        .context("--priority must be a non-negative integer")?;
                    priority = Some(parsed);
                    i += 2;
                }
                "--allowed-harnesses" => {
                    let value = rest
                        .get(i + 1)
                        .context("--allowed-harnesses requires a comma-separated list")?;
                    parse_csv_identifiers(value, "harness", &mut allowed_harnesses)?;
                    i += 2;
                }
                other => bail!("unknown route option: {other}"),
            }
        }

        ensure!(
            api_key ^ subscription,
            "specify exactly one of --api-key or --subscription"
        );

        let billing = if api_key {
            ensure!(
                stdin,
                "API keys must be supplied on stdin via --stdin, never as command-line arguments"
            );
            ensure!(
                allowed_harnesses.is_empty(),
                "--allowed-harnesses is only valid with --subscription"
            );
            RouteBilling::ApiKey
        } else {
            ensure!(!stdin, "--stdin is only valid with --api-key");
            RouteBilling::Subscription { allowed_harnesses }
        };

        let provider = provider.unwrap_or(name);
        ensure!(
            valid_identifier(provider),
            "provider must be a lowercase identifier"
        );

        Ok(Self::Add(AddRoute {
            name,
            billing,
            provider,
            policies,
            priority: priority.unwrap_or(DEFAULT_PRIORITY),
        }))
    }
}

impl<'a> CredentialCommand<'a> {
    pub fn parse(args: &'a [String]) -> Result<Self> {
        let [sub, name, rest @ ..] = args else {
            bail!(
                "expected: ap credential add <name> --capability <cap> [--repo owner/repo] --stdin | ap credential plan <template> [--catalog <dir>]"
            );
        };
        if sub == "plan" {
            return Ok(Self::Plan(doctor::CredentialPlanOptions::parse(name, rest)?));
        }
        if sub == "login" {
            return Ok(Self::Login(oauth_login::LoginCredentialOptions::parse(
                name, rest,
            )?));
        }
        ensure!(sub == "add", "unknown credential subcommand: {sub}");
        ensure!(
            valid_slug(name),
            "credential name must be lowercase alphanumeric words separated by single hyphens (1-64 chars)"
        );

        let mut capability: Option<&'a str> = None;
        let mut repo: Option<&'a str> = None;
        let mut stdin = false;

        let mut i = 0;
        while i < rest.len() {
            match rest[i].as_str() {
                "--capability" => {
                    ensure!(capability.is_none(), "duplicate --capability flag");
                    let value = rest
                        .get(i + 1)
                        .context("--capability requires a capability name")?;
                    ensure!(
                        valid_identifier(value),
                        "capability must be a lowercase identifier"
                    );
                    capability = Some(value.as_str());
                    i += 2;
                }
                "--repo" => {
                    ensure!(repo.is_none(), "duplicate --repo flag");
                    let value = rest
                        .get(i + 1)
                        .context("--repo requires a GitHub owner/repo")?;
                    ensure!(
                        valid_repository(value),
                        "--repo requires a GitHub owner/repo"
                    );
                    repo = Some(value.as_str());
                    i += 2;
                }
                "--stdin" => {
                    ensure!(!stdin, "duplicate --stdin flag");
                    stdin = true;
                    i += 1;
                }
                other => bail!("unknown credential option: {other}"),
            }
        }

        let capability = capability.context("--capability is required")?;
        ensure!(
            stdin,
            "credentials must be supplied on stdin via --stdin, never as command-line arguments"
        );

        Ok(Self::Add(AddCredential {
            name,
            capability,
            repo,
        }))
    }
}

#[derive(Deserialize)]
struct RouteRecord {
    name: String,
    provider: String,
    billing: String,
    priority: u32,
    #[serde(default)]
    inference_policies: Vec<String>,
    #[serde(default)]
    allowed_harnesses: Vec<String>,
    #[serde(default)]
    sign_in_url: Option<String>,
}

#[derive(Deserialize)]
struct RouteListResponse {
    routes: Vec<RouteRecord>,
}

#[derive(Deserialize)]
struct ConnectionRecord {
    name: String,
    kind: String,
    service: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    metadata: Value,
}

#[derive(Deserialize)]
struct ConnectionListResponse {
    connections: Vec<ConnectionRecord>,
}

pub fn run_route(home: &Path, uid: u32, command: RouteCommand<'_>) -> Result<ExitCode> {
    let home = ClientHome::open(home, uid)?;
    let config = home.config()?;
    let api_url = config
        .broker_url
        .as_deref()
        .unwrap_or(&config.dispatcher_url);
    let api = Dispatcher::open_url(&home, api_url)?;

    match command {
        RouteCommand::Add(route) => {
            let body = match &route.billing {
                RouteBilling::ApiKey => {
                    let secret = read_secret_from_stdin("API key")?;
                    json!({
                        "name": route.name,
                        "compartment": config.compartment,
                        "provider": route.provider,
                        "billing": "api_key",
                        "priority": route.priority,
                        "inference_policies": route.policies,
                        "secret": secret,
                    })
                }
                RouteBilling::Subscription { allowed_harnesses } => {
                    json!({
                        "name": route.name,
                        "compartment": config.compartment,
                        "provider": route.provider,
                        "billing": "subscription",
                        "priority": route.priority,
                        "inference_policies": route.policies,
                        "allowed_harnesses": allowed_harnesses,
                    })
                }
            };

            let response = api.post(ROUTES_PATH, body.to_string());
            let created: RouteRecord =
                read_response(response).map_err(|error| error.for_operation("route add"))?;

            let policies = format_list(&created.inference_policies);
            let mut output = format!(
                "Route {} added (billing={} provider={} priority={} policies={})",
                created.name, created.billing, created.provider, created.priority, policies
            );
            if !created.allowed_harnesses.is_empty() {
                output.push_str(&format!(
                    " harnesses={}",
                    created.allowed_harnesses.join(",")
                ));
            }
            output.push('\n');

            if created.billing == "subscription" {
                let sign_in = match created.sign_in_url.as_deref() {
                    Some(path) if path.starts_with('/') => format!("{}{path}", api.origin()),
                    Some(url) if url.starts_with("https://") || url.starts_with("http://") => {
                        url.to_owned()
                    }
                    _ => format!("{}/operator/routes/{}/sign-in", api.origin(), created.name),
                };
                output.push_str(&format!(
                    "Complete sign-in in the access broker operator interface: {sign_in}\n"
                ));
            }

            write_output(io::stdout().lock(), &output)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

pub fn list_routes(home: &Path, uid: u32) -> Result<ExitCode> {
    let home = ClientHome::open(home, uid)?;
    let config = home.config()?;
    let api_url = config
        .broker_url
        .as_deref()
        .unwrap_or(&config.dispatcher_url);
    let api = Dispatcher::open_url(&home, api_url)?;

    let response = api.get(ROUTES_PATH, REQUEST_LIMIT);
    let listed: RouteListResponse =
        read_response(response).map_err(|error| error.for_operation("route list"))?;

    let mut output = String::new();
    if listed.routes.is_empty() {
        if crate::ui::stdout_is_pretty() {
            output.push_str(&format!(
                "{}\n",
                crate::ui::paint("No active model routes.", crate::ui::style_dim(), crate::ui::stdout_color())
            ));
        } else {
            output.push_str("No active model routes.\n");
        }
    } else if crate::ui::stdout_is_pretty() {
        let color = crate::ui::stdout_color();
        let mut table =
            crate::ui::Table::new(&["NAME", "BILLING", "PROVIDER", "PRIORITY", "POLICIES", "HARNESSES"]);
        for route in listed.routes {
            let policies = format_list(&route.inference_policies);
            let harnesses = if route.allowed_harnesses.is_empty() {
                "-".to_owned()
            } else {
                route.allowed_harnesses.join(",")
            };
            table.push(vec![
                crate::ui::Cell::styled(route.name, crate::ui::style_bold()),
                crate::ui::Cell::plain(route.billing),
                crate::ui::Cell::plain(route.provider),
                crate::ui::Cell::dim(route.priority.to_string()),
                crate::ui::Cell::plain(policies),
                crate::ui::Cell::dim(harnesses),
            ]);
        }
        output.push_str(&table.render(color));
    } else {
        for route in listed.routes {
            let policies = format_list(&route.inference_policies);
            output.push_str(&format!(
                "{} {} priority={} provider={} policies={}",
                route.name, route.billing, route.priority, route.provider, policies
            ));
            if !route.allowed_harnesses.is_empty() {
                output.push_str(&format!(" harnesses={}", route.allowed_harnesses.join(",")));
            }
            output.push('\n');
        }
    }

    if crate::ui::stdout_is_pretty() {
        crate::ui::write_styled(&output)?;
    } else {
        write_output(io::stdout().lock(), &output)?;
    }
    Ok(ExitCode::SUCCESS)
}

pub fn run_credential(home: &Path, uid: u32, command: CredentialCommand<'_>) -> Result<ExitCode> {
    if let CredentialCommand::Plan(plan) = command {
        return doctor::run_credential_plan(plan);
    }
    if let CredentialCommand::Login(login) = command {
        return oauth_login::run(home, login);
    }

    let home = ClientHome::open(home, uid)?;
    let config = home.config()?;
    let api_url = config
        .broker_url
        .as_deref()
        .unwrap_or(&config.dispatcher_url);
    let api = Dispatcher::open_url(&home, api_url)?;

    match command {
        CredentialCommand::Plan(_) | CredentialCommand::Login(_) => unreachable!(),
        CredentialCommand::Add(cred) => {
            let secret = read_secret_from_stdin("credential")?;
            let metadata = match cred.repo {
                Some(repo) => json!({ "repository": repo }),
                None => json!({}),
            };

            let body = json!({
                "name": cred.name,
                "compartment": config.compartment,
                "kind": "static_token",
                "service": cred.capability,
                "metadata": metadata,
                "secret": secret,
            });

            let response = api.post(CONNECTIONS_PATH, body.to_string());
            let created: ConnectionRecord =
                read_response(response).map_err(|error| error.for_operation("credential add"))?;

            let scope = format_scope(&created.metadata);
            let output = format!(
                "Credential {} added (capability={} kind={} scope={})\n",
                created.name, created.service, created.kind, scope
            );
            write_output(io::stdout().lock(), &output)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

pub fn list_credentials(home: &Path, uid: u32) -> Result<ExitCode> {
    let home = ClientHome::open(home, uid)?;
    let config = home.config()?;
    let api_url = config
        .broker_url
        .as_deref()
        .unwrap_or(&config.dispatcher_url);
    let api = Dispatcher::open_url(&home, api_url)?;

    let response = api.get(CONNECTIONS_PATH, REQUEST_LIMIT);
    let listed: ConnectionListResponse =
        read_response(response).map_err(|error| error.for_operation("credential list"))?;

    let mut output = String::new();
    if listed.connections.is_empty() {
        if crate::ui::stdout_is_pretty() {
            output.push_str(&format!(
                "{}\n",
                crate::ui::paint("No registered credentials.", crate::ui::style_dim(), crate::ui::stdout_color())
            ));
        } else {
            output.push_str("No registered credentials.\n");
        }
    } else if crate::ui::stdout_is_pretty() {
        let color = crate::ui::stdout_color();
        let mut table = crate::ui::Table::new(&["NAME", "CAPABILITY", "KIND", "STATUS", "SCOPE"]);
        for conn in listed.connections {
            let status = if conn.status.is_empty() {
                "active"
            } else {
                conn.status.as_str()
            };
            let scope = format_scope(&conn.metadata);
            table.push(vec![
                crate::ui::Cell::styled(conn.name, crate::ui::style_bold()),
                crate::ui::Cell::plain(conn.service),
                crate::ui::Cell::dim(conn.kind),
                crate::ui::Cell::status(status),
                crate::ui::Cell::plain(scope),
            ]);
        }
        output.push_str(&table.render(color));
    } else {
        for conn in listed.connections {
            let status = if conn.status.is_empty() {
                "active"
            } else {
                conn.status.as_str()
            };
            let scope = format_scope(&conn.metadata);
            output.push_str(&format!(
                "{} {} {} {} scope={}\n",
                conn.name, conn.service, conn.kind, status, scope
            ));
        }
    }

    if crate::ui::stdout_is_pretty() {
        crate::ui::write_styled(&output)?;
    } else {
        write_output(io::stdout().lock(), &output)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn read_secret_from_stdin(label: &str) -> Result<String> {
    let mut raw = String::new();
    io::stdin()
        .lock()
        .take(MAX_SECRET_BYTES + 1)
        .read_to_string(&mut raw)
        .with_context(|| format!("reading {label} from stdin"))?;
    ensure!(
        raw.len() as u64 <= MAX_SECRET_BYTES,
        "{label} from stdin exceeds {MAX_SECRET_BYTES} bytes"
    );
    let trimmed = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(&raw);
    ensure!(
        !trimmed.trim().is_empty(),
        "{label} from stdin cannot be empty"
    );
    ensure!(
        !trimmed.chars().any(char::is_control),
        "{label} from stdin must not contain control characters"
    );
    Ok(trimmed.to_owned())
}

fn format_list(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_owned()
    } else {
        items.join(",")
    }
}

fn format_scope(metadata: &Value) -> String {
    if let Some(repo) = metadata.get("repository").and_then(Value::as_str)
        && !repo.is_empty()
    {
        return format!("repo:{repo}");
    }
    "compartment".to_owned()
}

fn parse_csv_identifiers<'a>(
    value: &'a str,
    label: &str,
    out: &mut Vec<&'a str>,
) -> Result<()> {
    ensure!(!value.is_empty(), "{label} list cannot be empty");
    for part in value.split(',') {
        ensure!(
            valid_identifier(part),
            "invalid {label} identifier: {part}"
        );
        if !out.contains(&part) {
            out.push(part);
        }
    }
    Ok(())
}

fn valid_slug(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
        })
}

fn valid_identifier(value: &str) -> bool {
    if !(1..=128).contains(&value.len()) {
        return false;
    }
    let bytes = value.as_bytes();
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let is_sep = |b: u8| matches!(b, b'.' | b'_' | b'-');
    if !is_alnum(bytes[0]) || !is_alnum(*bytes.last().unwrap()) {
        return false;
    }
    let mut prev_sep = false;
    for &b in bytes {
        if is_alnum(b) {
            prev_sep = false;
        } else if is_sep(b) && !prev_sep {
            prev_sep = true;
        } else {
            return false;
        }
    }
    true
}
