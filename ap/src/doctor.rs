use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value as YamlValue};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

const MCP_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

pub struct DoctorOptions<'a> {
    pub catalog: Option<&'a Path>,
    pub home: Option<&'a Path>,
    pub uid: u32,
    pub mcp_url: Option<&'a str>,
    pub mcp_token: Option<&'a str>,
    pub broker_url: Option<&'a str>,
    pub broker_token: Option<&'a str>,
    pub json: bool,
}

pub enum PlanFormat {
    Json,
    Yaml,
}

pub struct CredentialPlanOptions<'a> {
    pub template: &'a str,
    pub catalog: Option<&'a Path>,
    pub broker_url: Option<&'a str>,
    pub broker_token: Option<&'a str>,
    pub format: PlanFormat,
}

impl<'a> CredentialPlanOptions<'a> {
    pub fn parse(template: &'a str, rest: &'a [String]) -> Result<Self> {
        ensure!(
            !template.trim().is_empty(),
            "template name or path is required"
        );
        let mut catalog: Option<&'a Path> = None;
        let mut broker_url: Option<&'a str> = None;
        let mut broker_token: Option<&'a str> = None;
        let mut format = PlanFormat::Json;
        let mut format_seen = false;

        let mut i = 0;
        while i < rest.len() {
            match rest[i].as_str() {
                "--catalog" => {
                    ensure!(catalog.is_none(), "duplicate --catalog flag");
                    let value = rest
                        .get(i + 1)
                        .context("--catalog requires a directory path")?;
                    catalog = Some(Path::new(value));
                    i += 2;
                }
                "--broker-url" => {
                    ensure!(broker_url.is_none(), "duplicate --broker-url flag");
                    let value = rest.get(i + 1).context("--broker-url requires a URL")?;
                    ensure!(
                        value.starts_with("http://") || value.starts_with("https://"),
                        "--broker-url must start with http:// or https://"
                    );
                    broker_url = Some(value.as_str());
                    i += 2;
                }
                "--broker-token" => {
                    ensure!(broker_token.is_none(), "duplicate --broker-token flag");
                    let value = rest.get(i + 1).context("--broker-token requires a token")?;
                    ensure!(!value.trim().is_empty(), "--broker-token cannot be empty");
                    broker_token = Some(value.as_str());
                    i += 2;
                }
                "--json" => {
                    ensure!(!format_seen, "duplicate format flag");
                    format = PlanFormat::Json;
                    format_seen = true;
                    i += 1;
                }
                "--format" => {
                    ensure!(!format_seen, "duplicate --format flag");
                    let value = rest
                        .get(i + 1)
                        .context("--format requires json or yaml")?;
                    format = match value.as_str() {
                        "json" => PlanFormat::Json,
                        "yaml" | "yml" => PlanFormat::Yaml,
                        other => bail!("unsupported --format: {other} (expected json or yaml)"),
                    };
                    format_seen = true;
                    i += 2;
                }
                other => bail!("unknown credential plan option: {other}"),
            }
        }

        Ok(Self {
            template,
            catalog,
            broker_url,
            broker_token,
            format,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct CredentialIntrospectionEntry {
    name: String,
    provider: String,
    #[serde(default)]
    kind: String,
    status: String,
    #[serde(default)]
    expired: bool,
    #[serde(default)]
    missing_scopes: Vec<String>,
    #[serde(default)]
    over_privileged_scopes: Vec<String>,
    #[serde(default)]
    introspection_checked: bool,
    #[serde(default)]
    introspection_error: Option<String>,
    #[serde(default)]
    findings: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct BrokerIntrospectionResponse {
    #[serde(default)]
    checked: usize,
    #[serde(default)]
    credentials: Vec<CredentialIntrospectionEntry>,
}

#[derive(Default, Serialize)]
struct DoctorReport {
    templates_checked: usize,
    projects_checked: usize,
    routes_checked: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    live_mcp_tools: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credentials_checked: Option<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    credentials: Vec<CredentialIntrospectionEntry>,
    errors: Vec<String>,
    warnings: Vec<String>,
}

struct DeclaredMcpTools {
    template_name: String,
    toolkit: String,
    tools: Vec<String>,
}

fn dir_has_catalog_files(dir: &Path) -> bool {
    dir.join("templates").is_dir()
        || dir.join("projects").is_dir()
        || dir.join("routes.yml").is_file()
        || dir.join("projects.yml").is_file()
        || dir.join("repo_rules.yml").is_file()
        || dir.join("repo_rules.yaml").is_file()
}

fn resolve_catalog_dir(explicit: Option<&Path>, home: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    let cwd = Path::new(".");
    if dir_has_catalog_files(cwd) {
        return cwd.to_path_buf();
    }
    if let Some(home_dir) = home {
        let home_catalog = home_dir.join("catalog");
        if home_catalog.is_dir() && dir_has_catalog_files(&home_catalog) {
            return home_catalog;
        }
    }
    cwd.to_path_buf()
}

pub fn run_doctor(opts: DoctorOptions<'_>) -> Result<ExitCode> {
    let catalog_dir = resolve_catalog_dir(opts.catalog, opts.home);
    ensure!(
        catalog_dir.is_dir(),
        "catalog directory does not exist: {}",
        catalog_dir.display()
    );

    let mut report = DoctorReport::default();
    let mut declared_mcp_tools: Vec<DeclaredMcpTools> = Vec::new();

    let has_catalog = dir_has_catalog_files(&catalog_dir);
    if has_catalog {
        match ap_catalog::inspect::inspect_catalog(&catalog_dir) {
            Ok(inspect) => {
                report.templates_checked = inspect.templates_checked;
                report.projects_checked = inspect.projects_checked;
                report.routes_checked = inspect.routes_checked;
                report.errors.extend(inspect.errors);
                for v in inspect.violations {
                    report.errors.push(format!(
                        "template '{}' violated rule '{}': {}",
                        v.template, v.rule, v.message
                    ));
                }
                for tpl in &inspect.resolved_templates {
                    inspect_template_for_doctor(
                        tpl,
                        &mut declared_mcp_tools,
                        &mut report.errors,
                    );
                }
            }
            Err(err) => {
                report
                    .errors
                    .push(format!("catalog inspection failed: {err}"));
            }
        }
    }

    for name in ["connections.yml", "credentials.yml"] {
        let path = catalog_dir.join(name);
        if path.exists() {
            match load_yaml_file(&path) {
                Ok(doc) => check_unscoped_connections(&path, &doc, &mut report.errors),
                Err(err) => report
                    .errors
                    .push(format!("{}: invalid YAML ({err})", path.display())),
            }
        }
    }

    if let Some(mcp_url) = opts.mcp_url {
        match fetch_live_mcp_tools(mcp_url, opts.mcp_token) {
            Ok(live_tools) => {
                report.live_mcp_tools = Some(live_tools.len());
                for decl in &declared_mcp_tools {
                    for tool_pattern in &decl.tools {
                        if !tool_exists_on_server(tool_pattern, &live_tools) {
                            report.errors.push(format!(
                                "template '{}' toolkit '{}': MCP tool '{}' not found on live server",
                                decl.template_name, decl.toolkit, tool_pattern
                            ));
                        }
                    }
                }
            }
            Err(err) => {
                report
                    .errors
                    .push(format!("MCP tools/list check failed for {mcp_url}: {err}"));
            }
        }
    }

    let mut home_broker_url: Option<String> = None;
    let mut home_broker_token: Option<String> = None;
    let mut home_compartment: Option<String> = None;
    let mut remote_checked = opts.mcp_url.is_some();

    if let Some(home_dir) = opts.home {
        let runtime_dir = if home_dir.join("runtime").is_dir() {
            Some(home_dir.join("runtime"))
        } else if home_dir.join("runtime.json").is_file() {
            Some(home_dir.to_path_buf())
        } else {
            None
        };
        if let Some(dir) = runtime_dir
            && crate::install::supports_reflink(&dir) == Some(false)
        {
            report
                .warnings
                .push(crate::install::reflink_warning(&dir));
        }
        if crate::init::is_daemon_home(home_dir).unwrap_or(false)
            && let Some(warning) = crate::install::kvm_warning()
        {
            report.warnings.push(warning);
        }
    }

    if opts.catalog.is_none()
        && let Some(home_dir) = opts.home
        && home_dir.join("client.json").exists()
    {
        let live_check = crate::init::local_daemon_live_check(home_dir);
        let skip_reason = match live_check {
            crate::init::LocalDaemonLiveCheck::Stopped => Some(
                "local daemon is not running (run `ap start`); skipping live dispatcher/broker checks",
            ),
            crate::init::LocalDaemonLiveCheck::NoControlPlaneServices => Some(
                "local daemon has no control-plane services configured in daemon/services.json (re-run `ap init --bundle <DIR>`); skipping live dispatcher/broker checks",
            ),
            crate::init::LocalDaemonLiveCheck::NotDaemonHome
            | crate::init::LocalDaemonLiveCheck::Running { .. } => None,
        };
        if let Some(reason) = skip_reason {
            match crate::client::ClientHome::open(home_dir, opts.uid)
                .and_then(|h| h.config().map(|c| (h, c)))
            {
                Ok((client_home, config)) => {
                    if let Err(err) = crate::client::Dispatcher::open(&client_home, &config) {
                        report.errors.push(format!(
                            "invalid dispatcher configuration in {}: {err}",
                            home_dir.join("client.json").display()
                        ));
                    }
                    if config.broker_url.is_some()
                        && let Err(err) =
                            crate::client::Dispatcher::open_broker(&client_home, &config)
                    {
                        report.errors.push(format!(
                            "invalid broker configuration in {}: {err}",
                            home_dir.join("client.json").display()
                        ));
                    }
                    report.warnings.push(reason.to_owned());
                }
                Err(err) => {
                    report.errors.push(format!(
                        "failed to load operator home {}: {err}",
                        home_dir.display()
                    ));
                }
            }
        } else {
            let (check_dispatcher, check_broker) = match live_check {
                crate::init::LocalDaemonLiveCheck::Running {
                    has_dispatcher,
                    has_broker,
                } => (has_dispatcher, has_broker),
                crate::init::LocalDaemonLiveCheck::NotDaemonHome => (true, true),
                crate::init::LocalDaemonLiveCheck::Stopped
                | crate::init::LocalDaemonLiveCheck::NoControlPlaneServices => {
                    unreachable!("handled above")
                }
            };
            remote_checked = true;
            match crate::client::ClientHome::open(home_dir, opts.uid)
                .and_then(|h| h.config().map(|c| (h, c)))
            {
                Ok((client_home, config)) => {
                    match crate::client::Dispatcher::open(&client_home, &config) {
                        Ok(dispatcher) if check_dispatcher => {
                            let mut dispatcher_healthy = false;
                            match dispatcher.get("/health", Duration::from_secs(5)) {
                                Ok(resp) if resp.status().is_success() => {
                                    dispatcher_healthy = true;
                                }
                                Ok(resp) => {
                                    report.errors.push(format!(
                                        "dispatcher health check at {} returned HTTP {}",
                                        config.dispatcher_url,
                                        resp.status().as_u16()
                                    ));
                                }
                                Err(err) => {
                                    report.errors.push(format!(
                                        "dispatcher health check failed for {}: {err}",
                                        config.dispatcher_url
                                    ));
                                }
                            }

                            if dispatcher_healthy
                                && report.projects_checked == 0
                                && report.templates_checked == 0
                            {
                                match dispatcher.get("/v1/projects", Duration::from_secs(5)) {
                                    Ok(resp) if resp.status().is_success() => {
                                        match resp.json::<serde_json::Value>() {
                                            Ok(payload) => {
                                                if let Some(projects) =
                                                    payload.get("projects").and_then(|p| p.as_array())
                                                {
                                                    report.projects_checked = projects.len();
                                                    let mut remote_templates = BTreeSet::new();
                                                    for project in projects {
                                                        if let Some(tmpl) = project
                                                            .get("default_template")
                                                            .or_else(|| project.get("template"))
                                                            .and_then(|v| v.as_str())
                                                            .filter(|s| !s.trim().is_empty())
                                                        {
                                                            remote_templates.insert(tmpl.to_owned());
                                                        }
                                                    }
                                                    report.templates_checked = remote_templates.len();
                                                }
                                            }
                                            Err(err) => {
                                                report.errors.push(format!(
                                                    "failed to parse remote projects from {}: {err}",
                                                    config.dispatcher_url
                                                ));
                                            }
                                        }
                                    }
                                    Ok(resp) => {
                                        report.errors.push(format!(
                                            "dispatcher projects check at {} returned HTTP {}",
                                            config.dispatcher_url,
                                            resp.status().as_u16()
                                        ));
                                    }
                                    Err(err) => {
                                        report.errors.push(format!(
                                            "dispatcher projects check failed for {}: {err}",
                                            config.dispatcher_url
                                        ));
                                    }
                                }
                            }
                        }
                        Ok(_) => {
                            report.warnings.push(
                                "local daemon has no dispatcher service configured; skipping live dispatcher checks"
                                    .to_owned(),
                            );
                        }
                        Err(err) => {
                            report.errors.push(format!(
                                "invalid dispatcher configuration in {}: {err}",
                                home_dir.join("client.json").display()
                            ));
                        }
                    }

                    home_compartment = Some(config.compartment.clone());
                    if let Some(broker_url) = config.broker_url.clone() {
                        if !check_broker {
                            if let Err(err) =
                                crate::client::Dispatcher::open_broker(&client_home, &config)
                            {
                                report.errors.push(format!(
                                    "invalid broker configuration in {}: {err}",
                                    home_dir.join("client.json").display()
                                ));
                            } else {
                                report.warnings.push(
                                    "local daemon has no broker service configured; skipping live broker checks"
                                        .to_owned(),
                                );
                            }
                        } else {
                            home_broker_url = Some(broker_url.clone());
                            home_broker_token = client_home.read_broker_token();
                            if report.routes_checked == 0 {
                                match crate::client::Dispatcher::open_broker(&client_home, &config)
                                {
                                    Ok(broker_api) => {
                                        match broker_api.get("/v1/routes", Duration::from_secs(5)) {
                                            Ok(resp) if resp.status().is_success() => {
                                                match resp.json::<serde_json::Value>() {
                                                    Ok(payload) => {
                                                        if let Some(routes) = payload
                                                            .get("routes")
                                                            .and_then(|r| r.as_array())
                                                        {
                                                            report.routes_checked = routes.len();
                                                        }
                                                    }
                                                    Err(err) => {
                                                        report.errors.push(format!(
                                                            "failed to parse remote routes from {broker_url}: {err}"
                                                        ));
                                                    }
                                                }
                                            }
                                            Ok(resp) => {
                                                report.errors.push(format!(
                                                    "broker routes check at {broker_url} returned HTTP {}",
                                                    resp.status().as_u16()
                                                ));
                                            }
                                            Err(err) => {
                                                report.errors.push(format!(
                                                    "broker routes check failed for {broker_url}: {err}"
                                                ));
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        report.errors.push(format!(
                                            "invalid broker configuration in {}: {err}",
                                            home_dir.join("client.json").display()
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    report.errors.push(format!(
                        "failed to load operator home {}: {err}",
                        home_dir.display()
                    ));
                }
            }
        }
    }

    let env_broker_url = env::var("AP_BROKER_URL").ok().filter(|v| !v.trim().is_empty());
    let env_broker_token = env::var("AP_BROKER_TOKEN")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let effective_broker_url = opts
        .broker_url
        .or(env_broker_url.as_deref())
        .or(home_broker_url.as_deref());
    let effective_broker_token = opts
        .broker_token
        .or(env_broker_token.as_deref())
        .or(home_broker_token.as_deref());
    if effective_broker_url.is_some() {
        remote_checked = true;
    }

    if let Some(broker_url) = effective_broker_url {
        match introspect_broker_credentials(
            broker_url,
            effective_broker_token,
            home_compartment.as_deref(),
        ) {
            Ok(resp) => {
                report.credentials_checked = Some(resp.checked);
                for entry in resp.credentials {
                    let errors_before = report.errors.len();
                    if entry.kind == "route_oauth" && !entry.findings.is_empty() {
                        for finding in &entry.findings {
                            report.errors.push(finding.clone());
                        }
                    } else {
                        if entry.expired {
                            report.errors.push(format!(
                                "credential '{}' ({}) is expired",
                                entry.name, entry.provider
                            ));
                        }
                        if !entry.missing_scopes.is_empty() {
                            report.errors.push(format!(
                                "credential '{}' ({}) is missing scopes: {}",
                                entry.name,
                                entry.provider,
                                entry.missing_scopes.join(", ")
                            ));
                        }
                        if !entry.over_privileged_scopes.is_empty() {
                            let msg = format!(
                                "credential '{}' ({}) has over-privileged scopes: {}",
                                entry.name,
                                entry.provider,
                                entry.over_privileged_scopes.join(", ")
                            );
                            report.warnings.push(msg.clone());
                            report.errors.push(msg);
                        }
                        if let Some(ref err) = entry.introspection_error {
                            report.errors.push(format!(
                                "credential '{}' ({}) introspection failed: {err}",
                                entry.name, entry.provider
                            ));
                        }
                    }
                    if entry.status != "ok" && report.errors.len() == errors_before {
                        if entry.findings.is_empty() {
                            report.errors.push(format!(
                                "credential '{}' ({}) reported status '{}'",
                                entry.name, entry.provider, entry.status
                            ));
                        } else {
                            for finding in &entry.findings {
                                report.errors.push(finding.clone());
                            }
                        }
                    }
                    report.credentials.push(entry);
                }
            }
            Err(err) => {
                report.errors.push(format!(
                    "broker credential introspection failed for {broker_url}: {err}"
                ));
            }
        }
    }

    if report.templates_checked == 0
        && report.projects_checked == 0
        && report.routes_checked == 0
        && report.credentials_checked.unwrap_or(0) == 0
        && report.live_mcp_tools.is_none()
        && report.errors.is_empty()
    {
        if !remote_checked {
            report.errors.push(format!(
                "no catalog files found in {} and no client.json configured (pass --catalog or --home)",
                catalog_dir.display()
            ));
        } else {
            report.warnings.push(
                "remote health checks succeeded but reported 0 templates, 0 projects, 0 routes, and 0 broker credentials"
                    .to_owned(),
            );
        }
    }

    if opts.json {
        let payload = serde_json::json!({
            "ok": report.errors.is_empty(),
            "templates_checked": report.templates_checked,
            "projects_checked": report.projects_checked,
            "routes_checked": report.routes_checked,
            "live_mcp_tools": report.live_mcp_tools,
            "credentials_checked": report.credentials_checked,
            "credentials": report.credentials,
            "errors": report.errors,
            "warnings": report.warnings,
        });
        write_stdout(&format!("{}\n", serde_json::to_string_pretty(&payload)?))?;
        return Ok(if report.errors.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    let pretty = crate::ui::stdout_is_pretty();
    let color = crate::ui::stdout_color();
    let mut out = String::new();
    let summary = format!(
        "Checked {} templates, {} projects, {} routes{}{}",
        report.templates_checked,
        report.projects_checked,
        report.routes_checked,
        report
            .live_mcp_tools
            .map(|c| format!(", {c} live MCP tools"))
            .unwrap_or_default(),
        report
            .credentials_checked
            .map(|c| format!(", {c} broker credentials"))
            .unwrap_or_default(),
    );
    if pretty {
        out.push_str(&format!("{}\n", crate::ui::paint(&summary, crate::ui::style_dim(), color)));
    } else {
        out.push_str(&format!("{summary}\n"));
    }

    for warning in &report.warnings {
        if pretty {
            out.push_str(&format!(
                "{} {warning}\n",
                crate::ui::paint("⚠ WARN:", crate::ui::style_yellow(), color)
            ));
        } else {
            out.push_str(&format!("WARN: {warning}\n"));
        }
    }
    for error in &report.errors {
        if pretty {
            out.push_str(&format!(
                "{} {error}\n",
                crate::ui::paint("✖ ERROR:", crate::ui::style_red_bold(), color)
            ));
        } else {
            out.push_str(&format!("ERROR: {error}\n"));
        }
    }

    if report.errors.is_empty() {
        if pretty {
            out.push_str(&format!(
                "{}\n",
                crate::ui::paint("✓ Doctor OK", crate::ui::style_green_bold(), color)
            ));
        } else {
            out.push_str("Doctor OK\n");
        }
        write_stdout(&out)?;
        Ok(ExitCode::SUCCESS)
    } else {
        let failed = format!("Doctor failed with {} error(s)", report.errors.len());
        if pretty {
            out.push_str(&format!(
                "{}\n",
                crate::ui::paint(&failed, crate::ui::style_red_bold(), color)
            ));
        } else {
            out.push_str(&format!("{failed}\n"));
        }
        write_stdout(&out)?;
        Ok(ExitCode::FAILURE)
    }
}

#[derive(Serialize)]
struct CredentialPlan {
    template: String,
    providers: BTreeMap<String, ProviderPermissionBlock>,
    mcp: BTreeMap<String, McpToolkitScaffold>,
}

#[derive(Default, Serialize)]
struct ProviderPermissionBlock {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    connections: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    repositories: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    permissions: BTreeMap<String, String>,
}

#[derive(Default, Serialize)]
struct McpToolkitScaffold {
    #[serde(skip_serializing_if = "Option::is_none")]
    connection: Option<String>,
    granted: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    requestable: Vec<String>,
}

pub fn run_credential_plan(opts: CredentialPlanOptions<'_>) -> Result<ExitCode> {
    let env_broker_url = env::var("AP_BROKER_URL").ok().filter(|v| !v.trim().is_empty());
    let env_broker_token = env::var("AP_BROKER_TOKEN")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let effective_broker_url = if opts.catalog.is_some() {
        opts.broker_url
    } else {
        opts.broker_url.or(env_broker_url.as_deref())
    };
    let effective_broker_token = opts.broker_token.or(env_broker_token.as_deref());

    if let Some(broker_url) = effective_broker_url {
        let remote_plan =
            fetch_broker_credential_plan(broker_url, effective_broker_token, opts.template)?;
        let rendered = match opts.format {
            PlanFormat::Json => format!("{}\n", serde_json::to_string_pretty(&remote_plan)?),
            PlanFormat::Yaml => serde_yaml_ng::to_string(&remote_plan)?,
        };
        write_stdout(&rendered)?;
        return Ok(ExitCode::SUCCESS);
    }

    let template_path = Path::new(opts.template);
    let doc = if template_path.is_file() {
        load_yaml_file(template_path)
            .with_context(|| format!("reading template {}", template_path.display()))?
    } else {
        let root = opts.catalog.unwrap_or_else(|| Path::new("."));
        let snapshot = ap_catalog::loader::load_catalog(
            root.to_str().context("catalog path must be UTF-8")?,
            "HEAD",
            ap_catalog::loader::LoadOptions::default(),
        )
        .map_err(|error| anyhow::anyhow!("loading catalog: {}", error.message))?;
        let template = snapshot.raw_templates.get(opts.template).with_context(|| {
            format!(
                "template '{}' not found under {}",
                opts.template,
                root.display()
            )
        })?;
        serde_yaml_ng::to_value(template)?
    };
    let mapping = doc
        .as_mapping()
        .context("template YAML root must be a mapping")?;

    let template_name = yaml_str(mapping, "name")
        .map(str::to_owned)
        .unwrap_or_else(|| {
            template_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(opts.template)
                .to_owned()
        });

    let mut gh_connections = BTreeSet::new();
    let mut gh_repos = BTreeSet::new();
    let mut gh_perms: BTreeMap<String, String> = BTreeMap::new();
    let mut mcp_map: BTreeMap<String, McpToolkitScaffold> = BTreeMap::new();

    let mut template_repos = BTreeSet::new();
    if let Some(repos) = yaml_seq(mapping, "repositories") {
        for item in repos {
            if let Some(s) = item.as_str() {
                if let Some(slug) = extract_github_slug(s) {
                    template_repos.insert(slug);
                }
            } else if let Some(m) = item.as_mapping()
                && let Some(url) = yaml_str(m, "url")
                && let Some(slug) = extract_github_slug(url)
            {
                template_repos.insert(slug);
            }
        }
    }

    if let Some(grants_map) = yaml_mapping(mapping, "grants") {
        if let Some(env_map) = yaml_mapping(grants_map, "env") {
            for (var_key, var_val) in env_map {
                let Some(entry) = var_val.as_mapping() else {
                    continue;
                };
                let var_name = var_key.as_str().unwrap_or("");
                let is_github = var_name == "GH_TOKEN"
                    || var_name == "GITHUB_TOKEN"
                    || yaml_str(entry, "provider") == Some("github")
                    || yaml_str(entry, "capability") == Some("github")
                    || yaml_str(entry, "connection")
                        .is_some_and(|c| c.to_ascii_lowercase().contains("github"))
                    || yaml_seq(entry, "repositories").is_some();

                if is_github {
                    if let Some(conn) = yaml_str(entry, "connection") {
                        gh_connections.insert(conn.to_owned());
                    }
                    if let Some(repos) = yaml_seq(entry, "repositories") {
                        for r in repos.iter().filter_map(YamlValue::as_str) {
                            gh_repos.insert(r.to_owned());
                        }
                    }
                    if let Some(perms) = yaml_mapping(entry, "permissions") {
                        for (k, v) in perms {
                            if let (Some(pk), Some(pv)) = (k.as_str(), v.as_str()) {
                                merge_github_permission(&mut gh_perms, pk, pv);
                            }
                        }
                    }
                }
            }
        }

        if let Some(mcp_grants) = yaml_mapping(grants_map, "mcp") {
            for (tk_key, tk_val) in mcp_grants {
                let Some(toolkit) = tk_key.as_str() else {
                    continue;
                };
                let Some(entry) = tk_val.as_mapping() else {
                    continue;
                };
                let connection = yaml_str(entry, "connection").map(str::to_owned);
                let granted = yaml_string_list(entry, "granted");
                let requestable = yaml_string_list(entry, "requestable");
                mcp_map.insert(
                    toolkit.to_owned(),
                    McpToolkitScaffold {
                        connection,
                        granted,
                        requestable,
                    },
                );
            }
        }
    }

    for key in ["grants", "sandbox_grants"] {
        if let Some(list) = yaml_seq(mapping, key) {
            for item in list {
                let Some(entry) = item.as_mapping() else {
                    continue;
                };
                let Some(cap) = yaml_str(entry, "capability") else {
                    continue;
                };
                let actions = yaml_string_list(entry, "actions");
                let resources = yaml_string_list(entry, "resources");

                if cap == "github" || cap == "git" {
                    if let Some(conn) = yaml_str(entry, "connection") {
                        gh_connections.insert(conn.to_owned());
                    }
                    let mut added_repo = false;
                    for res in &resources {
                        if res != "*" {
                            gh_repos.insert(res.clone());
                            added_repo = true;
                        }
                    }
                    if !added_repo {
                        for slug in &template_repos {
                            gh_repos.insert(slug.clone());
                        }
                    }
                    if actions.is_empty() && yaml_str(entry, "delivery") == Some("stand_in") {
                        merge_github_permission(&mut gh_perms, "contents", "write");
                        if cap == "github" {
                            merge_github_permission(&mut gh_perms, "pull_requests", "write");
                        }
                    } else {
                        for action in &actions {
                            match action.as_str() {
                                "read" | "fetch" => {
                                    merge_github_permission(&mut gh_perms, "contents", "read");
                                }
                                "write" | "push" | "push_branch" => {
                                    merge_github_permission(&mut gh_perms, "contents", "write");
                                }
                                "open_pr" | "pr" | "pull_requests" => {
                                    merge_github_permission(
                                        &mut gh_perms,
                                        "pull_requests",
                                        "write",
                                    );
                                }
                                "comment" | "issues" => {
                                    merge_github_permission(&mut gh_perms, "issues", "write");
                                }
                                _ => {}
                            }
                        }
                    }
                } else if key == "grants" {
                    let scaffold = mcp_map.entry(cap.to_owned()).or_default();
                    if scaffold.connection.is_none() {
                        scaffold.connection = yaml_str(entry, "connection").map(str::to_owned);
                    }
                    for action in actions {
                        let tool_hint = format!("{action}_*");
                        if !scaffold.granted.contains(&tool_hint) {
                            scaffold.granted.push(tool_hint);
                        }
                    }
                }
            }
        }
    }

    let mut providers = BTreeMap::new();
    if !gh_connections.is_empty() || !gh_repos.is_empty() || !gh_perms.is_empty() {
        providers.insert(
            "github".to_owned(),
            ProviderPermissionBlock {
                connections: gh_connections.into_iter().collect(),
                repositories: gh_repos.into_iter().collect(),
                permissions: gh_perms,
            },
        );
    }

    let plan = CredentialPlan {
        template: template_name,
        providers,
        mcp: mcp_map,
    };

    let rendered = match opts.format {
        PlanFormat::Json => format!("{}\n", serde_json::to_string_pretty(&plan)?),
        PlanFormat::Yaml => serde_yaml_ng::to_string(&plan)?,
    };
    write_stdout(&rendered)?;
    Ok(ExitCode::SUCCESS)
}

fn inspect_template_for_doctor(
    tpl: &serde_json::Value,
    declared_mcp_tools: &mut Vec<DeclaredMcpTools>,
    errors: &mut Vec<String>,
) {
    let Some(obj) = tpl.as_object() else {
        return;
    };
    let template_name = obj
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_owned();

    if let Some(grants) = obj.get("grants").and_then(|v| v.as_object()) {
        if let Some(env_map) = grants.get("env").and_then(|v| v.as_object()) {
            for (var_name, var_val) in env_map {
                if let Some(entry) = var_val.as_object()
                    && is_unscoped_static_token_json(entry)
                {
                    errors.push(format!(
                        "template '{template_name}': grants.env.{var_name} uses an unscoped static token (must specify repositories/scopes/permissions or move to MCP gateway)"
                    ));
                }
            }
        }
        if let Some(mcp_map) = grants.get("mcp").and_then(|v| v.as_object()) {
            for (toolkit, tk_val) in mcp_map {
                if let Some(entry) = tk_val.as_object() {
                    let mut tools: Vec<String> = Vec::new();
                    for field in ["granted", "requestable"] {
                        if let Some(arr) = entry.get(field).and_then(|v| v.as_array()) {
                            tools.extend(arr.iter().filter_map(|v| v.as_str().map(str::to_owned)));
                        }
                    }
                    if !tools.is_empty() {
                        declared_mcp_tools.push(DeclaredMcpTools {
                            template_name: template_name.clone(),
                            toolkit: toolkit.clone(),
                            tools,
                        });
                    }
                }
            }
        }
    }

    if let Some(sandbox_grants) = obj.get("sandbox_grants").and_then(|v| v.as_array()) {
        for (idx, item) in sandbox_grants.iter().enumerate() {
            if let Some(entry) = item.as_object()
                && is_unscoped_static_token_json(entry)
            {
                let cap = entry
                    .get("capability")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                errors.push(format!(
                    "template '{template_name}': sandbox_grants[{idx}] ({cap}) uses an unscoped static token"
                ));
            }
        }
    }
}

fn is_unscoped_static_token_json(entry: &serde_json::Map<String, serde_json::Value>) -> bool {
    let is_static = entry.get("kind").and_then(|v| v.as_str()) == Some("static_token")
        || entry.get("delivery").and_then(|v| v.as_str()) == Some("static_token")
        || entry.get("unscoped").and_then(|v| v.as_bool()) == Some(true);
    if !is_static {
        return false;
    }
    let has_repos = entry
        .get("repositories")
        .and_then(|v| v.as_array())
        .is_some_and(|s| !s.is_empty())
        || entry
            .get("repository")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty());
    let has_scopes = entry
        .get("scopes")
        .and_then(|v| v.as_array())
        .is_some_and(|s| !s.is_empty())
        || entry
            .get("scope")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty());
    let has_permissions = entry
        .get("permissions")
        .and_then(|v| v.as_object())
        .is_some_and(|m| !m.is_empty());
    let has_narrow_resources = entry
        .get("resources")
        .and_then(|v| v.as_array())
        .is_some_and(|s| !s.is_empty() && !s.iter().any(|v| v.as_str() == Some("*")));
    !(has_repos || has_scopes || has_permissions || has_narrow_resources)
}

fn check_unscoped_connections(path: &Path, doc: &YamlValue, errors: &mut Vec<String>) {
    if let Some(mapping) = doc.as_mapping() {
        for (key, val) in mapping {
            let name = key.as_str().unwrap_or("<unknown>");
            if let Some(entry) = val.as_mapping()
                && is_unscoped_static_token(entry)
            {
                errors.push(format!(
                    "{}: connection '{}' is an unscoped static token",
                    path.display(),
                    name
                ));
            }
        }
    } else if let Some(seq) = doc.as_sequence() {
        for (idx, item) in seq.iter().enumerate() {
            if let Some(entry) = item.as_mapping()
                && is_unscoped_static_token(entry)
            {
                let name = yaml_str(entry, "name").unwrap_or("unknown");
                errors.push(format!(
                    "{}: entry[{}] '{}' is an unscoped static token",
                    path.display(),
                    idx,
                    name
                ));
            }
        }
    }
}

fn is_unscoped_static_token(entry: &Mapping) -> bool {
    let is_static = yaml_str(entry, "kind") == Some("static_token")
        || yaml_str(entry, "delivery") == Some("static_token")
        || entry
            .get(YamlValue::String("unscoped".to_owned()))
            .and_then(YamlValue::as_bool)
            == Some(true);

    if !is_static {
        return false;
    }

    let has_repos = yaml_seq(entry, "repositories").is_some_and(|s| !s.is_empty())
        || yaml_str(entry, "repository").is_some_and(|s| !s.trim().is_empty());
    let has_scopes = yaml_seq(entry, "scopes").is_some_and(|s| !s.is_empty())
        || yaml_str(entry, "scope").is_some_and(|s| !s.trim().is_empty());
    let has_permissions = yaml_mapping(entry, "permissions").is_some_and(|m| !m.is_empty());
    let has_narrow_resources = yaml_seq(entry, "resources")
        .is_some_and(|s| !s.is_empty() && !s.iter().any(|v| v.as_str() == Some("*")));

    !(has_repos || has_scopes || has_permissions || has_narrow_resources)
}

fn introspect_broker_credentials(
    broker_url: &str,
    broker_token: Option<&str>,
    compartment: Option<&str>,
) -> Result<BrokerIntrospectionResponse> {
    let url = format!("{}/v1/credentials/introspect", broker_url.trim_end_matches('/'));
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(MCP_HTTP_TIMEOUT)
        .build()
        .context("building HTTP client")?;

    let payload = match compartment {
        Some(c) if !c.trim().is_empty() => serde_json::json!({ "compartment": c }).to_string(),
        _ => "{}".to_owned(),
    };
    let mut req = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .body(payload);
    if let Some(token) = broker_token {
        req = req.header("Authorization", format!("Bearer {token}"));
    }

    let resp = req
        .send()
        .with_context(|| format!("sending credential introspection request to {url}"))?;
    let status = resp.status();
    let body = resp
        .text()
        .context("reading credential introspection response")?;
    ensure!(
        status.is_success(),
        "broker returned HTTP {status}: {}",
        body.trim()
    );

    serde_json::from_str(&body).context("parsing broker credential introspection JSON")
}

fn fetch_broker_credential_plan(
    broker_url: &str,
    broker_token: Option<&str>,
    template: &str,
) -> Result<serde_json::Value> {
    let encoded_template = url_encode_query_value(template);
    let url = format!(
        "{}/v1/credentials/plan?template={encoded_template}",
        broker_url.trim_end_matches('/')
    );
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(MCP_HTTP_TIMEOUT)
        .build()
        .context("building HTTP client")?;

    let mut req = client.get(&url).header("Accept", "application/json");
    if let Some(token) = broker_token {
        req = req.header("Authorization", format!("Bearer {token}"));
    }

    let resp = req
        .send()
        .with_context(|| format!("fetching credential plan from {url}"))?;
    let status = resp.status();
    let body = resp.text().context("reading credential plan response")?;
    ensure!(
        status.is_success(),
        "broker returned HTTP {status}: {}",
        body.trim()
    );

    serde_json::from_str(&body).context("parsing broker credential plan JSON")
}

fn url_encode_query_value(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn fetch_live_mcp_tools(mcp_url: &str, mcp_token: Option<&str>) -> Result<BTreeSet<String>> {
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(MCP_HTTP_TIMEOUT)
        .build()
        .context("building HTTP client")?;

    let mut req = client
        .post(mcp_url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#);

    if let Some(token) = mcp_token {
        req = req.header("Authorization", format!("Bearer {token}"));
    }

    let resp = req.send().context("sending MCP tools/list request")?;
    let status = resp.status();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let body = resp.text().context("reading MCP tools/list response")?;
    ensure!(status.is_success(), "server returned HTTP {status}");

    let json_payload = if content_type.contains("text/event-stream") {
        extract_sse_json_payload(&body)
            .context("no JSON-RPC data frame found in SSE tools/list response")?
    } else {
        body
    };

    let parsed: serde_json::Value =
        serde_json::from_str(&json_payload).context("parsing MCP tools/list JSON")?;
    let tools = parsed
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .context("MCP tools/list response missing result.tools array")?;

    let mut names = BTreeSet::new();
    for tool in tools {
        if let Some(name) = tool.get("name").and_then(|n| n.as_str())
            && !name.trim().is_empty()
        {
            names.insert(name.to_owned());
        }
    }
    Ok(names)
}

fn extract_sse_json_payload(body: &str) -> Option<String> {
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            let trimmed = rest.trim();
            if trimmed.starts_with('{') {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn tool_exists_on_server(pattern: &str, live_tools: &BTreeSet<String>) -> bool {
    if !pattern.contains('*') && !pattern.contains('?') {
        return live_tools.contains(pattern);
    }
    live_tools.iter().any(|name| glob_match(pattern, name))
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let s: Vec<char> = text.chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = si;
            pi += 1;
        } else if let Some(star) = star_idx {
            pi = star + 1;
            match_idx += 1;
            si = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn merge_github_permission(perms: &mut BTreeMap<String, String>, key: &str, level: &str) {
    let rank = |lvl: &str| match lvl {
        "admin" => 3,
        "write" => 2,
        "read" => 1,
        _ => 0,
    };
    match perms.get(key) {
        Some(existing) if rank(existing) >= rank(level) => {}
        _ => {
            perms.insert(key.to_owned(), level.to_owned());
        }
    }
}

fn extract_github_slug(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches(".git");
    if let Some(rest) = trimmed.strip_prefix("https://github.com/") {
        let mut parts = rest.split('/');
        let owner = parts.next()?;
        let repo = parts.next()?;
        if !owner.is_empty() && !repo.is_empty() {
            return Some(format!("{owner}/{repo}"));
        }
    }
    if let Some(rest) = trimmed.strip_prefix("git@github.com:") {
        let mut parts = rest.split('/');
        let owner = parts.next()?;
        let repo = parts.next()?;
        if !owner.is_empty() && !repo.is_empty() {
            return Some(format!("{owner}/{repo}"));
        }
    }
    None
}

fn load_yaml_file(path: &Path) -> Result<YamlValue> {
    let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let parsed: YamlValue =
        serde_yaml_ng::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    Ok(parsed)
}

fn yaml_str<'a>(map: &'a Mapping, key: &str) -> Option<&'a str> {
    map.get(YamlValue::String(key.to_owned()))
        .and_then(YamlValue::as_str)
}

fn yaml_seq<'a>(map: &'a Mapping, key: &str) -> Option<&'a Vec<YamlValue>> {
    map.get(YamlValue::String(key.to_owned()))
        .and_then(YamlValue::as_sequence)
}

fn yaml_mapping<'a>(map: &'a Mapping, key: &str) -> Option<&'a Mapping> {
    map.get(YamlValue::String(key.to_owned()))
        .and_then(YamlValue::as_mapping)
}

fn yaml_string_list(map: &Mapping, key: &str) -> Vec<String> {
    yaml_seq(map, key)
        .map(|seq| {
            seq.iter()
                .filter_map(YamlValue::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn write_stdout(output: &str) -> Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(output.as_bytes())?;
    stdout.flush()?;
    Ok(())
}
