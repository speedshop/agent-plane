use anyhow::{Context, Result, bail, ensure};
use reqwest::blocking::Client;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);

pub enum LoginMode {
    McpOauth {
        service: String,
        mcp_url: String,
        scope: Option<String>,
    },
    AwsSso {
        start_url: String,
        account_id: String,
        role: String,
        region: String,
        oidc_base_url: Option<String>,
    },
}

pub struct LoginCredentialOptions {
    pub name: String,
    pub compartment: String,
    pub broker_url: Option<String>,
    pub broker_token_file: Option<PathBuf>,
    pub no_browser: bool,
    pub mode: LoginMode,
}

impl LoginCredentialOptions {
    pub fn parse(name: &str, rest: &[String]) -> Result<Self> {
        ensure!(!name.trim().is_empty(), "credential name is required");

        let mut compartment: Option<String> = None;
        let mut service: Option<String> = None;
        let mut mcp_url: Option<String> = None;
        let mut scope: Option<String> = None;
        let mut aws_sso = false;
        let mut start_url: Option<String> = None;
        let mut account_id: Option<String> = None;
        let mut role: Option<String> = None;
        let mut region: Option<String> = None;
        let mut oidc_base_url: Option<String> = None;
        let mut broker_url: Option<String> = None;
        let mut broker_token_file: Option<PathBuf> = None;
        let mut no_browser = false;

        let mut i = 0;
        while i < rest.len() {
            match rest[i].as_str() {
                "--compartment" => {
                    compartment = Some(next_arg(rest, i, "--compartment")?);
                    i += 2;
                }
                "--service" => {
                    service = Some(next_arg(rest, i, "--service")?);
                    i += 2;
                }
                "--mcp-url" => {
                    mcp_url = Some(next_arg(rest, i, "--mcp-url")?);
                    i += 2;
                }
                "--scope" => {
                    scope = Some(next_arg(rest, i, "--scope")?);
                    i += 2;
                }
                "--aws-sso" => {
                    aws_sso = true;
                    i += 1;
                }
                "--start-url" => {
                    start_url = Some(next_arg(rest, i, "--start-url")?);
                    i += 2;
                }
                "--account-id" => {
                    account_id = Some(next_arg(rest, i, "--account-id")?);
                    i += 2;
                }
                "--role" => {
                    role = Some(next_arg(rest, i, "--role")?);
                    i += 2;
                }
                "--region" => {
                    region = Some(next_arg(rest, i, "--region")?);
                    i += 2;
                }
                "--oidc-base-url" => {
                    oidc_base_url = Some(next_arg(rest, i, "--oidc-base-url")?);
                    i += 2;
                }
                "--broker-url" => {
                    broker_url = Some(next_arg(rest, i, "--broker-url")?);
                    i += 2;
                }
                "--broker-token-file" => {
                    broker_token_file = Some(PathBuf::from(next_arg(rest, i, "--broker-token-file")?));
                    i += 2;
                }
                "--no-browser" => {
                    no_browser = true;
                    i += 1;
                }
                other => bail!("unknown credential login option: {other}"),
            }
        }

        let compartment = compartment.context("--compartment is required")?;
        let mode = if aws_sso {
            ensure!(
                mcp_url.is_none(),
                "--aws-sso and --mcp-url are mutually exclusive"
            );
            LoginMode::AwsSso {
                start_url: start_url.context("--start-url is required with --aws-sso")?,
                account_id: account_id.context("--account-id is required with --aws-sso")?,
                role: role.context("--role is required with --aws-sso")?,
                region: region.context("--region is required with --aws-sso")?,
                oidc_base_url,
            }
        } else {
            let mcp_url = mcp_url.context("--mcp-url or --aws-sso is required")?;
            let service = service.unwrap_or_else(|| name.to_owned());
            LoginMode::McpOauth {
                service,
                mcp_url,
                scope,
            }
        };

        Ok(Self {
            name: name.to_owned(),
            compartment,
            broker_url,
            broker_token_file,
            no_browser,
            mode,
        })
    }
}

pub fn run(home: &Path, opts: LoginCredentialOptions) -> Result<ExitCode> {
    let (broker_url, broker_token) = resolve_broker_config(home, &opts)?;
    let http = Client::builder()
        .timeout(HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("initializing HTTP client")?;

    match opts.mode {
        LoginMode::McpOauth {
            service,
            mcp_url,
            scope,
        } => run_mcp_oauth(
            &http,
            &broker_url,
            &broker_token,
            &opts.name,
            &opts.compartment,
            &service,
            &mcp_url,
            scope.as_deref(),
            opts.no_browser,
        ),
        LoginMode::AwsSso {
            start_url,
            account_id,
            role,
            region,
            oidc_base_url,
        } => run_aws_sso(
            &http,
            &broker_url,
            &broker_token,
            &opts.name,
            &opts.compartment,
            &start_url,
            &account_id,
            &role,
            &region,
            oidc_base_url.as_deref(),
            opts.no_browser,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_mcp_oauth(
    http: &Client,
    broker_url: &str,
    broker_token: &str,
    name: &str,
    compartment: &str,
    service: &str,
    mcp_url: &str,
    scope: Option<&str>,
    no_browser: bool,
) -> Result<ExitCode> {
    let listener = TcpListener::bind("127.0.0.1:0").context("binding 127.0.0.1 callback port")?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");

    let discovery = discover_oauth_metadata(http, mcp_url)?;
    let (client_id, client_secret) = if let Some(reg_url) = discovery.registration_endpoint.as_deref()
    {
        register_dynamic_client(http, reg_url, &redirect_uri)?
    } else {
        bail!(
            "OAuth authorization server for {mcp_url} did not advertise a registration_endpoint (Dynamic Client Registration)"
        );
    };

    let mut secret_obj = json!({ "client_id": client_id });
    if let Some(cs) = client_secret.as_deref() {
        secret_obj["client_secret"] = json!(cs);
    }

    let metadata = json!({
        "upstream_url": mcp_url,
        "authorization_url": discovery.authorization_endpoint,
        "token_url": discovery.token_endpoint,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
    });

    upsert_oauth_connection(
        http,
        broker_url,
        broker_token,
        name,
        compartment,
        service,
        metadata,
        &secret_obj.to_string(),
    )?;

    let mut start_body = json!({
        "compartment": compartment,
        "redirect_uri": redirect_uri,
    });
    if let Some(s) = scope {
        start_body["scope"] = json!(s);
    }

    let start_resp = broker_post(
        http,
        &format!("{broker_url}/v1/connections/{name}/oauth/start"),
        broker_token,
        &start_body,
    )?;
    let auth_url = start_resp
        .get("authorization_url")
        .and_then(Value::as_str)
        .context("broker oauth/start missing authorization_url")?
        .to_owned();
    let expected_state = start_resp
        .get("state")
        .and_then(Value::as_str)
        .context("broker oauth/start missing state")?
        .to_owned();

    println!("Authorize {name} ({compartment}) in your browser:");
    println!("  {auth_url}");
    if !no_browser {
        open_browser(&auth_url);
    }

    let (code, returned_state) = wait_for_localhost_callback(listener)?;
    ensure!(
        returned_state == expected_state,
        "OAuth state mismatch in callback"
    );

    let cb_body = json!({
        "compartment": compartment,
        "code": code,
        "state": returned_state,
        "redirect_uri": redirect_uri,
    });
    let cb_resp = broker_post(
        http,
        &format!("{broker_url}/v1/connections/{name}/oauth/callback"),
        broker_token,
        &cb_body,
    )?;

    let status = cb_resp
        .get("oauth_status")
        .and_then(Value::as_str)
        .unwrap_or("connected");
    println!("Connected {name} in compartment {compartment} (status={status}).");
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn run_aws_sso(
    http: &Client,
    broker_url: &str,
    broker_token: &str,
    name: &str,
    compartment: &str,
    start_url: &str,
    account_id: &str,
    role: &str,
    region: &str,
    oidc_base_url: Option<&str>,
    no_browser: bool,
) -> Result<ExitCode> {
    let base = oidc_base_url
        .map(|s| s.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| format!("https://oidc.{region}.amazonaws.com"));

    let reg_resp = http
        .post(format!("{base}/client/register"))
        .json(&json!({
            "clientName": "agent-plane",
            "clientType": "public",
            "scopes": ["sso:account:access"]
        }))
        .send()
        .context("AWS SSO client/register request")?;
    ensure!(
        reg_resp.status().is_success(),
        "AWS SSO client/register failed: HTTP {}",
        reg_resp.status()
    );
    let reg_json: Value = reg_resp.json().context("parsing AWS SSO client/register")?;
    let client_id = reg_json
        .get("clientId")
        .and_then(Value::as_str)
        .context("AWS SSO client/register missing clientId")?
        .to_owned();
    let client_secret = reg_json
        .get("clientSecret")
        .and_then(Value::as_str)
        .context("AWS SSO client/register missing clientSecret")?
        .to_owned();

    let dev_resp = http
        .post(format!("{base}/device_authorization"))
        .json(&json!({
            "clientId": client_id,
            "clientSecret": client_secret,
            "startUrl": start_url,
        }))
        .send()
        .context("AWS SSO device_authorization request")?;
    ensure!(
        dev_resp.status().is_success(),
        "AWS SSO device_authorization failed: HTTP {}",
        dev_resp.status()
    );
    let dev_json: Value = dev_resp.json().context("parsing AWS SSO device_authorization")?;
    let device_code = dev_json
        .get("deviceCode")
        .and_then(Value::as_str)
        .context("AWS SSO device_authorization missing deviceCode")?
        .to_owned();
    let user_code = dev_json
        .get("userCode")
        .and_then(Value::as_str)
        .unwrap_or("");
    let verify_url = dev_json
        .get("verificationUriComplete")
        .or_else(|| dev_json.get("verificationUri"))
        .and_then(Value::as_str)
        .context("AWS SSO device_authorization missing verificationUri")?
        .to_owned();
    let mut interval = dev_json.get("interval").and_then(Value::as_u64).unwrap_or(5);
    let expires_in = dev_json.get("expiresIn").and_then(Value::as_u64).unwrap_or(300);

    println!("Authorize AWS SSO for {name} ({compartment}):");
    println!("  URL:  {verify_url}");
    if !user_code.is_empty() {
        println!("  Code: {user_code}");
    }
    if !no_browser {
        open_browser(&verify_url);
    }

    let deadline = Instant::now() + Duration::from_secs(expires_in.min(300));
    let token_url = format!("{base}/token");
    let token_json = loop {
        ensure!(
            Instant::now() < deadline,
            "AWS SSO device authorization timed out"
        );
        std::thread::sleep(Duration::from_secs(interval.max(1)));
        let resp = http
            .post(&token_url)
            .json(&json!({
                "clientId": client_id,
                "clientSecret": client_secret,
                "grantType": "urn:ietf:params:oauth:grant-type:device_code",
                "deviceCode": device_code,
            }))
            .send()
            .context("AWS SSO token poll")?;
        if resp.status().is_success() {
            break resp.json::<Value>().context("parsing AWS SSO token")?;
        }
        let err_body = resp.text().unwrap_or_default();
        if err_body.contains("authorization_pending") {
            continue;
        }
        if err_body.contains("slow_down") {
            interval = (interval + 2).min(15);
            continue;
        }
        bail!("AWS SSO token exchange failed: {err_body}");
    };

    let access_token = token_json
        .get("accessToken")
        .and_then(Value::as_str)
        .context("AWS SSO token missing accessToken")?;
    let refresh_token = token_json.get("refreshToken").and_then(Value::as_str);
    let tok_ttl = token_json
        .get("expiresIn")
        .and_then(Value::as_u64)
        .unwrap_or(3600);
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let mut secret_obj = json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_at": now_secs + tok_ttl,
        "client_id": client_id,
        "client_secret": client_secret,
    });
    if let Some(rt) = refresh_token {
        secret_obj["refresh_token"] = json!(rt);
    }

    let metadata = json!({
        "start_url": start_url,
        "account_id": account_id,
        "role": role,
        "region": region,
        "token_url": token_url,
        "client_id": client_id,
    });

    upsert_oauth_connection(
        http,
        broker_url,
        broker_token,
        name,
        compartment,
        "aws",
        metadata,
        &secret_obj.to_string(),
    )?;

    println!("Connected AWS SSO {name} in compartment {compartment} (account={account_id}, role={role}).");
    Ok(ExitCode::SUCCESS)
}

struct OauthDiscovery {
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: Option<String>,
}

fn discover_oauth_metadata(http: &Client, mcp_url: &str) -> Result<OauthDiscovery> {
    let origin = url_origin(mcp_url)?;
    let mut resource_meta_url: Option<String> = None;

    if let Ok(resp) = http.get(mcp_url).send()
        && let Some(www) = resp
            .headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
    {
        resource_meta_url = extract_bearer_param(www, "resource_metadata");
    }

    let parsed_mcp = reqwest::Url::parse(mcp_url).with_context(|| format!("invalid URL: {mcp_url}"))?;
    let mcp_path = parsed_mcp.path().trim_end_matches('/');

    let mut auth_server: Option<String> = None;
    let mut prm_candidates = Vec::new();
    if let Some(rm) = resource_meta_url {
        prm_candidates.push(rm);
    }
    if !mcp_path.is_empty() {
        prm_candidates.push(format!("{origin}/.well-known/oauth-protected-resource{mcp_path}"));
    }
    prm_candidates.push(format!("{origin}/.well-known/oauth-protected-resource"));

    for candidate in prm_candidates {
        if let Ok(resp) = http.get(&candidate).send()
            && resp.status().is_success()
            && let Ok(doc) = resp.json::<Value>()
            && let Some(first) = doc
                .get("authorization_servers")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
        {
            auth_server = Some(first.trim_end_matches('/').to_owned());
            break;
        }
    }

    let auth_base = auth_server.unwrap_or_else(|| origin.clone());
    let as_urls = oauth_metadata_candidates(&auth_base, &origin)?;
    for as_url in as_urls {
        if let Ok(resp) = http.get(&as_url).send()
            && resp.status().is_success()
            && let Ok(doc) = resp.json::<Value>()
            && let (Some(auth_ep), Some(tok_ep)) = (
                doc.get("authorization_endpoint").and_then(Value::as_str),
                doc.get("token_endpoint").and_then(Value::as_str),
            )
        {
            return Ok(OauthDiscovery {
                authorization_endpoint: auth_ep.to_owned(),
                token_endpoint: tok_ep.to_owned(),
                registration_endpoint: doc
                    .get("registration_endpoint")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            });
        }
    }

    bail!("could not discover OAuth authorization server metadata for {mcp_url}");
}

fn oauth_metadata_candidates(auth_base: &str, mcp_origin: &str) -> Result<Vec<String>> {
    let auth_origin = url_origin(auth_base)?;
    let parsed_auth =
        reqwest::Url::parse(auth_base).with_context(|| format!("invalid URL: {auth_base}"))?;
    let auth_path = parsed_auth.path().trim_end_matches('/');

    let mut urls = Vec::new();
    let mut push_unique = |candidate: String| {
        if !urls.contains(&candidate) {
            urls.push(candidate);
        }
    };

    if !auth_path.is_empty() {
        push_unique(format!(
            "{auth_origin}/.well-known/oauth-authorization-server{auth_path}"
        ));
        push_unique(format!("{auth_base}/.well-known/oauth-authorization-server"));
        push_unique(format!(
            "{auth_origin}/.well-known/openid-configuration{auth_path}"
        ));
        push_unique(format!("{auth_base}/.well-known/openid-configuration"));
    }

    push_unique(format!("{auth_origin}/.well-known/oauth-authorization-server"));
    push_unique(format!("{auth_origin}/.well-known/openid-configuration"));

    if mcp_origin != auth_origin {
        push_unique(format!("{mcp_origin}/.well-known/oauth-authorization-server"));
        push_unique(format!("{mcp_origin}/.well-known/openid-configuration"));
    }

    Ok(urls)
}

fn register_dynamic_client(
    http: &Client,
    reg_url: &str,
    redirect_uri: &str,
) -> Result<(String, Option<String>)> {
    let resp = http
        .post(reg_url)
        .json(&json!({
            "client_name": "agent-plane",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none"
        }))
        .send()
        .with_context(|| format!("DCR POST {reg_url}"))?;
    ensure!(
        resp.status().is_success(),
        "Dynamic Client Registration failed at {reg_url}: HTTP {}",
        resp.status()
    );
    let doc: Value = resp.json().context("parsing DCR response")?;
    let client_id = doc
        .get("client_id")
        .and_then(Value::as_str)
        .context("DCR response missing client_id")?
        .to_owned();
    let client_secret = doc
        .get("client_secret")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Ok((client_id, client_secret))
}

#[allow(clippy::too_many_arguments)]
fn upsert_oauth_connection(
    http: &Client,
    broker_url: &str,
    broker_token: &str,
    name: &str,
    compartment: &str,
    service: &str,
    metadata: Value,
    secret: &str,
) -> Result<()> {
    let create_url = format!("{broker_url}/v1/connections");
    let body = json!({
        "name": name,
        "compartment": compartment,
        "kind": "oauth",
        "service": service,
        "metadata": metadata,
        "secret": secret,
    });

    let resp = http
        .post(&create_url)
        .bearer_auth(broker_token)
        .json(&body)
        .send()
        .with_context(|| format!("POST {create_url}"))?;

    if resp.status().as_u16() == 409 {
        let revoke_url = format!("{broker_url}/v1/connections/{name}/revoke?compartment={compartment}");
        let _ = http
            .post(&revoke_url)
            .bearer_auth(broker_token)
            .send();
        let retry = http
            .post(&create_url)
            .bearer_auth(broker_token)
            .json(&body)
            .send()
            .with_context(|| format!("retry POST {create_url}"))?;
        ensure!(
            retry.status().is_success(),
            "broker rejected connection {name}: HTTP {} {}",
            retry.status(),
            retry.text().unwrap_or_default()
        );
        return Ok(());
    }

    ensure!(
        resp.status().is_success(),
        "broker rejected connection {name}: HTTP {} {}",
        resp.status(),
        resp.text().unwrap_or_default()
    );
    Ok(())
}

fn broker_post(http: &Client, url: &str, token: &str, body: &Value) -> Result<Value> {
    let resp = http
        .post(url)
        .bearer_auth(token)
        .json(body)
        .send()
        .with_context(|| format!("POST {url}"))?;
    let status = resp.status();
    let text = resp.text().unwrap_or_default();
    ensure!(status.is_success(), "broker {url} failed: HTTP {status} {text}");
    serde_json::from_str(&text).with_context(|| format!("parsing JSON from {url}"))
}

fn wait_for_localhost_callback(listener: TcpListener) -> Result<(String, String)> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + CALLBACK_TIMEOUT;

    let mut stream = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                ensure!(Instant::now() < deadline, "timed out waiting for OAuth callback");
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(err.into()),
        }
    };

    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = [0u8; 8192];
    let n = stream.read(&mut buf).context("reading callback HTTP request")?;
    let req_str = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_str.lines().next().unwrap_or("");
    let target = first_line.split_whitespace().nth(1).unwrap_or("");

    let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
    let params = parse_query(query);

    if let Some(err) = params.get("error") {
        let html = format!("<html><body><h3>Authorization failed: {err}</h3></body></html>");
        let _ = write!(
            stream,
            "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            html.len(),
            html
        );
        bail!("OAuth provider returned error: {err}");
    }

    let code = params
        .get("code")
        .cloned()
        .context("OAuth callback missing code parameter")?;
    let state = params
        .get("state")
        .cloned()
        .context("OAuth callback missing state parameter")?;

    let html = "<html><body><h3>Authorized! You can close this tab and return to your terminal.</h3></body></html>";
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        html.len(),
        html
    );
    Ok((code, state))
}

fn resolve_broker_config(home: &Path, opts: &LoginCredentialOptions) -> Result<(String, String)> {
    let client_json_path = home.join("client.json");
    let client_json: Value = if client_json_path.is_file() {
        serde_json::from_str(&fs::read_to_string(&client_json_path)?).unwrap_or(Value::Null)
    } else {
        Value::Null
    };

    let broker_url = opts
        .broker_url
        .clone()
        .or_else(|| {
            client_json
                .get("broker_url")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .context("pass --broker-url or configure broker_url in client.json")?
        .trim_end_matches('/')
        .to_owned();

    let token_path = opts
        .broker_token_file
        .clone()
        .unwrap_or_else(|| {
            let preferred = home.join("broker-dispatcher.token");
            if preferred.is_file() {
                preferred
            } else {
                home.join("operator.token")
            }
        });
    let token = fs::read_to_string(&token_path)
        .with_context(|| format!("reading broker token from {}", token_path.display()))?
        .trim()
        .to_owned();
    ensure!(!token.is_empty(), "broker token file is empty");
    Ok((broker_url, token))
}

fn url_origin(raw: &str) -> Result<String> {
    let (scheme, rest) = raw
        .split_once("://")
        .with_context(|| format!("invalid URL: {raw}"))?;
    let authority = rest.split('/').next().unwrap_or("");
    ensure!(!authority.is_empty(), "invalid URL origin: {raw}");
    Ok(format!("{scheme}://{authority}"))
}

fn extract_bearer_param(header: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=\"");
    let idx = header.find(&needle)?;
    let rest = &header[idx + needle.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        }
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    && let Ok(val) = u8::from_str_radix(hex, 16)
                {
                    out.push(val);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

fn next_arg(args: &[String], i: usize, flag: &str) -> Result<String> {
    args.get(i + 1)
        .cloned()
        .with_context(|| format!("{flag} requires a value"))
}
