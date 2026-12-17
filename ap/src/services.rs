use crate::{
    client,
    existing::compute,
    hosted::{Hosted, Models, RUNTIME_HOST_KEY},
    inference::{GATEWAY_SOCKET, GATEWAY_TOKEN, Inference, ProviderKey},
    nomad::Jobs,
    preview_ingress,
    preview_install::{BROWSER_SOCKET, PREVIEW_SOCKET, Preview, pulse_token, require_socket},
    worker::{Enrollment, Worker},
};
use anyhow::{Context, Result, ensure};
use ed25519_dalek::{
    SigningKey,
    pkcs8::{EncodePrivateKey, EncodePublicKey, KeypairBytes},
};
use reqwest::blocking::Client;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[cfg(test)]
mod tests;

const ROLES: [&str; 4] = ["runtime", "provisioner", "broker", "dispatcher"];
const READY_TIMEOUT: Duration = Duration::from_secs(300);
const CLIENT_FILES: [&str; 3] = ["operator.token", "operator-private.pem", "client.json"];
const BOOT: &str = r#"require "json"
ENV.update(JSON.parse(File.read("/config/settings.json")))
system("bin/rails", "db:migrate", exception: true)
exec("bundle", "exec", "puma", "-C", "-", "-b", "unix:///tmp/http.sock")"#;

pub struct Services {
    dir: PathBuf,
    placement: Placement,
    nomad_host: Option<String>,
    inference: Option<Inference>,
    preview: Option<Preview>,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Placement {
    Local,
    Remote(Worker),
    Worker,
}

fn token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn key(secret: &Path, public: &Path) -> Result<()> {
    let mut seed = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let signing = SigningKey::from_bytes(&seed);
    let mut pair = KeypairBytes::from(&signing);
    pair.public_key = None;
    fs::write(secret, pair.to_pkcs8_pem(Default::default())?.as_bytes())?;
    fs::write(
        public,
        signing
            .verifying_key()
            .to_public_key_pem(Default::default())?,
    )?;
    Ok(())
}

fn write(path: &Path, value: Value) -> Result<()> {
    fs::write(path, serde_json::to_vec_pretty(&value)?)?;
    Ok(())
}

fn publish_services(
    root: &Path,
    stage: &Path,
    host_id: Uuid,
    nomad: bool,
    bundle: Option<&Path>,
) -> Result<()> {
    let runtime = stage.join("runtime");
    let mut config = json!({"host_id":host_id, "smolvm":root.join("runtime/smolvm")});
    if nomad {
        config["nomad"] = json!(true);
    }
    if let Some(bundle) = bundle {
        let name = "sandbox.tar";
        match fs::symlink_metadata(bundle.join(name)) {
            Ok(_) => {
                let dest = runtime.join(name);
                copy_bundle_file(bundle, name, &dest, 0o400)?;
                let mut hash = Sha256::new();
                std::io::copy(&mut File::open(dest)?, &mut hash)?;
                config["sandbox_sha256"] = format!("{:x}", hash.finalize()).into();
                config["sandbox_base"] = json!(true);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e).context("checking sandbox.tar"),
        }
    }
    let archive = config["sandbox_sha256"]
        .as_str()
        .map(|digest| runtime.join("public-images").join(digest));
    write(&runtime.join("runtime.json"), config)?;
    let publish = || -> Result<()> {
        if archive.is_some() {
            crate::run(
                crate::command(root, stage.join("ap-runtime"))
                    .arg(&runtime)
                    .arg("prepare-sandbox-base"),
            )
            .context("preparing the bundled sandbox base")?;
        }
        fs::rename(stage, root.join("services"))?;
        Ok(())
    };
    let result = publish();
    if result.is_err()
        && let Some(path) = archive
    {
        match File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(dir) => dir.set_permissions(fs::Permissions::from_mode(0o700))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e).context("cleaning staged sandbox archive"),
        }
    }
    result
}

fn stage_artifact(bundle: &Path, dest: &Path, role: &str) -> Result<()> {
    let name = if role == "runtime" {
        "ap-runtime".to_owned()
    } else {
        format!("{role}.tar")
    };
    let staged = tempfile::tempdir_in(dest)?;
    let path = staged.path().join(&name);
    copy_bundle_file(
        bundle,
        &name,
        &path,
        if role == "runtime" { 0o700 } else { 0o600 },
    )?;
    fs::rename(path, dest.join(name))?;
    Ok(())
}

pub fn copy_bundle_file(bundle: &Path, name: &str, dest: &Path, mode: u32) -> Result<()> {
    let src = bundle.join(name);
    let meta = fs::symlink_metadata(&src).with_context(|| format!("missing bundle file {name}"))?;
    ensure!(
        meta.is_file() && meta.len() > 0,
        "invalid bundle file {name}"
    );
    fs::copy(src, dest)?;
    fs::set_permissions(dest, fs::Permissions::from_mode(mode))?;
    File::open(dest)?.sync_all()?;
    Ok(())
}

impl Services {
    pub fn load(root: &Path) -> Result<Option<Self>> {
        let dir = root.join("services");
        if !dir.try_exists()? {
            return Ok(None);
        }
        let placement = if dir.join("placement.json").try_exists()? {
            let placement: Placement =
                serde_json::from_slice(&fs::read(dir.join("placement.json"))?)?;
            if let Placement::Remote(worker) = &placement {
                worker.validate()?;
            }
            placement
        } else {
            ensure!(
                dir.join("ap-runtime").is_file() && dir.join("dispatcher.tar").is_file(),
                "missing service placement"
            );
            Placement::Local
        };
        let inference = Inference::load(&dir)?;
        if let Some(inference) = &inference {
            inference.validate_models(Models::load(&dir)?.as_ref())?;
            Self::validate_inference_paths(&dir, &placement)?;
        }
        let preview = Preview::load(&dir)?;
        if preview.is_some() {
            Self::validate_preview_paths(&dir, &placement)?;
        }
        let nomad_host = compute::installed_host(&dir)?;
        ensure!(
            nomad_host.is_none() || matches!(placement, Placement::Remote(_)),
            "Nomad compute requires a remote worker"
        );
        Ok(Some(Self {
            nomad_host,
            dir,
            placement,
            inference,
            preview,
        }))
    }

    pub fn require_remote(&self) -> Result<()> {
        ensure!(
            matches!(self.placement, Placement::Remote(_)),
            "existing Nomad requires --worker on an isolated compute host"
        );
        Ok(())
    }

    pub fn require_worker(&self) -> Result<()> {
        ensure!(
            matches!(self.placement, Placement::Worker),
            "not a dedicated runtime installation"
        );
        Ok(())
    }

    pub fn roles(&self) -> Vec<&'static str> {
        if matches!(self.placement, Placement::Worker) {
            return vec!["runtime"];
        }
        let mut roles = vec!["runtime", "provisioner", "broker"];
        if self.inference.is_some() {
            roles.push("model");
        }
        if self.preview.is_some() {
            roles.extend(["preview", "preview-ingress"]);
        }
        roles.push("dispatcher");
        roles
    }

    fn validate_preview_paths(dir: &Path, placement: &Placement) -> Result<()> {
        ensure!(
            !matches!(placement, Placement::Worker),
            "preview.json belongs on the control appliance"
        );
        for name in [PREVIEW_SOCKET, BROWSER_SOCKET] {
            let path = dir.join(name);
            ensure!(
                path.as_os_str().len() < 100 && !path.to_string_lossy().contains([':', '$', '%']),
                "use a short appliance path without :, $ or % for preview sockets"
            );
        }
        if matches!(placement, Placement::Remote(_)) {
            ensure!(
                !dir.to_string_lossy().contains('\\'),
                "worker forwarding paths cannot contain backslashes"
            );
        }
        Ok(())
    }

    fn validate_inference_paths(dir: &Path, placement: &Placement) -> Result<()> {
        ensure!(
            !matches!(placement, Placement::Worker),
            "inference.json belongs on the control appliance"
        );
        let path = dir.join(GATEWAY_SOCKET);
        ensure!(
            path.as_os_str().len() < 100 && !path.to_string_lossy().contains([':', '$', '%']),
            "use a short appliance path without :, $ or % for the model gateway socket"
        );
        if matches!(placement, Placement::Remote(_)) {
            ensure!(
                !path.to_string_lossy().contains('\\'),
                "worker forwarding paths cannot contain backslashes"
            );
        }
        Ok(())
    }

    pub fn verify_worker(&self, enrollment: &Enrollment) -> Result<()> {
        ensure!(
            matches!(self.placement, Placement::Worker)
                && Enrollment::load(&self.dir, RUNTIME_HOST_KEY)? == *enrollment,
            "refusing to change existing enrollment"
        );
        Ok(())
    }

    pub fn worker(root: &Path, bundle: &Path, enrollment: Enrollment) -> Result<Self> {
        let dir = root.join("services");
        let tmp = tempfile::tempdir_in(root)?;
        let stage = tmp.path();
        let runtime = stage.join("runtime");
        fs::create_dir(&runtime)?;
        stage_artifact(bundle, stage, "runtime")?;
        ensure!(
            !enrollment.nomad || root.join(crate::worker::RUNTIME_ONLY).is_file(),
            "Nomad compute requires a runtime-only worker"
        );
        fs::write(runtime.join("broker.pem"), enrollment.broker)?;
        fs::write(runtime.join("provisioner.token"), enrollment.token)?;
        if let Some(hosted) = enrollment.hosted {
            hosted.install_runtime(bundle, stage)?;
            hosted.save_models(stage)?;
        }
        if let Some(preview) = enrollment.preview {
            preview.install(stage)?;
        }
        let placement = Placement::Worker;
        write(&stage.join("placement.json"), json!(placement))?;
        publish_services(
            root,
            stage,
            enrollment.host_id,
            enrollment.nomad,
            Some(bundle),
        )?;
        Ok(Self {
            dir,
            placement,
            nomad_host: None,
            inference: None,
            preview: None,
        })
    }

    pub fn install(
        root: &Path,
        bundle: &Path,
        repo: &str,
        worker: Option<Worker>,
        keys: &[ProviderKey],
    ) -> Result<Self> {
        Self::install_control(root, bundle, repo, worker, keys, None)
    }

    pub fn install_control(
        root: &Path,
        bundle: &Path,
        repo: &str,
        worker: Option<Worker>,
        keys: &[ProviderKey],
        dispatch: Option<&compute::Dispatch>,
    ) -> Result<Self> {
        ensure!(
            dispatch.is_none() || worker.is_some(),
            "Nomad compute requires a remote worker"
        );
        ensure!(client::valid_repository(repo), "invalid GitHub repository");
        let home = root.parent().context("missing appliance home")?;
        let dir = root.join("services");
        let socket = dir.join("dispatcher.sock");
        ensure!(
            socket.as_os_str().len() < 100 && !dir.to_string_lossy().contains([':', '$', '%']),
            "use a short appliance path without :, $ or %"
        );
        for name in CLIENT_FILES {
            ensure!(
                !home.join(name).try_exists()?,
                "refusing to replace existing client file {name}"
            );
        }
        let tmp = tempfile::tempdir_in(root)?;
        let stage = tmp.path();
        fs::create_dir(stage.join("runtime"))?;
        fs::create_dir(stage.join("machines"))?;
        let hosted = Hosted::generate(bundle)?;
        let inference = Inference::load(bundle)?;
        let preview = Preview::load(bundle)?;
        let _preview_port = preview
            .as_ref()
            .map(|preview| preview_ingress::bind(preview.port))
            .transpose()?;
        ensure!(
            keys.is_empty() || inference.is_some(),
            "provider keys require inference.json"
        );
        ensure!(
            keys.is_empty() || worker.is_some(),
            "provider keys require --worker on a separate compute host"
        );
        let placement = worker.map_or(Placement::Local, Placement::Remote);
        if let Some(inference) = &inference {
            inference.validate_models(hosted.as_ref().map(|hosted| &hosted.models))?;
            Self::validate_inference_paths(&dir, &placement)?;
            stage_artifact(bundle, stage, "model")?;
        }
        if preview.is_some() {
            Self::validate_preview_paths(&dir, &placement)?;
            stage_artifact(bundle, stage, "preview")?;
            let exe = std::env::current_exe()?;
            copy_bundle_file(
                exe.parent().context("missing ap executable directory")?,
                exe.file_name()
                    .and_then(|name| name.to_str())
                    .context("invalid ap executable name")?,
                &stage.join(preview_ingress::EXECUTABLE),
                0o700,
            )?;
        }
        if matches!(placement, Placement::Local) {
            stage_artifact(bundle, stage, "runtime")?;
            if let Some(hosted) = &hosted {
                hosted.install_runtime(bundle, stage)?;
            }
        }
        if (inference.is_some() || matches!(placement, Placement::Remote(_)))
            && let Some(hosted) = &hosted
        {
            hosted.save_models(stage)?;
        }
        write(&stage.join("placement.json"), json!(placement))?;
        for role in &ROLES[1..] {
            stage_artifact(bundle, stage, role)?;
            fs::create_dir_all(stage.join(role).join("config"))?;
            fs::create_dir(stage.join(role).join("data"))?;
        }
        let broker = stage.join("broker/config");
        let provisioner = stage.join("provisioner/config");
        let dispatcher = stage.join("dispatcher/config");
        let runtime = stage.join("runtime");
        key(
            &stage.join("operator-private.pem"),
            &broker.join("operator.pem"),
        )?;
        fs::copy(broker.join("operator.pem"), dispatcher.join("operator.pem"))?;
        key(&broker.join("signing.pem"), &provisioner.join("broker.pem"))?;
        fs::copy(provisioner.join("broker.pem"), runtime.join("broker.pem"))?;
        let operator_token = token();
        let dispatcher_token = token();
        let broker_token = token();
        let provisioner_token = token();
        let host = Uuid::new_v4();
        let audience = Uuid::new_v4().to_string();
        let revision = Uuid::new_v4().to_string();
        fs::write(stage.join("operator.token"), &operator_token)?;
        fs::write(runtime.join("provisioner.token"), &provisioner_token)?;
        let mut client_settings = json!({
                "dispatcher_url":format!("unix://{}",socket.display()),
                "broker_id":audience,"project":repo,"compartment":"personal","policy_revision":revision,"repository":repo
        });
        if let Some(hosted) = &hosted {
            client_settings["models"] = json!(hosted.models);
        }
        if let Some(preview) = &preview {
            client_settings["preview_origin"] = preview.origin().into();
        }
        write(&stage.join("client.json"), client_settings)?;
        let mut provisioner_settings = json!({
            "SECRET_KEY_BASE":token(),"PROVISIONER_DATA_DIR":"/data","PROVISIONER_RUNTIME_ID":host,
            "PROVISIONER_BROKER_TOKEN":broker_token,"PROVISIONER_RUNTIME_TOKEN":provisioner_token,
            "PROVISIONER_LEASE_PUBLIC_KEY_FILE":"/config/broker.pem","PROVISIONER_RUNTIME_SOCKET":"/tmp/runtime.sock"
        });
        if dispatch.is_some() {
            provisioner_settings["PROVISIONER_SURFACE"] = json!("nomad");
        }
        write(&provisioner.join("settings.json"), provisioner_settings)?;
        let mut broker_settings = json!({
            "SECRET_KEY_BASE":token(),"BROKER_DB_PATH":"/data/broker.sqlite3","BROKER_ID":audience,
            "BROKER_PROJECT":repo,"BROKER_COMPARTMENT":"personal","BROKER_REPOSITORY":repo,"BROKER_POLICY_REVISION":revision,
            "BROKER_OPERATOR_PUBLIC_KEY_FILE":"/config/operator.pem","BROKER_LEASE_PRIVATE_KEY_FILE":"/config/signing.pem",
            "BROKER_DISPATCHER_TOKEN":dispatcher_token,"BROKER_PROVISIONER_TOKEN":broker_token,
            "BROKER_RUNTIME_ID":host,"BROKER_PROVISIONER_URL":"unix:///tmp/provisioner.sock",
            "BROKER_MAX_LEASE_SECONDS":"300"
        });
        if let Some(hosted) = &hosted {
            hosted.configure_broker(stage, &mut broker_settings)?;
        }
        if let Some(inference) = &inference {
            let gateway_token = token();
            ensure!(
                ![
                    operator_token.as_str(),
                    dispatcher_token.as_str(),
                    broker_token.as_str(),
                    provisioner_token.as_str(),
                ]
                .contains(&gateway_token.as_str()),
                "gateway token collided with another service token"
            );
            inference.configure(stage, &mut broker_settings, &gateway_token)?;
            inference.install_keys(&broker, &mut broker_settings, keys)?;
        }
        if let Some(preview) = &preview {
            let preview_token = pulse_token()?;
            ensure!(
                ![
                    operator_token.as_str(),
                    dispatcher_token.as_str(),
                    broker_token.as_str(),
                    provisioner_token.as_str(),
                    broker_settings["BROKER_GATEWAY_TOKEN"]
                        .as_str()
                        .unwrap_or_default(),
                ]
                .contains(&preview_token.as_str()),
                "preview token collided with another service token"
            );
            preview.configure(stage, host, &preview_token)?;
            broker_settings["BROKER_PREVIEW_TOKEN"] = preview_token.into();
        }
        if let Some(dispatch) = dispatch {
            dispatch.install(&broker, &mut broker_settings)?;
        }
        write(&broker.join("settings.json"), broker_settings)?;
        let mut dispatcher_settings = json!({
                "SECRET_KEY_BASE":token(),"DISPATCHER_DATA_DIR":"/data","DISPATCHER_OPERATOR_TOKEN":operator_token,
                "DISPATCHER_OPERATOR_PUBLIC_KEY_FILE":"/config/operator.pem","DISPATCHER_BROKER_TOKEN":dispatcher_token,
                "DISPATCHER_BROKER_ID":audience,"DISPATCHER_BROKER_URL":"unix:///tmp/broker.sock",
                "DISPATCHER_PROJECT":repo,"DISPATCHER_COMPARTMENT":"personal","DISPATCHER_REPOSITORY":repo,"DISPATCHER_POLICY_REVISION":revision
        });
        if hosted.is_some() {
            dispatcher_settings["DISPATCHER_PANE_SOCKET"] = "/tmp/panes.sock".into();
        }
        write(&dispatcher.join("settings.json"), dispatcher_settings)?;
        let nomad_host = compute::installed_host(stage)?;
        publish_services(
            root,
            stage,
            host,
            dispatch.is_some(),
            matches!(placement, Placement::Local).then_some(bundle),
        )?;
        Ok(Self {
            nomad_host,
            dir,
            placement,
            inference,
            preview,
        })
    }

    fn socket(&self, role: &str) -> PathBuf {
        match role {
            "runtime" => self.dir.join("runtime/runtime.sock"),
            "model" => self.dir.join(GATEWAY_SOCKET),
            "preview" => self.dir.join(PREVIEW_SOCKET),
            _ => self.dir.join(format!("{role}.sock")),
        }
    }

    fn write_job(&self, role: &str, node: Uuid) -> Result<PathBuf> {
        let spec = self.dir.join(format!("{role}.nomad.json"));
        write(&spec, self.job(role, node)?)?;
        Ok(spec)
    }

    fn job(&self, role: &str, node: Uuid) -> Result<Value> {
        let dir = &self.dir;
        let id = format!("ap-{role}");
        let config = if role == "runtime" {
            match &self.placement {
                Placement::Remote(worker) => worker.tunnel(
                    &self.socket("runtime"),
                    self.inference
                        .as_ref()
                        .map(|_| self.socket("model"))
                        .as_deref(),
                    self.preview
                        .as_ref()
                        .map(|_| self.socket("preview"))
                        .as_deref(),
                    dir.join(crate::hosted::BROKER_HOST_KEY)
                        .is_file()
                        .then(|| self.socket("dispatcher"))
                        .as_deref(),
                ),
                _ => json!({"command":dir.join("ap-runtime"),"args":[dir.join("runtime")]}),
            }
        } else if role == "preview-ingress" {
            let port = self
                .preview
                .as_ref()
                .context("preview-ingress requires preview config")?
                .port
                .to_string();
            json!({"command":dir.join(preview_ingress::EXECUTABLE),"args":[preview_ingress::COMMAND, port]})
        } else {
            let model = role == "model";
            let preview = role == "preview";
            let (dep, listener) = match role {
                "provisioner" => ("runtime", "/tmp/http.sock"),
                "broker" => ("provisioner", "/tmp/http.sock"),
                "dispatcher" => ("broker", "/tmp/http.sock"),
                "model" => ("broker", "/tmp/gateway.sock"),
                "preview" => ("broker", "/tmp/preview.sock"),
                _ => unreachable!(),
            };
            let volume = if model || preview {
                "/config:ro:uid=1000,gid=0"
            } else {
                "/config:ro"
            };
            let mut args = vec![
                json!("machine"),
                json!("run"),
                json!("--state-dir"),
                json!(dir.join("machines")),
                json!("--image"),
                json!(dir.join(format!("{role}.tar"))),
                json!("--cpus"),
                json!("1"),
                json!("--mem"),
                json!(if model { "768" } else { "512" }),
                json!("--storage"),
                json!("2"),
                json!("--overlay"),
                json!("2"),
                json!("--volume"),
                json!(format!("{}/config:{volume}", dir.join(role).display())),
                json!("--mount-socket"),
                json!(format!("{}:/tmp/{dep}.sock", self.socket(dep).display())),
                json!("--expose-socket"),
                json!(format!("{listener}:{}", self.socket(role).display())),
            ];
            if model || preview {
                args.push(json!("--no-workspace"));
            } else {
                args.extend([
                    json!("--volume"),
                    json!(format!("{}/data:/data:rw", dir.join(role).display())),
                ]);
            }
            if role == "broker"
                && let Some(inference) = &self.inference
            {
                for host in &inference.hosts {
                    args.extend([json!("--allow-host"), json!(host)]);
                }
            }
            if role == "broker"
                && let Some(host) = &self.nomad_host
            {
                match host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
                    Ok(ip) => args.extend([
                        json!("--allow-cidr"),
                        json!(format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 })),
                    ]),
                    Err(_) => args.extend([json!("--allow-host"), json!(host)]),
                }
            }
            if role == "dispatcher" && dir.join(crate::hosted::BROKER_HOST_KEY).is_file() {
                args.extend([
                    json!("--mount-socket"),
                    json!(format!(
                        "{}:/tmp/panes.sock",
                        self.socket("runtime").display()
                    )),
                ]);
            }
            if preview {
                args.extend([
                    json!("--expose-socket"),
                    json!(format!(
                        "/tmp/browser.sock:{}",
                        dir.join(BROWSER_SOCKET).display()
                    )),
                    json!("--user"),
                    json!("1000:0"),
                    json!("--unprivileged"),
                    json!("--"),
                    json!("/gateway"),
                ]);
            } else if model {
                args.extend(["--", "/app/gateway"].map(Value::from));
            } else {
                args.extend(["--", "ruby", "-e", BOOT].map(Value::from));
            }
            let smolvm = dir
                .parent()
                .context("services dir has no parent")?
                .join("runtime/smolvm");
            json!({"command":smolvm,"args":args})
        };
        Ok(json!({"ID":id,"Name":id,"Type":"service","Datacenters":["dc1"],
        "Constraints":[{"LTarget":"${node.unique.id}","Operand":"=","RTarget":node}],
        "TaskGroups":[{"Name":role,"Count":1,"Tasks":[{
            "Name":role,"Driver":"raw_exec","Config":config,"Env":{"HOME":dir},
            "Resources":{"CPU":100,"MemoryMB":match role { "runtime" | "preview-ingress" => 128, "model" => 896, _ => 640 } },
            "KillTimeout":10_000_000_000u64
        }]}]}))
    }

    fn check(&self, role: &str, wait: Duration) -> Result<()> {
        if matches!(role, "preview" | "preview-ingress") {
            return self.check_preview(role, wait);
        }
        let token = match role {
            "runtime" => fs::read_to_string(self.dir.join("runtime/provisioner.token"))?,
            "model" => fs::read_to_string(self.dir.join(GATEWAY_TOKEN))?,
            _ => {
                let key = match role {
                    "provisioner" => "PROVISIONER_BROKER_TOKEN",
                    "broker" => "BROKER_DISPATCHER_TOKEN",
                    _ => "DISPATCHER_OPERATOR_TOKEN",
                };
                let settings: Value = serde_json::from_slice(&fs::read(
                    self.dir.join(role).join("config/settings.json"),
                )?)?;
                settings[key]
                    .as_str()
                    .context("missing service identity")?
                    .to_owned()
            }
        };
        let client = Client::builder()
            .unix_socket(self.socket(role))
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .build()?;
        let deadline = Instant::now() + wait;
        let (url, expected) = if role == "model" {
            ("http://localhost/health", 204)
        } else {
            (
                "http://localhost/v1/sandboxes/00000000000000000000000000000000",
                404,
            )
        };
        loop {
            let reply = client.get(url).bearer_auth(&token).send();
            match reply {
                Ok(r) if r.status() == expected => {
                    ensure!(
                        client.get(url).send()?.status() == 401,
                        "{role} did not require a service identity"
                    );
                    println!("{role}: ready");
                    return Ok(());
                }
                other if Instant::now() >= deadline => anyhow::bail!(
                    "{role} readiness check failed: {:?}",
                    other.map(|r| r.status())
                ),
                _ => thread::sleep(Duration::from_millis(250)),
            }
        }
    }

    fn check_preview(&self, role: &str, wait: Duration) -> Result<()> {
        const BODY: &[u8] = b"Preview unavailable\n";
        let gateway = role == "preview";
        let mut client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2));
        let port = if gateway {
            None
        } else {
            Some(
                self.preview
                    .as_ref()
                    .context("preview-ingress requires preview config")?
                    .port,
            )
        };
        let url = if let Some(port) = port {
            format!("http://127.0.0.1:{port}/")
        } else {
            client = client.unix_socket(self.dir.join(BROWSER_SOCKET));
            "http://localhost/".to_owned()
        };
        let client = client.build()?;
        let deadline = Instant::now() + wait;
        loop {
            let result = (|| -> Result<()> {
                if gateway {
                    require_socket(&self.socket("preview"))?;
                    require_socket(&self.dir.join(BROWSER_SOCKET))?;
                }
                let ownership = port
                    .map(|port| preview_ingress::ListenerOwnership::open(&self.dir, port))
                    .transpose()?;
                let reply = client
                    .get(&url)
                    .header("Host", "ap-preview-health.invalid")
                    .header("Connection", "close")
                    .send()?;
                ensure!(
                    reply.status() == 404,
                    "expected unknown preview host to return HTTP 404"
                );
                let mut body = Vec::new();
                reply.take(BODY.len() as u64 + 1).read_to_end(&mut body)?;
                ensure!(body == BODY, "unexpected unknown preview host response");
                if let Some(ownership) = ownership {
                    ownership.require_locked()?;
                }
                Ok(())
            })();
            match result {
                Ok(()) => {
                    println!("{role}: ready");
                    return Ok(());
                }
                Err(error) if Instant::now() >= deadline => {
                    return Err(error).with_context(|| format!("{role} readiness check failed"));
                }
                Err(_) => thread::sleep(Duration::from_millis(250)),
            }
        }
    }

    pub fn check_compute_isolation(&self) -> Result<()> {
        if matches!(self.placement, Placement::Local) {
            for name in ["pi", "claude"] {
                ensure!(
                    !self
                        .dir
                        .join(format!("broker/config/{name}.key.json"))
                        .try_exists()?,
                    "refusing to start local compute alongside a provider key"
                );
            }
        }
        Ok(())
    }

    pub fn start(&self, appliance: &impl Jobs, node: Uuid) -> Result<()> {
        let home = self
            .dir
            .parent()
            .and_then(Path::parent)
            .context("missing appliance home")?;
        for name in CLIENT_FILES {
            let pending = self.dir.join(name);
            if pending.try_exists()? {
                ensure!(
                    !home.join(name).try_exists()?,
                    "refusing to replace existing client file {name}"
                );
                fs::rename(pending, home.join(name))?;
            }
        }
        if let Placement::Remote(worker) = &self.placement {
            if self.inference.is_some()
                || self.preview.is_some()
                || self.dir.join(crate::hosted::BROKER_HOST_KEY).is_file()
            {
                worker.check_streamlocal_unlink(&self.dir)?;
            }
            worker.enroll(&self.dir)?;
        }
        for role in self.roles() {
            if !appliance.registered(role)? {
                appliance.submit(role, &self.write_job(role, node)?)?;
            }
            self.check(role, READY_TIMEOUT)?;
        }
        Ok(())
    }

    pub fn upgrade(
        &self,
        appliance: &impl Jobs,
        role: &str,
        bundle: &Path,
        running: bool,
    ) -> Result<()> {
        ensure!(
            role == "harnesses" || (self.roles().contains(&role) && role != "preview-ingress"),
            "expected dispatcher, broker, provisioner, runtime, harnesses or a configured model or preview gateway"
        );
        if matches!(role, "runtime" | "harnesses") {
            ensure!(
                !matches!(self.placement, Placement::Remote(_)),
                "upgrade {role} on the worker host"
            );
            ensure!(!running, "stop the appliance before replacing {role}");
            return self.upgrade_compute(role, bundle);
        }
        stage_artifact(bundle, &self.dir, role)?;
        if !running {
            println!("{role}: staged for next start");
            return Ok(());
        }
        let previous = appliance
            .restart(role)
            .with_context(|| format!("{role} replaced on disk; restart failed"))?;
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            let current = appliance.task_start(role)?;
            if current.is_some() && current != previous {
                return self.check(role, deadline.saturating_duration_since(Instant::now()));
            }
            ensure!(
                Instant::now() < deadline,
                "{role} replacement did not start"
            );
            thread::sleep(Duration::from_millis(250));
        }
    }

    pub fn upgrade_compute(&self, role: &str, bundle: &Path) -> Result<()> {
        ensure!(
            matches!(role, "runtime" | "harnesses"),
            "expected runtime or harnesses"
        );
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.dir.join("runtime/runtime.lock"))?;
        lock.try_lock()
            .context("cannot acquire the runtime lock; check for a surviving runtime")?;
        self.require_idle()?;
        if role == "harnesses" {
            Hosted::upgrade_runtime_assets(bundle, &self.dir)?;
        } else {
            stage_artifact(bundle, &self.dir, role)?;
        }
        println!("{role}: staged for next start");
        Ok(())
    }

    pub fn status(&self) -> Result<()> {
        for role in self.roles() {
            self.check(role, Duration::ZERO)?;
        }
        Ok(())
    }

    fn require_idle(&self) -> Result<()> {
        let jobs = self.dir.join("runtime/jobs");
        if jobs.try_exists()? {
            for entry in fs::read_dir(jobs)? {
                let job = entry?.path();
                ensure!(
                    job.join("result").try_exists()?,
                    "runtime has unfinished work; refusing to stop"
                );
            }
        }
        Ok(())
    }

    pub fn stop(&self, appliance: &impl Jobs) -> Result<()> {
        self.require_idle()?;
        for role in self.roles().into_iter().rev() {
            if appliance.registered(role)? {
                if role == "runtime" {
                    self.require_idle()?;
                }
                appliance.stop_job(role)?;
            }
        }
        Ok(())
    }
}
