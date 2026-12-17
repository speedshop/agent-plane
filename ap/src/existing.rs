use crate::{
    Action, command, inference::ProviderKey, install::Release, nomad::Jobs, run,
    services::Services, worker::Worker,
};
use anyhow::{Context, Result, bail, ensure};
use reqwest::{Certificate, Identity, Method, StatusCode, Url, blocking::Client, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub mod compute;
#[cfg(test)]
pub(crate) mod tests;

pub const CONFIG: &str = "existing-nomad.json";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Target {
    address: String,
    namespace: String,
    node_id: Uuid,
    ca_file: PathBuf,
    cert_file: PathBuf,
    key_file: PathBuf,
    token_file: PathBuf,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "compute_target"
    )]
    compute: Option<compute::Compute>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Installation {
    target: Target,
    deployment: Uuid,
}

struct Cluster {
    install: Installation,
    client: Client,
    token: Uuid,
    user: TaskUser,
    node: Value,
}

struct TaskUser {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
    bin: &'static str,
}

impl TaskUser {
    fn current(root: &Path) -> Result<Self> {
        let bin = ["/usr/bin", "/run/current-system/sw/bin"]
            .into_iter()
            .find(|dir| {
                ["id", "env", "setpriv"]
                    .iter()
                    .all(|name| Path::new(dir).join(name).is_file())
            })
            .context("existing Nomad requires env, id and util-linux setpriv")?;
        let groups = run(command(root, format!("{bin}/id")).arg("-G"))?
            .split_ascii_whitespace()
            .map(str::parse)
            .collect::<Result<Vec<u32>, _>>()?;
        #[allow(unsafe_code)]
        // SAFETY: `geteuid` has no preconditions and is always safe to call.
        let uid = unsafe { libc::geteuid() };
        #[allow(unsafe_code)]
        // SAFETY: `getegid` has no preconditions and is always safe to call.
        let gid = unsafe { libc::getegid() };
        ensure!(
            uid != 0 && gid != 0 && groups.contains(&gid) && !groups.contains(&0),
            "use a non-root service account without group 0"
        );
        Ok(Self {
            uid,
            gid,
            groups,
            bin,
        })
    }

    fn launch(&self, task: &mut Value, role: &str) -> Result<()> {
        let (cpu, memory) = match role {
            "runtime" => {
                ensure!(
                    task["Config"]["command"] == Worker::ssh(),
                    "refusing compute under the Nomad deployment account"
                );
                (100, 128)
            }
            "preview-ingress" => (100, 128),
            "model" => (200, 1280),
            _ => (200, 1024),
        };
        task["Resources"] = json!({"CPU":cpu,"MemoryMB":memory});
        let home = task["Env"]["HOME"].as_str().context("missing task home")?;
        ensure!(
            home.starts_with('/') && !home.contains(['$', '%', ':']),
            "invalid service path"
        );
        let env = format!("{}/env", self.bin);
        let mut args = vec![
            "-i".to_owned(),
            format!("{}/setpriv", self.bin),
            "--no-new-privs".into(),
            "--bounding-set=-all".into(),
            "--inh-caps=-all".into(),
            "--ambient-caps=-all".into(),
            format!("--reuid={}", self.uid),
            format!("--regid={}", self.gid),
            format!(
                "--groups={}",
                self.groups
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            "--".into(),
            env.clone(),
            format!("HOME={home}"),
            format!("PATH={0}:/usr/bin:/bin:/usr/sbin:/sbin", self.bin),
            "LC_ALL=C".into(),
            "SMOLVM_IMAGE_SEEDS=0".into(),
            task["Config"]["command"]
                .as_str()
                .context("missing task command")?
                .to_owned(),
        ];
        args.extend(serde_json::from_value::<Vec<String>>(
            task["Config"]["args"].take(),
        )?);
        task.as_object_mut()
            .context("invalid Nomad task")?
            .remove("Env");
        task["Config"] = json!({"command":env,"args":args});
        Ok(())
    }
}

fn read(path: &Path, private: bool) -> Result<Vec<u8>> {
    ensure!(path.is_absolute(), "Nomad files require absolute paths");
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let meta = f.metadata()?;
    #[allow(unsafe_code)]
    // SAFETY: `geteuid` has no preconditions and is always safe to call.
    let euid = unsafe { libc::geteuid() };
    ensure!(
        meta.is_file() && (!private || (meta.mode() & 0o077 == 0 && meta.uid() == euid)),
        "invalid or insufficiently private Nomad file {}",
        path.display()
    );
    let mut bytes = Vec::new();
    f.take(65537).read_to_end(&mut bytes)?;
    ensure!(
        (1..=65536).contains(&bytes.len()),
        "invalid Nomad file size"
    );
    Ok(bytes)
}

fn compute_target<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<compute::Compute>, D::Error> {
    compute::Compute::deserialize(d).map(Some)
}

impl Target {
    fn validate(&self) -> Result<()> {
        let url =
            Url::parse(&self.address).map_err(|_| anyhow::anyhow!("invalid Nomad address"))?;
        ensure!(
            url.scheme() == "https" && url.origin().ascii_serialization() == self.address,
            "Nomad address must be a canonical HTTPS origin"
        );
        ensure!(
            !self.node_id.is_nil()
                && (1..=128).contains(&self.namespace.len())
                && self.namespace != "default"
                && self
                    .namespace
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "specify this client's node UUID and a dedicated Nomad namespace"
        );
        Ok(())
    }
}

impl Cluster {
    fn connect(root: &Path, install: Installation) -> Result<Self> {
        let t = &install.target;
        t.validate()?;
        let mut pem = read(&t.cert_file, false)?;
        pem.push(b'\n');
        pem.extend(read(&t.key_file, true)?);
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .https_only(true)
            .tls_built_in_root_certs(false)
            .add_root_certificate(Certificate::from_pem(&read(&t.ca_file, false)?)?)
            .identity(Identity::from_pem(&pem)?)
            .timeout(Duration::from_secs(35))
            .build()?;
        let token = Uuid::try_parse_ascii(read(&t.token_file, true)?.trim_ascii())
            .context("invalid Nomad token file")?;
        let user = TaskUser::current(root)?;
        let id = t.node_id;
        let mut cluster = Self {
            install,
            client,
            token,
            user,
            node: Value::Null,
        };
        let node = cluster.get(&format!("node/{id}"))?;
        ensure!(
            node["ID"] == id.to_string()
                && node["Status"] == "ready"
                && node["Datacenter"].is_string()
                && node["NodePool"].is_string(),
            "target Nomad node not ready"
        );
        cluster.node = node;
        Ok(cluster)
    }

    fn ready(&self) -> Result<()> {
        ensure!(
            self.node["Drivers"]["raw_exec"]["Healthy"] == true
                && self.node["SchedulingEligibility"] == "eligible"
                && self.node["Drain"] == false,
            "target must be an eligible Nomad client with a healthy raw_exec driver"
        );
        Ok(())
    }

    fn request(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let target = &self.install.target;
        let mut req = self
            .client
            .request(method, format!("{}/v1/{path}", target.address))
            .query(&[("namespace", &target.namespace)])
            .header("X-Nomad-Token", self.token.to_string());
        if let Some(body) = body {
            req = req
                .header("Content-Type", "application/json")
                .body(serde_json::to_vec(body)?);
        }
        let resp = req.send().context("contacting existing Nomad cluster")?;
        let status = resp.status();
        if status == StatusCode::NOT_FOUND
            && path.starts_with("job/")
            && !path.ends_with("/allocations")
            && body.is_none()
        {
            return Ok(Value::Null);
        }
        ensure!(
            status == StatusCode::OK,
            "Nomad {path} returned HTTP {status}"
        );
        if path.ends_with("/restart") {
            return Ok(Value::Null);
        }
        let mut data = Vec::new();
        resp.take(4 * 1024 * 1024 + 1).read_to_end(&mut data)?;
        ensure!(data.len() <= 4 * 1024 * 1024, "oversized Nomad response");
        serde_json::from_slice(&data).context("invalid Nomad response")
    }

    fn get(&self, path: &str) -> Result<Value> {
        self.request(Method::GET, path, None)
    }

    fn name(&self, role: &str) -> String {
        format!("ap-{}-{role}", self.install.deployment.simple())
    }

    fn job(&self, role: &str) -> Result<Option<Value>> {
        let name = self.name(role);
        let job = self.get(&format!("job/{name}"))?;
        if job.is_null() {
            return Ok(None);
        }
        ensure!(
            job["ID"] == name
                && job["Namespace"] == self.install.target.namespace
                && job["Meta"]["ap_deployment"] == self.install.deployment.to_string()
                && job["Constraints"]
                    == json!([{"LTarget":"${node.unique.id}","Operand":"=","RTarget":self.install.target.node_id}])
                && job["Version"].is_u64()
                && job["JobModifyIndex"].as_u64().is_some_and(|i| i > 0)
                && job["Stop"].is_boolean(),
            "refusing to manage a foreign or invalid Nomad job: {name}"
        );
        Ok(Some(job))
    }

    fn apply(&self, job: Value, index: u64) -> Result<()> {
        let reply = self.request(
            Method::PUT,
            "jobs",
            Some(&json!({"Job":job,"EnforceIndex":true,"JobModifyIndex":index})),
        )?;
        ensure!(
            reply["JobModifyIndex"].as_u64().is_some_and(|i| i > 0),
            "Nomad did not confirm job registration"
        );
        Ok(())
    }

    fn live(&self, role: &str) -> Result<Vec<Value>> {
        let name = self.name(role);
        let response = self.get(&format!("job/{name}/allocations"))?;
        let mut live = Vec::new();
        for a in response.as_array().context("invalid allocation list")? {
            ensure!(
                a["JobID"] == name && a["Namespace"] == self.install.target.namespace,
                "unexpected Nomad allocation"
            );
            match a["ClientStatus"].as_str() {
                Some("complete" | "failed" | "lost") => (),
                Some("running" | "pending") => live.push(a.clone()),
                _ => bail!("unconfirmed {role} allocation state"),
            }
        }
        Ok(live)
    }

    fn active(&self, role: &str) -> Result<Option<Value>> {
        let Some(job) = self.job(role)?.filter(|j| j["Stop"] == false) else {
            return Ok(None);
        };
        let mut live = self.live(role)?;
        ensure!(live.len() <= 1, "multiple {role} allocations");
        Ok(live.pop().filter(|a| {
            a["DesiredStatus"] == "run"
                && a["JobVersion"] == job["Version"]
                && a["NodeID"] == self.install.target.node_id.to_string()
                && a["TaskStates"][role]["State"] == "running"
        }))
    }

    fn stopped(&self, role: &str) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !self.live(role)?.is_empty() {
            ensure!(Instant::now() < deadline, "Nomad has not stopped {role}");
            thread::sleep(Duration::from_millis(250));
        }
        Ok(())
    }
}

impl Jobs for Cluster {
    fn registered(&self, role: &str) -> Result<bool> {
        match self.job(role)? {
            None => Ok(false),
            Some(job) if job["Stop"] == true => {
                self.stopped(role)?;
                Ok(false)
            }
            Some(_) => Ok(true),
        }
    }

    fn submit(&self, role: &str, path: &Path) -> Result<()> {
        let mut spec: Value = serde_json::from_slice(&fs::read(path)?)?;
        let id = self.name(role);
        let mut index = 0;
        if let Some(job) = self.job(role)? {
            ensure!(job["Stop"] == true, "Nomad job changed during start");
            self.stopped(role)?;
            index = job["JobModifyIndex"]
                .as_u64()
                .context("Nomad job missing JobModifyIndex")?;
        }
        spec["ID"] = json!(id);
        spec["Name"] = json!(id);
        spec["Namespace"] = json!(self.install.target.namespace);
        spec["Meta"] = json!({"ap_deployment":self.install.deployment});
        spec["Datacenters"] = json!([self.node["Datacenter"]]);
        spec["NodePool"] = self.node["NodePool"].clone();
        let task = &mut spec["TaskGroups"][0]["Tasks"][0];
        self.user.launch(task, role)?;
        self.apply(spec, index)
    }

    fn stop_job(&self, role: &str) -> Result<()> {
        let mut job = self
            .job(role)?
            .context("Nomad job disappeared during stop")?;
        let index = job["JobModifyIndex"]
            .as_u64()
            .context("Nomad job missing JobModifyIndex")?;
        job["Stop"] = json!(true);
        self.apply(job, index)?;
        self.stopped(role)
    }

    fn restart(&self, role: &str) -> Result<Option<String>> {
        let a = self
            .active(role)?
            .context("no active allocation to restart")?;
        let previous = started_at(&a, role)?;
        let id: Uuid = serde_json::from_value(a["ID"].clone())?;
        let result = self.request(
            Method::PUT,
            &format!("client/allocation/{id}/restart"),
            Some(&json!({"TaskName":role})),
        );
        if let Err(err) = result {
            if err
                .downcast_ref::<reqwest::Error>()
                .is_some_and(|e| e.is_timeout() || e.is_request() || e.is_body())
            {
                eprintln!(
                    "{role}: Nomad restart reply lost; checking task start time without resubmitting"
                );
            } else {
                return Err(err);
            }
        }
        Ok(Some(previous))
    }

    fn task_start(&self, role: &str) -> Result<Option<String>> {
        self.active(role)?.map(|a| started_at(&a, role)).transpose()
    }
}

fn started_at(allocation: &Value, role: &str) -> Result<String> {
    allocation["TaskStates"][role]["StartedAt"]
        .as_str()
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .context("missing Nomad task start time")
}

pub fn install(home: &Path, root: &Path, path: &Path) -> Result<()> {
    ensure!(
        fs::read_dir(home)?.next().is_none(),
        "installation requires an empty appliance home"
    );
    let target = serde_json::from_slice(&read(path, false)?)?;
    let stage = tempfile::tempdir_in(home)?;
    fs::create_dir(stage.path().join("tmp"))?;
    let cluster = Cluster::connect(
        stage.path(),
        Installation {
            target,
            deployment: Uuid::new_v4(),
        },
    )?;
    cluster.ready()?;
    cluster.dispatch()?;
    ensure!(
        cfg!(target_os = "linux"),
        "existing Nomad deployment requires a Linux client"
    );
    Release::host()?.install_runtime(stage.path())?;
    fs::write(
        stage.path().join(CONFIG),
        serde_json::to_vec(&cluster.install)?,
    )?;
    fs::rename(stage.path(), root)?;
    println!(
        "installed for existing Nomad node {} in {}",
        cluster.install.target.node_id, cluster.install.target.namespace
    );
    Ok(())
}

pub fn manage(root: &Path, action: Action<'_>) -> Result<()> {
    let meta = fs::symlink_metadata(root)?;
    #[allow(unsafe_code)]
    // SAFETY: `geteuid` has no preconditions and is always safe to call.
    let euid = unsafe { libc::geteuid() };
    ensure!(
        meta.is_dir()
            && meta.mode() & 0o777 == 0o700
            && meta.uid() == euid
            && !root.join("agent.json").try_exists()?,
        "invalid existing Nomad installation"
    );
    let cluster = Cluster::connect(
        root,
        serde_json::from_slice(&read(&root.join(CONFIG), true)?)?,
    )?;
    let node = cluster.install.target.node_id;
    let services = Services::load(root)?;
    if let Some(services) = &services {
        services.require_remote()?;
    }
    match action {
        Action::Deploy(bundle, repo, worker, keys) => {
            ensure!(
                services.is_none(),
                "services already installed; use ap start"
            );
            cluster.ready()?;
            let worker =
                worker.context("existing Nomad requires --worker on an isolated compute host")?;
            let keys = if keys {
                ProviderKey::receive()?
            } else {
                Vec::new()
            };
            Services::install_control(
                root,
                bundle,
                repo,
                Some(Worker::load(worker)?),
                &keys,
                cluster.dispatch()?.as_ref(),
            )?
            .start(&cluster, node)
        }
        Action::Worker(_) => bail!("the Nomad deployment account cannot be a compute worker"),
        Action::Start => {
            cluster.ready()?;
            if let Some(services) = services {
                services.check_compute_isolation()?;
                services.start(&cluster, node)?;
            }
            Ok(())
        }
        Action::Stop => {
            if let Some(services) = services {
                services.stop(&cluster)?;
            }
            println!("ap services stopped; existing Nomad agent unchanged");
            Ok(())
        }
        Action::Status | Action::Upgrade(..) => {
            let Some(services) = services else {
                ensure!(matches!(action, Action::Status), "deploy services first");
                println!("existing Nomad node {node}: not deployed");
                return Ok(());
            };
            let roles = services.roles();
            let mut count = 0;
            for role in &roles {
                if cluster.registered(role)? {
                    count += 1;
                }
            }
            ensure!(
                count == 0 || count == roles.len(),
                "partial deployment; run ap start or ap stop"
            );
            if let Action::Upgrade(role, bundle) = action {
                services.upgrade(&cluster, role, bundle, count != 0)
            } else if count == 0 {
                println!("stopped");
                Ok(())
            } else {
                println!("existing Nomad node {node}: running");
                services.status()
            }
        }
        _ => unreachable!(),
    }
}
