use crate::{
    checked_output, command,
    inference::ProviderKey,
    run,
    services::Services,
    worker::{Enrollment, Worker},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{self, Write},
    net::{Ipv4Addr, TcpListener, UdpSocket},
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
const WAIT: Duration = Duration::from_secs(90);
const POLL: Duration = Duration::from_millis(250);
const PS_START_TIME_WIDTH: usize = 24;
const CONFIG: &str = "agent.json";
const PROCESS: &str = "agent-process.json";
const NODE_ID: &str = "node-id";

#[derive(Clone, Copy)]
pub struct Ports {
    http: u16,
    rpc: u16,
    serf: u16,
}

impl Ports {
    pub fn new(http: u16) -> Result<Self> {
        ensure!(
            (1024..=65533).contains(&http),
            "HTTP port must be between 1024 and 65533"
        );
        Ok(Self {
            http,
            rpc: http + 1,
            serf: http + 2,
        })
    }

    pub fn ensure_available(self) -> Result<()> {
        let _listeners = [self.http, self.rpc, self.serf]
            .into_iter()
            .map(|port| {
                TcpListener::bind((LOOPBACK, port))
                    .with_context(|| format!("TCP port {port} unavailable"))
            })
            .collect::<Result<Vec<_>>>()?;
        let _serf = UdpSocket::bind((LOOPBACK, self.serf)).context("Serf UDP port unavailable")?;
        Ok(())
    }

    pub fn write_config(self, stage: &Path, root: &Path) -> Result<()> {
        let config = json!({
            "data_dir": root.join("data"),
            "bind_addr": LOOPBACK.to_string(),
            "advertise": {
                "http": format!("{LOOPBACK}:{}", self.http),
                "rpc": format!("{LOOPBACK}:{}", self.rpc),
                "serf": format!("{LOOPBACK}:{}", self.serf)
            },
            "ports": {"http": self.http, "rpc": self.rpc, "serf": self.serf},
            "disable_update_check": true,
            "acl": {"enabled": true},
            "consul": {"auto_advertise": false, "client_auto_join": false, "server_auto_join": false},
            "server": {"enabled": true, "bootstrap_expect": 1},
            "client": {
                "enabled": true,
                "node_class": "appliance",
                "no_host_uuid": true,
                "network_interface": if cfg!(target_os = "macos") { "lo0" } else { "lo" },
                "bind_wildcard_default_host_network": false,
                "options": {
                    "driver.allowlist": "raw_exec",
                    "fingerprint.denylist": "consul,vault,env_aws,env_gce,env_azure,env_digitalocean"
                }
            },
            "plugin": [{"raw_exec": [{"config": [{"enabled": true}]}]}],
            "tls": {
                "http": true,
                "rpc": true,
                "verify_server_hostname": true,
                "verify_https_client": true,
                "ca_file": "tls/nomad-agent-ca.pem",
                "cert_file": "tls/global-server-nomad.pem",
                "key_file": "tls/global-server-nomad-key.pem"
            }
        });
        fs::write(stage.join(CONFIG), serde_json::to_vec_pretty(&config)?)?;
        Ok(())
    }
}

#[derive(Deserialize)]
struct AgentConfig {
    ports: ConfigPorts,
}

#[derive(Deserialize)]
struct ConfigPorts {
    http: u16,
    rpc: u16,
    serf: u16,
}

pub struct Appliance {
    root: PathBuf,
    ports: Ports,
    token: Uuid,
}

impl Appliance {
    pub fn open(root: PathBuf) -> Result<Self> {
        let meta =
            fs::symlink_metadata(&root).context("appliance not installed; run ap install")?;
        #[allow(unsafe_code)]
        // SAFETY: `geteuid` has no preconditions and is always safe to call.
        let euid = unsafe { libc::geteuid() };
        ensure!(
            meta.is_dir() && meta.mode() & 0o777 == 0o700 && meta.uid() == euid,
            "cluster must be a private directory owned by the current user"
        );
        let config: AgentConfig = serde_json::from_slice(&fs::read(root.join(CONFIG))?)?;
        let ports = Ports::new(config.ports.http)?;
        ensure!(
            ports.rpc == config.ports.rpc && ports.serf == config.ports.serf,
            "invalid appliance port configuration"
        );
        let token = fs::read_to_string(root.join("token"))?
            .parse()
            .context("invalid appliance ACL token")?;
        Ok(Self { root, ports, token })
    }

    pub fn start(&self) -> Result<()> {
        let services = Services::load(&self.root)?;
        if let Some(services) = &services {
            services.check_compute_isolation()?;
        }
        let (process, node) = self.start_node()?;
        self.print_running(process.pid, &node);
        if let Some(services) = services {
            services.start(self, node.id)?;
        }
        Ok(())
    }

    fn start_node(&self) -> Result<(Process, Node)> {
        let previous = self.process()?;
        let mut child = None;
        let process = match previous {
            Some(process) if process.is_current(&self.root)? => process,
            _ => {
                self.ports.ensure_available()?;
                let log = File::options()
                    .append(true)
                    .create(true)
                    .open(self.root.join("agent.log"))?;
                let mut spawned = self
                    .agent_command()
                    .stdin(Stdio::null())
                    .stdout(log.try_clone()?)
                    .stderr(log)
                    .process_group(0)
                    .spawn()
                    .context("starting Nomad")?;
                let result = (|| {
                    let pid = i32::try_from(spawned.id())?;
                    let process =
                        Process::inspect(&self.root, pid)?.context("Nomad exited during launch")?;
                    self.write_state(PROCESS, &serde_json::to_vec(&process)?)?;
                    Ok::<_, anyhow::Error>(process)
                })();
                match result {
                    Ok(process) => {
                        child = Some(spawned);
                        process
                    }
                    Err(error) => {
                        spawned
                            .kill()
                            .context("terminating untracked Nomad child")?;
                        spawned.wait()?;
                        return Err(error).context("recording Nomad launch; check agent.log");
                    }
                }
            }
        };
        let deadline = Instant::now() + WAIT;
        let expected = self.node_id()?;
        loop {
            if let Some(child) = &mut child {
                ensure!(child.try_wait()?.is_none(), "Nomad exited; check agent.log");
            } else {
                ensure!(
                    process.is_current(&self.root)?,
                    "Nomad exited; check agent.log"
                );
            }
            let error = match self.node(expected.is_none()) {
                Ok(node) => {
                    node.check_id(expected)?;
                    if node.status == "ready" {
                        if expected.is_none() {
                            self.write_state(NODE_ID, node.id.to_string().as_bytes())?;
                        }
                        return Ok((process, node));
                    }
                    anyhow::anyhow!("node status is {}", node.status)
                }
                Err(error) => error,
            };
            if Instant::now() >= deadline {
                return Err(error).context("Nomad did not become ready; check agent.log");
            }
            thread::sleep(POLL);
        }
    }

    pub fn enroll(&self, bundle: &Path, enrollment: Enrollment) -> Result<()> {
        if let Some(services) = Services::load(&self.root)? {
            services.verify_worker(&enrollment)?;
            return self.start();
        }
        let (_, node) = self.start_node()?;
        self.prepare_deployment(&node)?;
        Services::worker(&self.root, bundle, enrollment)?.start(self, node.id)
    }

    pub fn deploy(
        &self,
        bundle: &Path,
        repo: &str,
        worker: Option<Worker>,
        keys: &[ProviderKey],
    ) -> Result<()> {
        ensure!(
            self.active_process()?.is_some(),
            "start the appliance first"
        );
        let node = self.node(false)?;
        node.check_id(Some(self.node_id()?.context("missing appliance node")?))?;
        ensure!(
            Services::load(&self.root)?.is_none(),
            "services already installed; use ap start"
        );
        self.prepare_deployment(&node)?;
        Services::install(&self.root, bundle, repo, worker, keys)?.start(self, node.id)
    }

    fn prepare_deployment(&self, node: &Node) -> Result<()> {
        if node.node_resources.cpu.cpu_shares > 0 {
            return Ok(());
        }
        let cores = node.node_resources.cpu.total_cpu_cores;
        ensure!(cores > 0, "Nomad detected no CPU cores");
        let jobs = self.api("/v1/jobs", false)?;
        ensure!(
            jobs.as_array().is_some_and(Vec::is_empty),
            "cannot restart Nomad with registered jobs"
        );
        let mut config: Value = serde_json::from_slice(&fs::read(self.root.join(CONFIG))?)?;
        ensure!(
            config["client"].get("cpu_total_compute").is_none(),
            "Nomad still reports zero CPU after configuration"
        );
        let shares = cores.checked_mul(1000).context("invalid core count")?;
        eprintln!(
            "Nomad detected no CPU frequency; using {shares} scheduling units for {cores} cores"
        );
        config["client"]["cpu_total_compute"] = json!(shares);
        self.stop()?;
        self.write_state(CONFIG, &serde_json::to_vec_pretty(&config)?)?;
        let (_, mut registered) = self.start_node()?;
        let deadline = Instant::now() + WAIT;
        while registered.node_resources.cpu.cpu_shares == 0 {
            ensure!(
                Instant::now() < deadline,
                "Nomad did not register CPU capacity"
            );
            thread::sleep(POLL);
            registered = self.node(false)?;
            registered.check_id(Some(node.id))?;
        }
        Ok(())
    }

    pub fn upgrade(&self, role: &str, bundle: &Path) -> Result<()> {
        let services = Services::load(&self.root)?.context("deploy services first")?;
        let running = self.active_process()?.is_some();
        if running {
            self.node(false)?
                .check_id(Some(self.node_id()?.context("missing appliance node")?))?;
        }
        services.upgrade(self, role, bundle, running)
    }

    fn job(&self, args: &[&str]) -> Result<()> {
        run(command(&self.root, self.root.join("bin/nomad"))
            .env("NOMAD_ADDR", self.address())
            .env("NOMAD_CACERT", self.root.join("tls/nomad-agent-ca.pem"))
            .env(
                "NOMAD_CLIENT_CERT",
                self.root.join("tls/global-cli-nomad.pem"),
            )
            .env(
                "NOMAD_CLIENT_KEY",
                self.root.join("tls/global-cli-nomad-key.pem"),
            )
            .env("NOMAD_TOKEN", self.token.to_string())
            .arg("job")
            .args(args))?;
        Ok(())
    }

    pub fn status(&self) -> Result<()> {
        let Some(process) = self.active_process()? else {
            println!("stopped");
            return Ok(());
        };
        let id = self
            .node_id()?
            .context("appliance initialization is incomplete; run ap start")?;
        let node = self.node(false)?;
        node.check_id(Some(id))?;
        ensure!(
            node.status == "ready",
            "Nomad node {} is {}",
            node.id,
            node.status
        );
        self.print_running(process.pid, &node);
        if let Some(services) = Services::load(&self.root)? {
            services.status()?;
        }
        Ok(())
    }

    pub fn stop(&self) -> Result<()> {
        if let Some(process) = self.active_process()? {
            if let Some(services) = Services::load(&self.root)? {
                services.stop(self)?;
            }
            ensure!(
                process.is_current(&self.root)?,
                "Nomad changed during shutdown"
            );
            #[allow(unsafe_code)]
            // SAFETY: `process.pid` was verified as the current appliance Nomad process immediately above.
            let result = unsafe { libc::kill(process.pid, libc::SIGINT) };
            if result == -1 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error).context("stopping Nomad");
                }
            }
            let deadline = Instant::now() + WAIT;
            while process.is_current(&self.root)? {
                ensure!(
                    Instant::now() < deadline,
                    "Nomad has not exited; check agent.log"
                );
                thread::sleep(POLL);
            }
        }
        match fs::remove_file(self.root.join(PROCESS)) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error).context("removing stale process record"),
        }
        println!("stopped");
        Ok(())
    }

    fn agent_command(&self) -> Command {
        let mut cmd = command(&self.root, self.root.join("bin/nomad"));
        cmd.arg("agent")
            .arg(format!("-config={}", self.root.join(CONFIG).display()));
        cmd
    }

    fn process(&self) -> Result<Option<Process>> {
        read_state(&self.root.join(PROCESS))?
            .map(|text| serde_json::from_str(&text).context("invalid Nomad process record"))
            .transpose()
    }

    fn active_process(&self) -> Result<Option<Process>> {
        match self.process()? {
            Some(process) if process.is_current(&self.root)? => Ok(Some(process)),
            _ => Ok(None),
        }
    }

    fn node_id(&self) -> Result<Option<Uuid>> {
        read_state(&self.root.join(NODE_ID))?
            .map(|text| text.parse().context("invalid stored Nomad node ID"))
            .transpose()
    }

    fn write_state(&self, name: &str, content: &[u8]) -> Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(&self.root)?;
        file.write_all(content)?;
        file.persist(self.root.join(name))?;
        Ok(())
    }

    fn print_running(&self, pid: i32, node: &Node) {
        println!(
            "running: Nomad node {} ({}) at {} (pid {pid})",
            node.id,
            node.status,
            self.address()
        );
    }

    fn address(&self) -> String {
        format!("https://{LOOPBACK}:{}", self.ports.http)
    }

    fn bootstrap(&self) -> Result<()> {
        let json = self
            .api("/v1/acl/bootstrap", true)
            .context("bootstrapping appliance ACLs")?;
        ensure!(
            json["Type"] == "management",
            "Nomad did not create a management token"
        );
        Ok(())
    }

    fn node(&self, bootstrap_allowed: bool) -> Result<Node> {
        let info = self
            .api("/v1/agent/self", false)
            .or_else(|error| {
                if !bootstrap_allowed || !error.is::<PermissionDenied>() {
                    return Err(error);
                }
                self.bootstrap()?;
                self.api("/v1/agent/self", false)
            })
            .context("authenticating to the private Nomad agent")?;
        let id: Uuid = info["stats"]["client"]["node_id"]
            .as_str()
            .context("Nomad agent has no client node ID")?
            .parse()?;
        let node = self
            .api(&format!("/v1/node/{id}"), false)
            .context("checking Nomad client registration")?;
        let node: Node = serde_json::from_value(node)?;
        node.check_id(Some(id))?;
        Ok(node)
    }

    fn api(&self, endpoint: &str, bootstrap: bool) -> Result<Value> {
        let mut config = format!("header = \"X-Nomad-Token: {}\"\n", self.token);
        if bootstrap {
            let body = json!({"BootstrapSecret": self.token.to_string()});
            config.push_str(&format!(
                "request = \"PUT\"\ndata = {}\n",
                serde_json::to_string(&body.to_string())?
            ));
        }
        let mut child = command(&self.root, "curl")
            .args([
                "-q",
                "--fail",
                "--silent",
                "--show-error",
                "--proto",
                "=https",
                "--max-time",
                "2",
                "--write-out",
                "\\n%{http_code}",
                "--cacert",
                "tls/nomad-agent-ca.pem",
                "--cert",
                "tls/global-cli-nomad.pem",
                "--key",
                "tls/global-cli-nomad-key.pem",
                "--config",
                "-",
            ])
            .arg(format!("{}{endpoint}", self.address()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let sent = child
            .stdin
            .take()
            .context("opening curl stdin")?
            .write_all(config.as_bytes());
        let output = child.wait_with_output()?;
        if output.stdout.ends_with(b"\n403") {
            return Err(PermissionDenied.into());
        }
        let response = checked_output("Nomad HTTPS request", output)?;
        sent?;
        let (body, status) = response
            .rsplit_once('\n')
            .context("missing Nomad HTTP status")?;
        ensure!(status == "200", "unexpected Nomad HTTP status {status}");
        Ok(serde_json::from_str(body)?)
    }
}

pub trait Jobs {
    fn registered(&self, role: &str) -> Result<bool>;
    fn submit(&self, role: &str, path: &Path) -> Result<()>;
    fn stop_job(&self, role: &str) -> Result<()>;
    fn restart(&self, role: &str) -> Result<Option<String>>;
    fn task_start(&self, role: &str) -> Result<Option<String>>;
}

impl Jobs for Appliance {
    fn registered(&self, role: &str) -> Result<bool> {
        let name = format!("ap-{role}");
        let jobs = self.api("/v1/jobs", false)?;
        Ok(jobs
            .as_array()
            .context("invalid Nomad job list")?
            .iter()
            .any(|job| job["ID"] == name))
    }

    fn submit(&self, _role: &str, path: &Path) -> Result<()> {
        self.job(&[
            "run",
            "-detach",
            "-json",
            path.to_str().context("invalid job path")?,
        ])
    }

    fn stop_job(&self, role: &str) -> Result<()> {
        self.job(&["stop", "-purge", &format!("ap-{role}")])
    }

    fn restart(&self, role: &str) -> Result<Option<String>> {
        let previous = self.task_start(role)?;
        self.job(&["restart", "-yes", &format!("ap-{role}")])?;
        Ok(previous)
    }

    fn task_start(&self, role: &str) -> Result<Option<String>> {
        let allocations = self.api(&format!("/v1/job/ap-{role}/allocations"), false)?;
        let running = allocations
            .as_array()
            .context("invalid Nomad allocation list")?
            .iter()
            .find(|a| a["DesiredStatus"] == "run" && a["TaskStates"][role]["State"] == "running");
        Ok(running
            .and_then(|a| a["TaskStates"][role]["StartedAt"].as_str())
            .map(str::to_owned))
    }
}

#[derive(Debug)]
struct PermissionDenied;

impl std::fmt::Display for PermissionDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Nomad ACL denied the request")
    }
}

impl std::error::Error for PermissionDenied {}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Node {
    #[serde(rename = "ID")]
    id: Uuid,
    status: String,
    node_resources: NodeResources,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct NodeResources {
    cpu: Cpu,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Cpu {
    cpu_shares: u32,
    total_cpu_cores: u32,
}

impl Node {
    fn check_id(&self, expected: Option<Uuid>) -> Result<()> {
        ensure!(
            expected.is_none_or(|id| id == self.id),
            "Nomad node identity does not match this appliance"
        );
        Ok(())
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct Process {
    pid: i32,
    started: String,
}

impl Process {
    fn is_current(&self, root: &Path) -> Result<bool> {
        Ok(Self::inspect(root, self.pid)?.as_ref() == Some(self))
    }

    fn inspect(root: &Path, pid: i32) -> Result<Option<Self>> {
        ensure!(pid > 1, "invalid Nomad PID");
        let output = command(root, "ps")
            .env("TZ", "UTC0")
            .args([
                "-ww",
                "-p",
                &pid.to_string(),
                "-o",
                "stat=",
                "-o",
                "lstart=",
                "-o",
                "args=",
            ])
            .output()
            .context("checking Nomad process identity")?;
        if !output.status.success()
            && output.stdout.iter().all(|b| b.is_ascii_whitespace())
            && output.stderr.is_empty()
        {
            return Ok(None);
        }
        let row = checked_output("ps", output)?;
        let row = row.trim();
        let (stat, row) = row
            .split_once(char::is_whitespace)
            .context("missing Nomad process state")?;
        if stat.starts_with('Z') {
            return Ok(None);
        }
        let expected = format!(
            "{} agent -config={}",
            root.join("bin/nomad").display(),
            root.join(CONFIG).display()
        );
        let Some((started, args)) = row.trim_start().split_at_checked(PS_START_TIME_WIDTH) else {
            return Ok(None);
        };
        if args.trim_start() != expected {
            return Ok(None);
        }
        Ok(Some(Self {
            pid,
            started: started.to_owned(),
        }))
    }
}

fn read_state(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}
