use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    typ: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub aud: String,
    pub jti: String,
    pub sub: String,
    pub iat: u64,
    pub exp: u64,
    pub repository: String,
    #[serde(default, deserialize_with = "present")]
    pub command: Option<String>,
    #[serde(default, deserialize_with = "object")]
    pub workspace: Option<Workspace>,
    #[serde(default, deserialize_with = "object")]
    pub snapshot: Option<Snapshot>,
    pub cpus: u8,
    pub memory_mib: u32,
    #[serde(default)]
    pub artifacts: Vec<String>,
    #[serde(default)]
    pub scratch_git_url: Option<String>,
    #[serde(default)]
    pub git_ref: Option<String>,
    #[serde(default)]
    pub network: Option<SandboxNetworkPolicy>,
    #[serde(default)]
    pub setup_script: Option<String>,
    #[serde(default)]
    pub resume_script: Option<String>,
    #[serde(default)]
    pub skip_setup: Option<bool>,
    #[serde(default)]
    pub git: Option<GitConfig>,
    #[serde(default)]
    pub egress_attestation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxNetworkPolicy {
    pub mode: String, // "none" | "public" | "allowlist"
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    #[serde(default)]
    pub allow_patterns: Vec<String>,
    #[serde(default)]
    pub allow_private: Vec<String>,
    #[serde(default)]
    pub deny_cidrs: Vec<String>,
}

fn valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn valid_host_pattern(pattern: &str) -> bool {
    let Some(domain) = pattern.strip_prefix("*.") else {
        return false;
    };
    domain.contains('.') && valid_hostname(domain)
}

fn parse_cidr(cidr: &str) -> Option<(IpAddr, u8)> {
    let (ip_str, prefix_str) = cidr.split_once('/')?;
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ip: IpAddr = ip_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    let max = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    (prefix <= max).then_some((ip, prefix))
}

fn ipv4_cidrs_overlap(a: Ipv4Addr, pa: u8, b: Ipv4Addr, pb: u8) -> bool {
    let min_p = pa.min(pb);
    if min_p == 0 {
        return true;
    }
    let mask = !0u32 << (32 - min_p);
    (u32::from(a) & mask) == (u32::from(b) & mask)
}

fn ipv6_cidrs_overlap(a: Ipv6Addr, pa: u8, b: Ipv6Addr, pb: u8) -> bool {
    let min_p = pa.min(pb);
    if min_p == 0 {
        return true;
    }
    let mask = !0u128 << (128 - min_p);
    (u128::from(a) & mask) == (u128::from(b) & mask)
}

fn valid_cidr(cidr: &str) -> bool {
    parse_cidr(cidr).is_some()
}

fn valid_allow_private_cidr(cidr: &str) -> bool {
    let Some((ip, prefix)) = parse_cidr(cidr) else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            !ipv4_cidrs_overlap(v4, prefix, Ipv4Addr::new(127, 0, 0, 0), 8)
                && !ipv4_cidrs_overlap(v4, prefix, Ipv4Addr::new(0, 0, 0, 0), 8)
                && !ipv4_cidrs_overlap(v4, prefix, Ipv4Addr::new(169, 254, 0, 0), 16)
        }
        IpAddr::V6(v6) => {
            !ipv6_cidrs_overlap(v6, prefix, Ipv6Addr::LOCALHOST, 128)
                && !ipv6_cidrs_overlap(v6, prefix, Ipv6Addr::UNSPECIFIED, 128)
                && !ipv6_cidrs_overlap(v6, prefix, Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10)
                && !ipv6_cidrs_overlap(v6, prefix, Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0), 104)
                && !ipv6_cidrs_overlap(v6, prefix, Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 104)
                && !ipv6_cidrs_overlap(v6, prefix, Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0), 112)
        }
    }
}

impl SandboxNetworkPolicy {
    pub fn validate(&self) -> bool {
        let mode_ok = match self.mode.as_str() {
            "none" => {
                self.allow_hosts.is_empty()
                    && self.allow_patterns.is_empty()
                    && self.allow_private.is_empty()
            }
            "public" => self.allow_hosts.is_empty() && self.allow_patterns.is_empty(),
            "allowlist" => true,
            _ => false,
        };
        mode_ok
            && self.allow_hosts.iter().all(|h| valid_hostname(h))
            && self.allow_patterns.iter().all(|p| valid_host_pattern(p))
            && self
                .allow_private
                .iter()
                .all(|c| valid_allow_private_cidr(c))
            && self.deny_cidrs.iter().all(|c| valid_cidr(c))
    }
}

fn egress_gateway_host(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split('/').next()?;
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        hostport.split(':').next()?
    };
    (!host.is_empty()).then_some(host)
}

fn ip_in_tailscale_cidr(ip: IpAddr, cidr: &str) -> bool {
    match (ip, cidr) {
        (IpAddr::V4(v4), "100.64.0.0/10") => {
            let o = v4.octets();
            o[0] == 100 && (o[1] & 0xc0) == 64
        }
        (IpAddr::V6(v6), "fd7a:115c:a1e0::/48") => {
            let s = v6.segments();
            s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
        }
        _ => false,
    }
}

pub fn network_args(
    policy: Option<&SandboxNetworkPolicy>,
    egress_gateway_url: Option<&str>,
) -> Vec<String> {
    const TAILSCALE_DENY_CIDRS: [&str; 2] = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"];
    let gw_host = egress_gateway_url.and_then(egress_gateway_host);
    let gw_ip = gw_host.and_then(|h| h.parse::<IpAddr>().ok());
    match policy.map(|p| p.mode.as_str()) {
        Some("public") => {
            let policy = policy.unwrap();
            let mut args = vec!["--block-private".to_owned()];
            for cidr in &policy.allow_private {
                args.push("--allow-private".to_owned());
                args.push(cidr.clone());
            }
            for cidr in TAILSCALE_DENY_CIDRS {
                if !policy.allow_private.iter().any(|c| c == cidr)
                    && !policy.deny_cidrs.iter().any(|c| c == cidr)
                    && !gw_ip.is_some_and(|ip| ip_in_tailscale_cidr(ip, cidr))
                {
                    args.push("--deny-cidr".to_owned());
                    args.push(cidr.to_owned());
                }
            }
            for cidr in &policy.deny_cidrs {
                args.push("--deny-cidr".to_owned());
                args.push(cidr.clone());
            }
            if let Some(ip) = gw_host.and_then(|h| h.parse::<IpAddr>().ok()) {
                let cidr = format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 });
                if !policy.allow_private.iter().any(|c| c == &cidr) {
                    args.push("--allow-private".to_owned());
                    args.push(cidr);
                }
            }
            args
        }
        Some("allowlist") => {
            let policy = policy.unwrap();
            let mut args = vec!["--block-private".to_owned()];
            for host in &policy.allow_hosts {
                args.push("--allow-host".to_owned());
                args.push(host.clone());
            }
            for pattern in &policy.allow_patterns {
                args.push("--allow-host-pattern".to_owned());
                args.push(pattern.clone());
            }
            for cidr in &policy.allow_private {
                args.push("--allow-private".to_owned());
                args.push(cidr.clone());
                args.push("--allow-cidr".to_owned());
                args.push(cidr.clone());
            }
            for cidr in TAILSCALE_DENY_CIDRS {
                if !policy.allow_private.iter().any(|c| c == cidr)
                    && !policy.deny_cidrs.iter().any(|c| c == cidr)
                    && !gw_ip.is_some_and(|ip| ip_in_tailscale_cidr(ip, cidr))
                {
                    args.push("--deny-cidr".to_owned());
                    args.push(cidr.to_owned());
                }
            }
            for cidr in &policy.deny_cidrs {
                args.push("--deny-cidr".to_owned());
                args.push(cidr.clone());
            }
            if let Some(host) = gw_host {
                match host.parse::<IpAddr>() {
                    Ok(ip) => {
                        let cidr = format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 });
                        if !policy.allow_private.iter().any(|c| c == &cidr) {
                            args.push("--allow-private".to_owned());
                            args.push(cidr.clone());
                            args.push("--allow-cidr".to_owned());
                            args.push(cidr);
                        }
                    }
                    Err(_)
                        if !policy
                            .allow_hosts
                            .iter()
                            .any(|h| h.eq_ignore_ascii_case(host)) =>
                    {
                        args.push("--allow-host".to_owned());
                        args.push(host.to_owned());
                    }
                    Err(_) => {}
                }
            }
            args
        }
        _ => {
            let Some(host) = gw_host else {
                return Vec::new();
            };
            let mut args = vec!["--block-private".to_owned()];
            match host.parse::<IpAddr>() {
                Ok(ip) => {
                    let cidr = format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 });
                    args.push("--allow-private".to_owned());
                    args.push(cidr.clone());
                    args.push("--allow-cidr".to_owned());
                    args.push(cidr);
                }
                Err(_) => {
                    args.push("--allow-host".to_owned());
                    args.push(host.to_owned());
                }
            }
            args
        }
    }
}

fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn object<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(Object(std::marker::PhantomData))
        .map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub project: String,
    pub compartment: String,
    pub build: bool,
}

fn valid_scope(project: &str, compartment: &str) -> bool {
    [project, compartment]
        .iter()
        .all(|s| !s.trim().is_empty() && s.len() <= 256)
}

fn valid_git_field(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= 256
        && !value.bytes().any(|b| matches!(b, b'<' | b'>' | b'\r' | b'\n' | 0))
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GitIdentity {
    pub name: String,
    pub email: String,
}

impl GitIdentity {
    fn validate(&self) -> bool {
        valid_git_field(&self.name) && valid_git_field(&self.email)
    }
}

fn valid_stand_in_token(value: &str) -> bool {
    value.starts_with("ap_si_")
        && value.len() > "ap_si_".len()
        && value.len() <= 256
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GitConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<GitIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committer: Option<GitIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub co_author: Option<GitIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stand_in_token: Option<String>,
}

impl GitConfig {
    fn validate(&self) -> bool {
        if self.author.is_none() && self.co_author.is_none() && self.stand_in_token.is_none() {
            return false;
        }
        if self.committer.is_some() && self.author.is_none() {
            return false;
        }
        self.author.as_ref().is_none_or(GitIdentity::validate)
            && self.committer.as_ref().is_none_or(GitIdentity::validate)
            && self.co_author.as_ref().is_none_or(GitIdentity::validate)
            && self
                .stand_in_token
                .as_deref()
                .is_none_or(valid_stand_in_token)
    }
}

fn valid_artifact_glob(pattern: &str) -> bool {
    let trimmed = pattern.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 256
        && !trimmed.starts_with('/')
        && !trimmed.starts_with('\\')
        && !trimmed.contains('\0')
        && !trimmed.split(['/', '\\']).any(|seg| seg == "..")
}

fn valid_scratch_git_url(url: &str) -> bool {
    !url.is_empty()
        && url.len() <= 1024
        && (url.starts_with("http://") || url.starts_with("https://"))
        && !url
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
}

pub const MAX_SCRIPT_BYTES: usize = 65_536;

fn valid_script_body(script: &str) -> bool {
    !script.trim().is_empty() && script.len() <= MAX_SCRIPT_BYTES && !script.contains('\0')
}

fn valid_git_ref(git_ref: &str) -> bool {
    !git_ref.is_empty()
        && git_ref.len() <= 256
        && !git_ref.contains("..")
        && !git_ref.starts_with('/')
        && !git_ref
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Workspace {
    pub id: String,
    pub session_id: String,
    pub project: String,
    pub compartment: String,
    pub token_sha256: String,
    pub resume_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<GitConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_git_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
}

impl Workspace {
    fn validate(&self, placement: &str) -> bool {
        valid_id(&self.id)
            && valid_id(&self.session_id)
            && valid_scope(&self.project, &self.compartment)
            && self.token_sha256.len() == 64
            && self
                .token_sha256
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && self.git.as_ref().is_none_or(GitConfig::validate)
            && self.artifacts.iter().all(|p| valid_artifact_glob(p))
            && self
                .scratch_git_url
                .as_deref()
                .is_none_or(valid_scratch_git_url)
            && self.git_ref.as_deref().is_none_or(valid_git_ref)
            && match &self.resume_from {
                Some(previous) => {
                    valid_id(previous) && previous != placement && self.id != placement
                }
                None => self.id == placement,
            }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleGrant {
    aud: String,
    sub: String,
    iat: u64,
    exp: u64,
}

impl LifecycleGrant {
    pub async fn verify(
        token: &str,
        key: &VerifyingKey,
        host: &str,
        id: &str,
        typ: &str,
    ) -> Result<()> {
        let grant: Self = signed(token, key, typ)?;
        ensure!(
            grant.aud == host && grant.sub == id && valid_id(id),
            "invalid lifecycle grant"
        );
        wait_for_issue(grant.iat).await?;
        let time = now()?;
        ensure!(
            grant.iat <= time && time < grant.exp && grant.exp - grant.iat <= 60,
            "invalid lifecycle grant"
        );
        Ok(())
    }
}

pub fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn github_name(name: &str, max: usize) -> bool {
    !name.is_empty()
        && name.len() <= max
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
}

pub fn signed<T: DeserializeOwned>(token: &str, key: &VerifyingKey, typ: &str) -> Result<T> {
    let (message, signature) = token
        .rsplit_once('.')
        .ok_or_else(|| anyhow::anyhow!("missing signature"))?;
    let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(signature)?)?;
    key.verify_strict(message.as_bytes(), &signature)?;
    let (head, body) = message
        .split_once('.')
        .ok_or_else(|| anyhow::anyhow!("missing payload"))?;
    let header: Header = decode_object(head)?;
    ensure!(header.alg == "EdDSA" && header.typ == typ, "invalid header");
    decode_object(body)
}

fn decode_object<T: DeserializeOwned>(segment: &str) -> Result<T> {
    let bytes = URL_SAFE_NO_PAD.decode(segment)?;
    ensure!(
        bytes.trim_ascii_start().starts_with(b"{"),
        "expected a signed JSON object"
    );
    Ok(serde_json::from_slice(&bytes)?)
}

impl Lease {
    pub async fn verify(token: &str, key: &VerifyingKey, host: &str) -> Result<Self> {
        let lease: Self = signed(token, key, "JWT")?;
        ensure!(lease.aud == host && !host.is_empty(), "wrong host");
        ensure!(
            valid_id(&lease.sub) && valid_id(&lease.jti),
            "invalid identifiers"
        );
        ensure!(
            lease.exp > lease.iat && lease.exp - lease.iat <= 3600,
            "invalid lifetime"
        );
        ensure!(
            (1..=64).contains(&lease.cpus) && (256..=131_072).contains(&lease.memory_mib),
            "invalid resources"
        );
        let valid_repo = if let Some((owner, repo)) = lease.repository.split_once('/') {
            github_name(owner, 39) && github_name(repo, 100)
        } else {
            lease.workspace.as_ref().is_some_and(|space| {
                lease.repository == space.project && github_name(&lease.repository, 128)
            })
        };
        ensure!(valid_repo, "invalid repository");
        ensure!(
            lease
                .snapshot
                .as_ref()
                .is_none_or(|s| valid_scope(&s.project, &s.compartment))
                && match (
                    &lease.command,
                    &lease.workspace,
                    lease.snapshot.as_ref().map(|s| s.build)
                ) {
                    (Some(command), None, None | Some(false)) =>
                        !command.trim().is_empty()
                            && !command.contains('\0')
                            && command.len() <= 32768,
                    (None, Some(space), None) => space.validate(&lease.sub),
                    (None, None, Some(true)) => true,
                    _ => false,
                },
            "expected one command, workspace or snapshot build"
        );
        ensure!(
            lease.artifacts.iter().all(|p| valid_artifact_glob(p)),
            "invalid artifacts"
        );
        ensure!(
            lease
                .scratch_git_url
                .as_deref()
                .is_none_or(valid_scratch_git_url),
            "invalid scratch git url"
        );
        ensure!(
            lease.git_ref.as_deref().is_none_or(valid_git_ref),
            "invalid git ref"
        );
        ensure!(
            lease
                .network
                .as_ref()
                .is_none_or(SandboxNetworkPolicy::validate),
            "invalid network policy"
        );
        ensure!(
            lease.setup_script.as_deref().is_none_or(valid_script_body),
            "invalid setup script"
        );
        ensure!(
            lease.resume_script.as_deref().is_none_or(valid_script_body),
            "invalid resume script"
        );
        ensure!(
            lease.git.as_ref().is_none_or(GitConfig::validate),
            "invalid git config"
        );
        wait_for_issue(lease.iat).await?;
        Ok(lease)
    }

    pub fn git_stand_in_token(&self) -> Option<&str> {
        self.git
            .as_ref()
            .and_then(|g| g.stand_in_token.as_deref())
            .or_else(|| {
                self.workspace
                    .as_ref()
                    .and_then(|w| w.git.as_ref())
                    .and_then(|g| g.stand_in_token.as_deref())
            })
    }

    /// Returns true when a non-workspace lease uses features unsupported by
    /// the lightweight `machine::run` path (catalog setup/resume scripts,
    /// `skip_setup`, or GitHub stand-in TLS proxy) and must execute via
    /// `workspace::standalone`.
    pub fn requires_standalone(&self) -> bool {
        self.command.is_none()
            || self.setup_script.is_some()
            || self.resume_script.is_some()
            || self.skip_setup.unwrap_or(false)
            || self.git_stand_in_token().is_some()
    }

    pub fn git_stand_in_env(&self, egress_gateway_url: Option<&str>) -> Vec<(String, String)> {
        let (Some(gateway_url), Some(token)) = (egress_gateway_url, self.git_stand_in_token())
        else {
            return Vec::new();
        };
        let api_base = format!("{}/api/v3", gateway_url.trim_end_matches('/'));
        let mut env = vec![
            ("GH_TOKEN".to_owned(), token.to_owned()),
            ("GITHUB_TOKEN".to_owned(), token.to_owned()),
            ("GH_ENTERPRISE_TOKEN".to_owned(), token.to_owned()),
            ("GITHUB_API_URL".to_owned(), api_base),
        ];
        if self.repository.contains('/') {
            env.push(("GH_REPO".to_owned(), self.repository.clone()));
        }
        env
    }

    pub fn effective_scratch_git(&self) -> Option<(&str, &str)> {
        let url = self
            .workspace
            .as_ref()
            .and_then(|w| w.scratch_git_url.as_deref())
            .or(self.scratch_git_url.as_deref())?;
        let git_ref = self
            .workspace
            .as_ref()
            .and_then(|w| w.git_ref.as_deref())
            .or(self.git_ref.as_deref())?;
        Some((url, git_ref))
    }

    pub fn git_clone_urls(&self, egress_gateway_url: Option<&str>) -> Result<GitCloneUrls> {
        let github_url = format!("https://github.com/{}.git", self.repository);
        let auth_base = match (egress_gateway_url, self.git_stand_in_token()) {
            (Some(gateway_url), Some(token)) => Some(egress_auth_base(gateway_url, token)?),
            _ => None,
        };
        let clone_url = match &auth_base {
            Some(base) => format!("{base}/{}.git", self.repository),
            None => github_url.clone(),
        };
        Ok(GitCloneUrls {
            clone_url,
            github_url,
            auth_base,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitCloneUrls {
    pub clone_url: String,
    pub github_url: String,
    pub auth_base: Option<String>,
}

pub fn egress_auth_base(gateway_url: &str, token: &str) -> Result<String> {
    let trimmed = gateway_url.trim_end_matches('/');
    let (scheme, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
        ("https://", rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        ("http://", rest)
    } else {
        anyhow::bail!("invalid egress_gateway_url scheme");
    };
    Ok(format!("{scheme}x-access-token:{token}@{rest}"))
}

pub async fn wait_for_issue(iat: u64) -> Result<()> {
    let issued_at = Duration::from_secs(iat);
    let wait = issued_at.saturating_sub(SystemTime::now().duration_since(UNIX_EPOCH)?);
    ensure!(wait <= Duration::from_secs(2), "lease issued in the future");
    if !wait.is_zero() {
        tokio::time::sleep(wait).await;
        ensure!(iat <= now()?, "lease not yet valid");
    }
    Ok(())
}
