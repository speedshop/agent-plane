use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
            (1..=4).contains(&lease.cpus) && (256..=4096).contains(&lease.memory_mib),
            "invalid resources"
        );
        let (owner, repo) = lease
            .repository
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("missing owner"))?;
        ensure!(
            github_name(owner, 39) && github_name(repo, 100),
            "invalid repository"
        );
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
        wait_for_issue(lease.iat).await?;
        Ok(lease)
    }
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
