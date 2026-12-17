use crate::client::validate_preview_origin;
use anyhow::{Context, Result, ensure};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::{
    RootCertStore,
    crypto::aws_lc_rs::sign::any_supported_type,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject},
    sign::CertifiedKey,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{FileTypeExt, OpenOptionsExt},
    path::Path,
};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

pub const BROWSER_SOCKET: &str = "browser.sock";
pub const PREVIEW_SOCKET: &str = "runtime/preview.sock";
const MANIFEST: &str = "preview.json";
const RUNTIME_DIR: &str = "runtime/preview";
const SERVER_NAME: &str = "preview.internal";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Preview {
    origin: String,
    pub port: u16,
}

impl Preview {
    pub fn load(dir: &Path) -> Result<Option<Self>> {
        let path = dir.join(MANIFEST);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("opening preview.json"),
        };
        ensure!(
            meta.is_file() && meta.len() <= 4096,
            "invalid preview.json file"
        );
        let bytes = fs::read(path)?;
        ensure!(
            bytes.trim_ascii_start().starts_with(b"{"),
            "preview.json must be a JSON object"
        );
        let preview: Self = serde_json::from_slice(&bytes).context("invalid preview.json")?;
        let url = validate_preview_origin(&preview.origin)?;
        ensure!(
            preview.port >= 1024,
            "preview.json port must be between 1024 and 65535"
        );
        ensure!(
            url.scheme() != "http" || url.port() == Some(preview.port),
            "preview.json port must match the localhost origin port"
        );
        Ok(Some(preview))
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn configure(&self, dir: &Path, host_id: Uuid, token: &str) -> Result<()> {
        let config = dir.join("preview/config");
        fs::create_dir_all(&config)?;
        fs::copy(dir.join("runtime/broker.pem"), config.join("broker.pem"))?;
        fs::copy(
            dir.join("broker/config/operator.pem"),
            config.join("operator.pem"),
        )?;
        fs::write(dir.join(MANIFEST), serde_json::to_vec(self)?)?;
        write_private(
            &config.join("settings.json"),
            &serde_json::to_vec(&json!({"origin":self.origin,"host_id":host_id,"token":token}))?,
        )?;

        let now = OffsetDateTime::now_utc();
        let params = |name, sans| -> Result<CertificateParams> {
            let mut params = CertificateParams::new(sans)?;
            params.distinguished_name = DistinguishedName::new();
            params.distinguished_name.push(DnType::CommonName, name);
            params.not_before = now - Duration::days(1);
            params.not_after = now + Duration::days(3650);
            Ok(params)
        };
        let mut ca = params("Agent Plane Preview CA", vec![])?;
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate()?)?;
        let mut server = params(SERVER_NAME, vec![SERVER_NAME.into()])?;
        server.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_key = KeyPair::generate()?;
        let server = server.signed_by(&server_key, &ca)?;
        let mut client = params("Agent Plane Preview Runtime", vec![])?;
        client.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        client.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client_key = KeyPair::generate()?;
        let client = client.signed_by(&client_key, &ca)?.pem();

        fs::write(config.join("server.pem"), server.pem())?;
        write_private(
            &config.join("server.key"),
            server_key.serialize_pem().as_bytes(),
        )?;
        fs::write(config.join("client.pem"), &client)?;
        RuntimePreview {
            ca: ca.pem(),
            client,
            key: client_key.serialize_pem(),
        }
        .install(dir)
    }
}

pub fn pulse_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuntimePreview {
    ca: String,
    client: String,
    key: String,
}

impl RuntimePreview {
    pub fn install(&self, dir: &Path) -> Result<()> {
        let runtime = dir.join(RUNTIME_DIR);
        fs::create_dir(&runtime)?;
        fs::write(runtime.join("ca.pem"), &self.ca)?;
        fs::write(runtime.join("client.pem"), &self.client)?;
        write_private(&runtime.join("client.key"), self.key.as_bytes())
    }

    pub fn load(dir: &Path) -> Result<Option<Self>> {
        let runtime = dir.join(RUNTIME_DIR);
        if !runtime.try_exists()? {
            return Ok(None);
        }
        let preview = Self {
            ca: fs::read_to_string(runtime.join("ca.pem"))?,
            client: fs::read_to_string(runtime.join("client.pem"))?,
            key: fs::read_to_string(runtime.join("client.key"))?,
        };
        preview.validate()?;
        Ok(Some(preview))
    }

    pub fn validate(&self) -> Result<()> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(self.ca.as_bytes())?)?;
        let cert = CertificateDer::from_pem_slice(self.client.as_bytes())?;
        let key = PrivatePkcs8KeyDer::from_pem_slice(self.key.as_bytes())?;
        CertifiedKey::new(vec![cert], any_supported_type(&key.into())?).keys_match()?;
        Ok(())
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    Ok(())
}

pub fn require_socket(path: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(path)?.file_type().is_socket(),
        "expected preview Unix socket at {}",
        path.display()
    );
    Ok(())
}
