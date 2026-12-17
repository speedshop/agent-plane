use super::{Cluster, read};
use anyhow::{Context, Result, ensure};
use reqwest::Url;
use rustls::{
    RootCertStore,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    sign::CertifiedKey,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Compute {
    address: String,
    namespace: String,
    sandbox_job: String,
    harness_job: String,
    ca_file: PathBuf,
    cert_file: PathBuf,
    key_file: PathBuf,
    token_file: PathBuf,
}

pub struct Dispatch {
    config: Compute,
    files: Vec<Vec<u8>>,
}

impl Compute {
    pub fn host(&self) -> Result<String> {
        let url = Url::parse(&self.address).context("invalid Nomad compute address")?;
        ensure!(
            url.scheme() == "https"
                && url.origin().ascii_serialization() == self.address
                && url.port() != Some(0),
            "Nomad compute requires a canonical HTTPS origin"
        );
        if let Some(domain) = url.domain() {
            ensure!(
                domain != "localhost"
                    && !domain.ends_with(".localhost")
                    && domain.len() <= 253
                    && domain.split('.').all(|label| {
                        (1..=63).contains(&label.len())
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    }),
                "invalid Nomad hostname"
            );
        }
        if let Some(host) = url.host_str()
            && let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>()
        {
            ensure!(
                !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !matches!(ip, std::net::IpAddr::V4(addr) if matches!(addr.octets(), [100,96,0,0..=3])),
                "Nomad must be reachable outside the Broker guest and its smolvm gateway"
            );
            if let std::net::IpAddr::V6(addr) = ip {
                ensure!(
                    addr.to_ipv4().is_none() || u128::from(addr) <= u16::MAX.into(),
                    "use an IPv4 origin instead of embedded IPv4"
                );
            }
        }
        for name in [&self.namespace, &self.sandbox_job, &self.harness_job] {
            ensure!(
                (1..=128).contains(&name.len())
                    && name.as_bytes()[0].is_ascii_alphanumeric()
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
                "invalid Nomad compute namespace or job name"
            );
        }
        ensure!(
            self.namespace != "default" && self.sandbox_job != self.harness_job,
            "use a dedicated Nomad compute namespace and distinct jobs"
        );
        Ok(url.host().context("missing Nomad host")?.to_string())
    }
}

const FILES: [&str; 4] = [
    "nomad-ca.pem",
    "nomad-client.pem",
    "nomad-key.pem",
    "nomad.token",
];

fn material(path: &Path, private: bool) -> Result<Vec<u8>> {
    let bytes = read(path, private)?;
    let blocks = pem::parse_many(&bytes).map_err(|_| anyhow::anyhow!("invalid Nomad PEM"))?;
    ensure!(
        !blocks.is_empty()
            && if private {
                blocks.len() == 1
                    && matches!(
                        blocks[0].tag(),
                        "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY"
                    )
            } else {
                blocks.iter().all(|block| block.tag() == "CERTIFICATE")
            },
        "unexpected Nomad PEM material"
    );
    let clean = blocks
        .iter()
        .map(|block| pem::Pem::new(block.tag(), block.contents()))
        .collect::<Vec<_>>();
    let encoded = pem::encode_many(&clean);
    let compact = |bytes: &[u8]| {
        bytes
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect::<Vec<_>>()
    };
    ensure!(
        compact(&bytes) == compact(encoded.as_bytes())
            && encoded.len() <= if private { 16384 } else { 65536 },
        "invalid Nomad PEM content"
    );
    Ok(encoded.into_bytes())
}

fn certificates(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let mut store = RootCertStore::empty();
    let mut chain = Vec::new();
    for cert in CertificateDer::pem_slice_iter(pem) {
        let cert = cert?;
        store.add(cert.clone())?;
        chain.push(cert);
    }
    ensure!(!chain.is_empty(), "missing Nomad certificate");
    Ok(chain)
}

impl Cluster {
    pub(super) fn dispatch(&self) -> Result<Option<Dispatch>> {
        let target = &self.install.target;
        let Some(compute) = &target.compute else {
            return Ok(None);
        };
        compute.host()?;
        ensure!(
            compute.namespace != target.namespace,
            "compute must not share the control namespace"
        );
        let ca = material(&compute.ca_file, false)?;
        certificates(&ca)?;
        let cert = material(&compute.cert_file, false)?;
        let key = material(&compute.key_file, true)?;
        let dispatch = CertifiedKey::new(
            certificates(&cert)?,
            aws_lc_rs::sign::any_supported_type(&PrivateKeyDer::from_pem_slice(&key)?)?,
        );
        dispatch.keys_match()?;
        let management = aws_lc_rs::sign::any_supported_type(&PrivateKeyDer::from_pem_slice(
            &material(&target.key_file, true)?,
        )?)?;
        let token = Uuid::try_parse_ascii(read(&compute.token_file, true)?.trim_ascii())
            .context("invalid Nomad dispatch token")?;
        ensure!(
            !token.is_nil()
                && token != self.token
                && dispatch.key.public_key()
                    != Some(management.public_key().context("invalid management key")?),
            "use dedicated Nomad dispatch credentials, not management credentials"
        );
        let [ca_file, cert_file, key_file, token_file] =
            FILES.map(|name| Path::new("/config").join(name));
        Ok(Some(Dispatch {
            config: Compute {
                address: compute.address.clone(),
                namespace: compute.namespace.clone(),
                sandbox_job: compute.sandbox_job.clone(),
                harness_job: compute.harness_job.clone(),
                ca_file,
                cert_file,
                key_file,
                token_file,
            },
            files: vec![ca, cert, key, token.to_string().into_bytes()],
        }))
    }
}

impl Dispatch {
    pub fn install(&self, broker: &Path, settings: &mut Value) -> Result<()> {
        for (name, bytes) in FILES.into_iter().zip(&self.files) {
            File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(broker.join(name))?
                .write_all(bytes)?;
        }
        serde_json::to_writer(File::create_new(broker.join("nomad.json"))?, &self.config)?;
        settings["BROKER_NOMAD_FILE"] = json!("/config/nomad.json");
        Ok(())
    }
}

pub fn installed_host(dir: &Path) -> Result<Option<String>> {
    let path = dir.join("broker/config/nomad.json");
    if !path.try_exists()? {
        return Ok(None);
    }
    serde_json::from_slice::<Compute>(&read(&path, false)?)?
        .host()
        .map(Some)
}
