use crate::{
    Launch, Runtime, internal, lease,
    reservations::{Claim, durable, ending, supervisor_live},
};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{fs::File, io::Write, path::PathBuf, sync::Arc};
use tempfile::NamedTempFile;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    aud: String,
    sub: String,
    jti: String,
    iat: u64,
    exp: u64,
    egress_attestation: Option<String>,
}

pub async fn expiry(job: &std::path::Path, mut exp: u64) {
    loop {
        crate::machine::expiry(std::time::UNIX_EPOCH + std::time::Duration::from_secs(exp)).await;
        let Ok(claim) = Claim::read(job) else { return };
        if claim.exp <= exp {
            return;
        }
        exp = claim.exp;
    }
}

pub async fn renew(
    State(runtime): State<Arc<Runtime>>,
    Path((kind, id)): Path<(String, String)>,
    Json(body): Json<Launch>,
) -> Result<Json<Value>, StatusCode> {
    let grant: Grant = lease::signed(&body.lease, &runtime.key, "ap-renew+jwt")
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let (marker, key) = match kind.as_str() {
        "harnesses" => ("harness", "harness_id"),
        "sandboxes" => ("workspace", "sandbox_id"),
        _ => return Err(StatusCode::NOT_FOUND),
    };
    if !lease::valid_id(&id)
        || grant.sub != id
        || grant.aud != runtime.config.host_id
        || grant.exp <= grant.iat
        || grant.exp - grant.iat > 3600
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let job = PathBuf::from("jobs").join(&id);
    let mut reservations = runtime.reservations.lock().map_err(internal)?;
    let mut claim = Claim::read(&job).map_err(|_| StatusCode::NOT_FOUND)?;
    let now = lease::now().map_err(internal)?;
    if claim.jti != grant.jti
        || grant.iat > now
        || now - grant.iat > 60
        || !job.join(marker).is_file()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if claim.boot != runtime.boot
        || now >= claim.exp
        || grant.exp < claim.exp
        || ending(&job).map_err(internal)?
        || job.join("suspend").exists()
        || !job.join("ready").is_file()
        || !job.join("renewable").is_file()
        || !supervisor_live(&job).map_err(internal)?
    {
        return Err(StatusCode::CONFLICT);
    }
    if grant.exp > claim.exp {
        if let Some(attestation) = grant.egress_attestation {
            let mut file = NamedTempFile::new_in(&job).map_err(internal)?;
            file.write_all(attestation.as_bytes()).map_err(internal)?;
            durable(file.as_file()).map_err(internal)?;
            file.persist(job.join("egress-attestation"))
                .map_err(internal)?;
        }
        claim.exp = grant.exp;
        let file = NamedTempFile::new_in(&job).map_err(internal)?;
        serde_json::to_writer(file.as_file(), &claim).map_err(internal)?;
        durable(file.as_file()).map_err(internal)?;
        file.persist(job.join("claim")).map_err(internal)?;
        durable(&File::open(&job).map_err(internal)?).map_err(internal)?;
        reservations.extend(&grant.jti, grant.exp);
    }
    Ok(Json(
        json!({(key):id,"status":"running","expires_at":claim.exp}),
    ))
}
