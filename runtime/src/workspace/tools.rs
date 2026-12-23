use super::guest::Guest;
use super::placement::tool_socket;
use super::{GUEST_BIN, REPO, Tool};
use crate::{
    engine, internal,
    lease::valid_id,
    machine::Output,
    reservations::{Claim, ending},
};
use axum::{
    Json,
    body::Bytes,
    extract::{Path as RoutePath, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    response::Response,
};
use sha2::{Digest, Sha256};
use std::{path::Path, sync::Arc, time::SystemTime};
use subtle::ConstantTimeEq;

async fn execute_tool(guest: &Arc<Guest>, request: Tool) -> Result<Json<Output>, StatusCode> {
    let _lock = guest.busy.try_read().map_err(|_| StatusCode::CONFLICT)?;
    if SystemTime::now() >= guest.lease_deadline().map_err(internal)?
        || guest.job.join("suspend").try_exists().map_err(internal)?
    {
        return Err(StatusCode::GONE);
    }
    if matches!(
        request,
        Tool::Read { .. } | Tool::Write { .. } | Tool::Edit { .. }
    ) && let Ok(output) = guest.run_file_tool(&request).await
    {
        return Ok(Json(output));
    }
    let data = serde_json::to_vec(&request).map_err(internal)?;
    let output = guest
        .exec_with_timeout(
            REPO,
            &[GUEST_BIN, "sandbox-tool"],
            data,
            engine::TOOL_EXEC_TIMEOUT_SECS,
        )
        .await
        .map_err(internal)?;
    Ok(Json(output))
}

pub(super) async fn tool(
    State(guest): State<Arc<Guest>>,
    headers: HeaderMap,
    Json(request): Json<Tool>,
) -> Result<Json<Output>, StatusCode> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let token = values
        .next()
        .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let hash = format!("{:x}", Sha256::digest(token));
    let expected = guest.token.as_ref().ok_or(StatusCode::UNAUTHORIZED)?;
    if values.next().is_some() || !bool::from(hash.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    execute_tool(&guest, request).await
}

pub(super) async fn internal_tool(
    State(guest): State<Arc<Guest>>,
    Json(request): Json<Tool>,
) -> Result<Json<Output>, StatusCode> {
    execute_tool(&guest, request).await
}

pub async fn tools_relay(
    RoutePath(id): RoutePath<String>,
    body: Bytes,
) -> Result<Response, StatusCode> {
    relay_workspace_endpoint(&id, "/v1/internal_tools", body).await
}

async fn relay_workspace_endpoint(
    id: &str,
    path: &str,
    body: Bytes,
) -> Result<Response, StatusCode> {
    if !valid_id(id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let job = Path::new("jobs").join(id);
    if !job.is_dir() {
        return Err(StatusCode::NOT_FOUND);
    }
    let claim = Claim::read(&job).map_err(|_| StatusCode::CONFLICT)?;
    if crate::lease::now().map_err(internal)? >= claim.exp
        || ending(&job).map_err(internal)?
        || job.join("suspend").is_file()
        || !job.join("ready").is_file()
    {
        return Err(StatusCode::CONFLICT);
    }
    let socket = tool_socket(&job).map_err(internal)?;
    crate::harness::relay_send(&socket, path, "internal", body).await
}
