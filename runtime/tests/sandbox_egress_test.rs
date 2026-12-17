#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::dbg_macro)]

use ap_runtime::egress::{SANDBOX_ATTESTATION_HEADER, SandboxEgress};
use http_body_util::{BodyExt, Full};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
    server::conn::http1 as server_http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use std::{
    convert::Infallible,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone)]
struct RecordedRequest {
    path_and_query: String,
    authorization: Option<String>,
    attestation: Option<String>,
}

async fn start_stub_egress_gateway() -> (String, Arc<Mutex<Vec<RecordedRequest>>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = recorded.clone();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let recorded = recorded_clone.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let recorded = recorded.clone();
                    async move {
                        let path_and_query = req
                            .uri()
                            .path_and_query()
                            .map(|pq| pq.as_str().to_owned())
                            .unwrap_or_default();
                        let authorization = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let attestation = req
                            .headers()
                            .get(SANDBOX_ATTESTATION_HEADER)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        recorded.lock().unwrap().push(RecordedRequest {
                            path_and_query,
                            authorization,
                            attestation,
                        });
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"ok")))
                                .unwrap(),
                        )
                    }
                });
                let _ = server_http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    (format!("http://{addr}"), recorded)
}

async fn send_http_get(
    base_url: &str,
    path_and_query: &str,
    auth: &str,
    forged_attestation: Option<&str>,
) -> StatusCode {
    let addr = base_url.strip_prefix("http://").unwrap();
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method("GET")
        .uri(path_and_query)
        .header("host", addr)
        .header("authorization", auth);
    if let Some(forged) = forged_attestation {
        builder = builder.header(SANDBOX_ATTESTATION_HEADER, forged);
    }
    let req = builder.body(Full::new(Bytes::new())).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let _ = resp.into_body().collect().await;
    status
}

#[tokio::test]
async fn sandbox_egress_injects_and_overwrites_attestation_and_releases_lock_on_drop() {
    let (upstream_url, recorded) = start_stub_egress_gateway().await;
    let lock_dir = TempDir::new().unwrap();

    // Two sandboxes in a /32 loopback test pool cannot share the same IP simultaneously:
    // use None (loopback) for two distinct forwarders with distinct attestations.
    let egress_a = SandboxEgress::start(
        lock_dir.path(),
        None,
        "sbx-alpha",
        &upstream_url,
        "attestation-for-alpha",
    )
    .await
    .unwrap();

    let egress_b = SandboxEgress::start(
        lock_dir.path(),
        None,
        "sbx-beta",
        &upstream_url,
        "attestation-for-beta",
    )
    .await
    .unwrap();

    // Sandbox A calls its forwarder, attempting to spoof Sandbox B's attestation header.
    let status_a = send_http_get(
        egress_a.url(),
        "/puma/puma.git/info/refs?service=git-upload-pack",
        "Bearer ap_si_alpha_token",
        Some("forged-attestation-from-guest"),
    )
    .await;
    assert_eq!(status_a, StatusCode::OK);

    // Sandbox B calls its forwarder with Sandbox A's stolen stand-in token.
    let status_b = send_http_get(
        egress_b.url(),
        "/puma/puma.git/info/refs?service=git-upload-pack",
        "Bearer ap_si_alpha_token",
        Some("attestation-for-alpha"),
    )
    .await;
    assert_eq!(status_b, StatusCode::OK);

    let reqs = recorded.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
        reqs[0].path_and_query,
        "/puma/puma.git/info/refs?service=git-upload-pack"
    );
    assert_eq!(reqs[0].authorization.as_deref(), Some("Bearer ap_si_alpha_token"));
    assert_eq!(
        reqs[0].attestation.as_deref(),
        Some("attestation-for-alpha"),
        "forwarder must overwrite guest-supplied attestation with Sandbox A's own attestation"
    );
    assert_eq!(
        reqs[1].attestation.as_deref(),
        Some("attestation-for-beta"),
        "Sandbox B's forwarder must always stamp Sandbox B's attestation even when guest tries to spoof A"
    );

    // Test exclusive CIDR IP locking and release on Drop using 127.0.0.1/32
    let locked_one = SandboxEgress::start(
        lock_dir.path(),
        Some("127.0.0.1/32"),
        "sbx-one",
        &upstream_url,
        "attestation-one",
    )
    .await
    .unwrap();
    assert_eq!(locked_one.ip(), Ipv4Addr::LOCALHOST);

    let err = SandboxEgress::start(
        lock_dir.path(),
        Some("127.0.0.1/32"),
        "sbx-two",
        &upstream_url,
        "attestation-two",
    )
    .await
    .err()
    .expect("second sandbox must not acquire already-locked IP");
    assert!(
        err.to_string().contains("currently in use"),
        "unexpected error: {err}"
    );

    drop(locked_one);

    // Once dropped, the flock is released and a new sandbox can bind the IP immediately.
    let locked_two = SandboxEgress::start(
        lock_dir.path(),
        Some("127.0.0.1/32"),
        "sbx-two",
        &upstream_url,
        "attestation-two",
    )
    .await
    .unwrap();
    assert_eq!(locked_two.ip(), Ipv4Addr::LOCALHOST);
}

#[tokio::test]
async fn sandbox_egress_fails_closed_without_bind_cidr_for_non_loopback_upstream() {
    let lock_dir = TempDir::new().unwrap();
    let err = SandboxEgress::start(
        lock_dir.path(),
        None,
        "sbx-cluster",
        "http://100.69.122.122:8081",
        "attestation-cluster",
    )
    .await
    .err()
    .expect("non-loopback egress_gateway_url without egress_bind_cidr must fail closed");
    assert!(
        err.to_string().contains("egress_bind_cidr"),
        "unexpected error: {err}"
    );
}
