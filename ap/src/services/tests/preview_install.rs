use super::*;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, pem::PemObject},
    server::WebPkiClientVerifier,
    version::TLS13,
};
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::{UnixListener, UnixStream},
    sync::Arc,
};

const LOCAL: &str = r#"{"origin":"http://localhost:19451","port":19451}"#;
const EXTERNAL: &str = r#"{"origin":"https://preview.example.com","port":19452}"#;

fn set_preview_port(bundle: &Path, port: u16) {
    put(
        bundle,
        "preview.json",
        &json!({"origin":format!("http://localhost:{port}"),"port":port}).to_string(),
    );
}

fn available_port() -> u16 {
    preview_ingress::bind(0)
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn preview_bundle_requires_an_exact_manifest_and_regular_image() {
    let temp = lab();
    let bundle = temp.path().join("bundle");
    let root = temp.path().join("cluster");
    fs::create_dir(&root).unwrap();
    controls(&bundle);
    runtime(&bundle);
    for invalid in [
        r#"["http://localhost:19451",19451]"#,
        r#"{"origin":"http://localhost:19451"}"#,
        r#"{"origin":"http://localhost:19451","port":19451,"extra":false}"#,
        r#"{"origin":"http://localhost:19451","port":19451,"port":19451}"#,
        r#"{"origin":"http://localhost:19451","port":19452}"#,
        r#"{"origin":"http://127.0.0.1:19451","port":19451}"#,
        r#"{"origin":"http://localhost","port":19451}"#,
        r#"{"origin":"https://preview.example.com/","port":19451}"#,
        r#"{"origin":"https://operator@preview.example.com","port":19451}"#,
        r#"{"origin":"https://preview.localhost","port":19451}"#,
        r#"{"origin":"http://preview.example.com:19451","port":19451}"#,
        r#"{"origin":"https://preview.example.com","port":0}"#,
        r#"{"origin":"https://preview.example.com","port":443}"#,
        r#"{"origin":"https://preview.example.com","port":65536}"#,
    ] {
        put(&bundle, "preview.json", invalid);
        assert!(
            Services::install_control(&root, &bundle, REPO, worker_target(), &[], None).is_err(),
            "{invalid}"
        );
        assert!(!root.join("services").exists());
    }
    fs::remove_file(bundle.join("preview.json")).unwrap();
    put(&bundle, "manifest.json", LOCAL);
    symlink("manifest.json", bundle.join("preview.json")).unwrap();
    assert!(Services::install_control(&root, &bundle, REPO, worker_target(), &[], None).is_err());
    fs::remove_file(bundle.join("preview.json")).unwrap();
    set_preview_port(&bundle, available_port());
    for invalid in [None, Some(""), Some("symlink")] {
        match invalid {
            Some("symlink") => symlink("broker.tar", bundle.join("preview.tar")).unwrap(),
            Some(content) => put(&bundle, "preview.tar", content),
            None => (),
        }
        let error = Services::install_control(&root, &bundle, REPO, worker_target(), &[], None)
            .err()
            .unwrap();
        assert!(error.to_string().contains("bundle file preview.tar"));
        assert!(!root.join("services").exists());
        if invalid.is_some() {
            fs::remove_file(bundle.join("preview.tar")).unwrap();
        }
    }
}

#[test]
fn preview_is_an_isolated_optional_service_and_upgrade_preserves_identities() {
    let temp = lab();
    let bundle = temp.path().join("bundle");
    let replacement = temp.path().join("replacement");
    controls(&bundle);
    runtime(&bundle);
    put(&bundle, "preview.tar", "preview image");
    put(&replacement, "preview.tar", "replacement image");
    put(&replacement, "preview.json", EXTERNAL);
    let port = available_port();
    for enabled in [false, true] {
        let home = tempfile::tempdir_in(temp.path()).unwrap();
        let root = home.path().join("cluster");
        fs::create_dir(&root).unwrap();
        if enabled {
            set_preview_port(&bundle, port);
        }
        Services::install_control(&root, &bundle, REPO, worker_target(), &[], None).unwrap();
        let services = Services::load(&root).unwrap().unwrap();
        let dir = &services.dir;
        let broker = settings(dir, "broker");
        let client: Value =
            serde_json::from_slice(&fs::read(dir.join("client.json")).unwrap()).unwrap();
        if !enabled {
            assert_eq!(services.roles(), ROLES);
            assert!(services.upgrade(None, "preview", &replacement).is_err());
            assert!(broker.get("BROKER_PREVIEW_TOKEN").is_none());
            assert!(client.get("preview_origin").is_none());
            for name in [
                "preview.tar",
                "preview",
                "runtime/preview",
                preview_ingress::EXECUTABLE,
            ] {
                assert!(!dir.join(name).exists());
            }
            continue;
        }
        assert_eq!(
            services.roles(),
            [
                "runtime",
                "provisioner",
                "broker",
                "preview",
                "preview-ingress",
                "dispatcher"
            ]
        );
        assert_eq!(client["preview_origin"], format!("http://localhost:{port}"));
        for role in services.roles() {
            services.write_job(role, Uuid::nil()).unwrap();
        }
        let reloaded = Services::load(&root).unwrap().unwrap();
        assert_eq!(reloaded.preview.unwrap().origin(), client["preview_origin"]);
        let preview = settings(dir, "preview");
        let pulse = preview["token"].as_str().unwrap();
        assert_eq!(pulse.len(), 64);
        assert!(
            pulse
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        assert_eq!(broker["BROKER_PREVIEW_TOKEN"], pulse);
        assert_ne!(broker["BROKER_DISPATCHER_TOKEN"], pulse);
        assert_ne!(broker["BROKER_PROVISIONER_TOKEN"], pulse);
        assert_ne!(
            fs::read_to_string(dir.join("operator.token")).unwrap(),
            pulse
        );
        assert_ne!(
            fs::read_to_string(dir.join("runtime/provisioner.token")).unwrap(),
            pulse
        );
        assert!(!settings(dir, "dispatcher").to_string().contains(pulse));
        assert!(!settings(dir, "provisioner").to_string().contains(pulse));
        assert!(!client.to_string().contains(pulse));
        assert_eq!(
            preview,
            json!({"origin":client["preview_origin"],"host_id":broker["BROKER_RUNTIME_ID"],"token":pulse})
        );

        let config = job_config(&services, "preview");
        assert_eq!(
            config["command"],
            root.join("runtime/smolvm").to_str().unwrap()
        );
        assert_eq!(
            flag_values(&config, "--volume"),
            [format!(
                "{}/preview/config:/config:ro:uid=1000,gid=0",
                dir.display()
            )]
        );
        assert_eq!(
            flag_values(&config, "--mount-socket"),
            [format!("{}/broker.sock:/tmp/broker.sock", dir.display())]
        );
        assert_eq!(
            flag_values(&config, "--expose-socket"),
            [
                format!("/tmp/preview.sock:{}/{PREVIEW_SOCKET}", dir.display()),
                format!("/tmp/browser.sock:{}/{BROWSER_SOCKET}", dir.display())
            ]
        );
        assert_eq!(flag_values(&config, "--user"), ["1000:0"]);
        let args = config["args"].as_array().unwrap();
        assert_eq!(&args[args.len() - 2..], &["--", "/gateway"]);
        assert!(args.contains(&json!("--no-workspace")));
        for forbidden in [
            "--net",
            "--allow-host",
            "--network",
            "--publish",
            "--auto-ports",
        ] {
            assert!(!args.contains(&json!(forbidden)));
        }
        let ingress = job_config(&services, "preview-ingress");
        assert_eq!(
            ingress,
            json!({"command":dir.join(preview_ingress::EXECUTABLE),"args":["preview-ingress",port.to_string()]})
        );
        assert_eq!(mode(&dir.join(preview_ingress::EXECUTABLE)), 0o700);
        assert_eq!(mode(&dir.join("preview.tar")), 0o600);
        for secret in [
            "preview/config/settings.json",
            "preview/config/server.key",
            "runtime/preview/client.key",
        ] {
            assert_eq!(mode(&dir.join(secret)), 0o600);
        }
        assert_eq!(
            fs::read(dir.join("preview/config/broker.pem")).unwrap(),
            fs::read(dir.join("runtime/broker.pem")).unwrap()
        );
        assert_eq!(
            fs::read(dir.join("preview/config/operator.pem")).unwrap(),
            fs::read(dir.join("broker/config/operator.pem")).unwrap()
        );
        assert_eq!(
            fs::read(dir.join("preview/config/client.pem")).unwrap(),
            fs::read(dir.join("runtime/preview/client.pem")).unwrap()
        );
        let files = |path| {
            let mut names: Vec<_> = fs::read_dir(dir.join(path))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        assert_eq!(
            files("runtime/preview"),
            ["ca.pem", "client.key", "client.pem"]
        );
        assert_eq!(
            files("preview/config"),
            [
                "broker.pem",
                "client.pem",
                "operator.pem",
                "server.key",
                "server.pem",
                "settings.json"
            ]
        );
        let trust = fs::read(dir.join("runtime/preview/ca.pem")).unwrap();
        let server_key = fs::read(dir.join("preview/config/server.key")).unwrap();
        assert_ne!(
            server_key,
            fs::read(dir.join("runtime/preview/client.key")).unwrap()
        );
        assert!(services.upgrade(None, "preview-ingress", &replacement).is_err());
        services.upgrade(None, "preview", &replacement).unwrap();
        let reloaded = Services::load(&root).unwrap().unwrap();
        assert_eq!(
            fs::read(dir.join("preview.tar")).unwrap(),
            b"replacement image"
        );
        assert_eq!(fs::read(dir.join("runtime/preview/ca.pem")).unwrap(), trust);
        assert_eq!(
            fs::read(dir.join("preview/config/server.key")).unwrap(),
            server_key
        );
        assert_eq!(settings(dir, "preview"), preview);
        assert_eq!(settings(dir, "broker"), broker);
        assert_eq!(job_config(&reloaded, "preview"), config);
        assert_eq!(job_config(&reloaded, "preview-ingress"), ingress);
    }
}

#[test]
fn remote_preview_enrolls_only_runtime_identity_and_keeps_inference_forwarding() {
    let temp = lab();
    let bundle = temp.path().join("bundle");
    let root = temp.path().join("cluster");
    inference_bundle(&bundle);
    let port = available_port();
    put(
        &bundle,
        "preview.json",
        &json!({"origin":"https://preview.example.com","port":port}).to_string(),
    );
    put(&bundle, "preview.tar", "preview image");
    fs::create_dir(&root).unwrap();
    let services =
        Services::install_control(&root, &bundle, REPO, worker_target(), &[], None).unwrap();
    assert_eq!(
        services.roles(),
        [
            "runtime",
            "provisioner",
            "broker",
            "model",
            "preview",
            "preview-ingress",
            "dispatcher"
        ]
    );
    let dir = &services.dir;
    let config = job_config(&services, "runtime");
    assert_eq!(
        flag_values(&config, "-R"),
        [GATEWAY_SOCKET, PREVIEW_SOCKET, "dispatcher.sock"].map(|socket| {
            format!(
                "/home/worker/plane/cluster/services/{socket}:{}/{socket}",
                dir.display()
            )
        })
    );
    assert_eq!(
        flag_values(&config, "-L"),
        [format!(
            "{}/runtime/runtime.sock:/home/worker/plane/cluster/services/runtime/runtime.sock",
            dir.display()
        )]
    );
    let args = config["args"].as_array().unwrap();
    for flag in [
        "-oExitOnForwardFailure=yes",
        "-oStrictHostKeyChecking=yes",
        "-oUserKnownHostsFile=/hosts",
    ] {
        assert!(args.contains(&json!(flag)));
    }
    let gateway = job_config(&services, "preview");
    assert_eq!(
        flag_values(&gateway, "--expose-socket")[0],
        format!("/tmp/preview.sock:{}/{PREVIEW_SOCKET}", dir.display())
    );
    assert_eq!(
        job_config(&services, "preview-ingress")["args"][1],
        port.to_string()
    );
    let enrollment = Enrollment::load(dir, BROKER_HOST_KEY).unwrap();
    let mut wire = serde_json::to_value(&enrollment).unwrap();
    let preview = wire["preview"].as_object().unwrap();
    assert_eq!(
        preview.keys().cloned().collect::<Vec<_>>(),
        ["ca", "client", "key"]
    );
    let encoded = serde_json::to_vec(&wire).unwrap();
    let serialized = serde_json::to_string(&wire).unwrap();
    for path in [
        "preview/config/server.key",
        "operator-private.pem",
        "broker/config/signing.pem",
        "operator.token",
        GATEWAY_TOKEN,
    ] {
        let secret = fs::read_to_string(dir.join(path)).unwrap();
        let escaped = serde_json::to_string(&secret).unwrap();
        assert!(!serialized.contains(escaped.trim_matches('"')));
    }
    assert!(!serialized.contains(settings(dir, "preview")["token"].as_str().unwrap()));
    assert!(!serialized.contains("preview.example.com"));
    let worker_root = temp.path().join("worker");
    fs::create_dir(&worker_root).unwrap();
    let worker =
        Services::worker(&worker_root, &bundle, Enrollment::decode(&encoded).unwrap()).unwrap();
    worker.verify_worker(&enrollment).unwrap();
    assert_eq!(worker.roles(), ["runtime"]);
    for file in ["ca.pem", "client.pem", "client.key"] {
        assert_eq!(
            fs::read(worker.dir.join("runtime/preview").join(file)).unwrap(),
            fs::read(dir.join("runtime/preview").join(file)).unwrap()
        );
    }
    assert_eq!(mode(&worker.dir.join("runtime/preview/client.key")), 0o600);
    for file in [
        "preview.tar",
        "preview.json",
        "preview/config",
        preview_ingress::EXECUTABLE,
        "operator-private.pem",
    ] {
        assert!(!worker.dir.join(file).exists());
    }
    wire["preview"]["key"] =
        json!(fs::read_to_string(dir.join("preview/config/server.key")).unwrap());
    assert!(Enrollment::decode(&serde_json::to_vec(&wire).unwrap()).is_err());
    wire.as_object_mut().unwrap().remove("preview");
    let legacy = Enrollment::decode(&serde_json::to_vec(&wire).unwrap()).unwrap();
    assert!(worker.verify_worker(&legacy).is_err());
}

#[test]
fn preview_ingress_rejects_an_occupied_port_and_a_matching_404_without_ownership() {
    let temp = lab();
    let bundle = temp.path().join("bundle");
    let root = temp.path().join("cluster");
    fs::create_dir(&root).unwrap();
    controls(&bundle);
    runtime(&bundle);
    let occupied = preview_ingress::bind(0).unwrap();
    let port = occupied.local_addr().unwrap().port();
    set_preview_port(&bundle, port);
    put(&bundle, "preview.tar", "preview image");
    let error = Services::install_control(&root, &bundle, REPO, worker_target(), &[], None)
        .err()
        .unwrap();
    assert!(error.to_string().contains("binding preview ingress"));
    assert!(!root.join("services").exists());
    drop(occupied);

    let services =
        Services::install_control(&root, &bundle, REPO, worker_target(), &[], None).unwrap();
    let impostor = bind_after_release(port);
    let server = thread::spawn(move || {
        let mut stream = accept_ingress_probe(&impostor);
        write_ingress_404(&mut stream);
        impostor
    });
    let reply = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap()
        .get(format!("http://127.0.0.1:{port}/"))
        .header("Host", "ap-preview-health.invalid")
        .send()
        .unwrap();
    assert_eq!(reply.status(), 404);
    assert_eq!(reply.text().unwrap(), "Preview unavailable\n");
    let _impostor = server.join().unwrap();
    let error = services
        .check("preview-ingress", Duration::ZERO)
        .unwrap_err();
    assert!(format!("{error:#}").contains("opening preview ingress listener ownership file"));
}

#[test]
fn preview_ingress_requires_the_same_ownership_lock_after_the_404() {
    let temp = lab();
    let bundle = temp.path().join("bundle");
    let root = temp.path().join("cluster");
    fs::create_dir(&root).unwrap();
    controls(&bundle);
    runtime(&bundle);
    let port = available_port();
    set_preview_port(&bundle, port);
    put(&bundle, "preview.tar", "preview image");
    let services =
        Services::install_control(&root, &bundle, REPO, worker_target(), &[], None).unwrap();
    let listener = bind_after_release(port);
    let path = services.dir.join(format!("preview-ingress-{port}.lock"));
    let publish_lock = move || {
        let lock = tempfile::NamedTempFile::new_in(path.parent().unwrap()).unwrap();
        lock.as_file().try_lock().unwrap();
        lock.persist(&path).unwrap()
    };
    let owner = publish_lock();
    let server = thread::spawn(move || {
        let mut first = accept_ingress_probe(&listener);
        write_ingress_404(&mut first);
        let mut second = accept_ingress_probe(&listener);
        drop(owner);
        let replacement = publish_lock();
        write_ingress_404(&mut second);
        replacement
    });
    services.check("preview-ingress", Duration::ZERO).unwrap();
    let result = services.check("preview-ingress", Duration::ZERO);
    let _replacement = server.join().unwrap();
    assert!(format!("{:#}", result.unwrap_err()).contains("ownership lock is not held"));
}

fn accept_ingress_probe(listener: &std::net::TcpListener) -> std::net::TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("accepting preview ingress probe: {error}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let lines: Vec<_> = BufReader::new(&mut stream)
        .lines()
        .map(|line| line.unwrap())
        .take_while(|line| !line.is_empty())
        .collect();
    assert_eq!(lines[0], "GET / HTTP/1.1");
    assert!(
        lines
            .iter()
            .any(|line| line == "host: ap-preview-health.invalid")
    );
    stream
}

fn write_ingress_404(stream: &mut std::net::TcpStream) {
    stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 20\r\nConnection: close\r\n\r\nPreview unavailable\n").unwrap();
}

#[test]
fn preview_ready_requires_both_unix_sockets_and_the_unsigned_unknown_host_response() {
    let temp = lab();
    let bundle = temp.path().join("bundle");
    let root = temp.path().join("cluster");
    fs::create_dir(&root).unwrap();
    controls(&bundle);
    runtime(&bundle);
    set_preview_port(&bundle, available_port());
    put(&bundle, "preview.tar", "preview image");
    let services =
        Services::install_control(&root, &bundle, REPO, worker_target(), &[], None).unwrap();
    let browser = services.dir.join(BROWSER_SOCKET);
    let listener = UnixListener::bind(&browser).unwrap();
    let runtime = services.socket("preview");
    put(runtime.parent().unwrap(), "preview.sock", "not a socket");
    assert!(services.check("preview", Duration::ZERO).is_err());
    fs::remove_file(&runtime).unwrap();
    let _preview = UnixListener::bind(runtime).unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        for (status, body) in [
            (404, "Preview unavailable\n"),
            (401, "Preview unavailable\n"),
            (404, "different handler\n"),
        ] {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(error) => panic!("accepting preview readiness: {error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let lines: Vec<_> = BufReader::new(&mut stream)
                .lines()
                .map(|line| line.unwrap())
                .take_while(|line| !line.is_empty())
                .collect();
            assert_eq!(lines[0], "GET / HTTP/1.1");
            assert!(
                lines
                    .iter()
                    .any(|line| line == "host: ap-preview-health.invalid")
            );
            assert!(!lines.iter().any(|line| line.starts_with("authorization:")));
            write!(
                stream,
                "HTTP/1.1 {status} Status\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    for expected in [true, false, false] {
        assert_eq!(services.check("preview", Duration::ZERO).is_ok(), expected);
    }
    server.join().unwrap();
}

#[test]
fn generated_preview_identity_supports_runtime_tls_and_is_deployment_specific() {
    let temp = lab();
    let bundle = temp.path().join("bundle");
    controls(&bundle);
    runtime(&bundle);
    set_preview_port(&bundle, available_port());
    put(&bundle, "preview.tar", "preview image");
    let deploy = |name| {
        let root = temp.path().join(name).join("cluster");
        fs::create_dir_all(&root).unwrap();
        Services::install_control(&root, &bundle, REPO, worker_target(), &[], None).unwrap()
    };
    let first = deploy("first");
    let second = deploy("second");
    assert_ne!(
        settings(&first.dir, "preview")["token"],
        settings(&second.dir, "preview")["token"]
    );
    let cert = |dir: &Path, name| CertificateDer::from_pem_file(dir.join(name)).unwrap();
    let key = |dir: &Path, name| PrivatePkcs8KeyDer::from_pem_file(dir.join(name)).unwrap();
    let roots = |dir: &Path| {
        let mut roots = RootCertStore::empty();
        roots.add(cert(dir, "runtime/preview/ca.pem")).unwrap();
        roots
    };
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots(&first.dir)),
                provider.clone(),
            )
            .build()
            .unwrap(),
        )
        .with_single_cert(
            vec![cert(&first.dir, "preview/config/server.pem")],
            key(&first.dir, "preview/config/server.key").into(),
        )
        .unwrap();
    server.alpn_protocols = vec![b"ap-preview/1".to_vec()];
    let server = Arc::new(server);
    for (trust, name, identity, success) in [
        (&first.dir, "preview.internal", &first.dir, true),
        (&first.dir, "other.internal", &first.dir, false),
        (&second.dir, "preview.internal", &second.dir, false),
        (&first.dir, "preview.internal", &second.dir, false),
    ] {
        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(roots(trust))
            .with_client_auth_cert(
                vec![cert(identity, "runtime/preview/client.pem")],
                key(identity, "runtime/preview/client.key").into(),
            )
            .unwrap();
        client.alpn_protocols = vec![b"ap-preview/1".to_vec()];
        let (left, right) = UnixStream::pair().unwrap();
        for stream in [&left, &right] {
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
        }
        let server = ServerConnection::new(server.clone()).unwrap();
        let pinned = cert(&first.dir, "preview/config/client.pem");
        let serving = thread::spawn(move || -> std::io::Result<()> {
            let mut stream = StreamOwned::new(server, right);
            let mut input = [0u8; 4];
            stream.read_exact(&mut input)?;
            assert_eq!(&input, b"ping");
            assert_eq!(stream.conn.peer_certificates().unwrap(), [pinned]);
            assert_eq!(
                stream.conn.alpn_protocol(),
                Some(b"ap-preview/1".as_slice())
            );
            stream.write_all(b"pong")
        });
        let mut conn = StreamOwned::new(
            ClientConnection::new(Arc::new(client), ServerName::try_from(name).unwrap()).unwrap(),
            left,
        );
        let mut reply = [0u8; 4];
        let result = conn
            .write_all(b"ping")
            .and_then(|()| conn.read_exact(&mut reply));
        drop(conn);
        assert_eq!(serving.join().unwrap().is_ok(), success);
        assert_eq!(result.is_ok(), success);
        if success {
            assert_eq!(&reply, b"pong");
        }
    }
}

fn bind_after_release(port: u16) -> std::net::TcpListener {
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    loop {
        match preview_ingress::bind(port) {
            Ok(listener) => return listener,
            Err(error) if std::time::Instant::now() < deadline => {
                let _ = error;
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("failed to bind released port {port}: {error:#}"),
        }
    }
}
