require "tmpdir"
require_relative "../support/placements_test_case"

class NomadDispatchTest < PlacementsTest
  setup do
    @directory = Dir.mktmpdir("broker-nomad")
    ca_key, ca = certificate("test CA", ca: true)
    server_key, server = certificate("nomad", issuer: ca, issuer_key: ca_key, usage: "serverAuth")
    client_key, client = certificate("broker", issuer: ca, issuer_key: ca_key, usage: "clientAuth")
    context = OpenSSL::SSL::SSLContext.new
    @server_tls = context
    context.cert = server
    context.key = server_key
    context.cert_store = OpenSSL::X509::Store.new
    context.cert_store.add_cert(ca)
    context.verify_mode = OpenSSL::SSL::VERIFY_PEER | OpenSSL::SSL::VERIFY_FAIL_IF_NO_PEER_CERT
    @nomad_token = SecureRandom.uuid
    @nomad = LoopbackProvisioner.new(ssl_context: context) do |request|
      if request.method == "GET" && request.path.start_with?("/v1/evaluation/")
        eval_id = request.path.split("/").last.split("?").first
        ["200 OK", JSON.generate(ID: eval_id, Status: "complete")]
      elsif request.method == "GET" && request.path.start_with?("/v1/job/ap-sandbox")
        ["200 OK", JSON.generate(sandbox_job_template)]
      elsif request.method == "POST" && request.path.start_with?("/v1/jobs")
        ["200 OK", JSON.generate(EvalID: SecureRandom.uuid)]
      else
        parent = request.path.split("/").fetch(3)
        ["200 OK", JSON.generate(DispatchedJobID: "#{parent}/dispatch-123-abcd", EvalID: SecureRandom.uuid)]
      end
    end
    @nomad_config = {
      "address" => @nomad.origin, "namespace" => "agent-plane", "sandbox_job" => "ap-sandbox", "harness_job" => "ap-harness",
      "ca_file" => write_file("ca.pem", ca.to_pem), "cert_file" => write_file("client.pem", client.to_pem),
      "key_file" => write_file("client.key", client_key.private_to_pem), "token_file" => write_file("nomad.token", "#{@nomad_token}\n")
    }
    @env.merge!("BROKER_NOMAD_FILE" => write_file("nomad.json", JSON.generate(@nomad_config)),
      "BROKER_HOST_KEY_FILE" => write_file("host.key", SecureRandom.hex(32)),
      "BROKER_PI_MODEL" => "local/model", "BROKER_MAX_MEMORY_MIB" => "2048")
    configure
  end

  teardown do
    @nomad&.stop
    FileUtils.remove_entry(@directory) if @directory
  end

  test "command dispatch is scoped to its reserved ID and subsequent GET and cancel stay on Provisioner" do
    token = launch
    queue_placement("sandbox_id")
    submit(token)
    assert_response :ok
    lease = SandboxLease.sole
    id = lease.sandbox_id
    assert_equal({"sandbox_id" => id, "status" => "starting"}, response.parsed_body)
    assert lease.confirmed_at
    assert_nil lease.signed_lease
    request = @provider.requests.pop(true)
    assert_equal ["POST", "/v1/nomad/sandboxes"], [request.method, request.path]
    assert_equal [id, payload(token).fetch("jti"), 1, 512],
      CompactJws.verify(request.body.fetch("lease"), @runtime_key).values_at("sub", "jti", "cpus", "memory_mib")
    assert_scoped_dispatch("ap-sandbox", id, request)

    submit(token)
    assert_response :ok
    assert @provider.requests.empty?
    queue_placement("sandbox_id")
    get "/v1/sandboxes/#{id}", headers: headers
    assert_response :ok
    assert_equal "starting", response.parsed_body.fetch("status")
    assert_equal ["GET", "/v1/sandboxes/#{id}"], @provider.requests.pop(true).then { |req| [req.method, req.path] }

    claims = payload(token).slice("aud", "project", "compartment", "repository", "policy_revision", "iat")
      .merge("exp" => Time.now.to_i + 30, "sub" => id)
    grant = CompactJws.sign(claims, @operator, type: "ap-cancel+jwt")
    @provider.replies << ->(_) { reply(id, "starting") }
    post "/v1/sandboxes/#{id}/cancel", params: JSON.generate(launch: grant), headers: headers
    assert_error 502, "provisioner_unconfirmed"
    assert_equal "starting", lease.reload.status
    @provider.requests.pop(true)
    @provider.replies << ->(_) { reply(id, "exited") }
    post "/v1/sandboxes/#{id}/cancel", params: JSON.generate(launch: grant), headers: headers
    assert_response :ok
    assert_equal "exited", response.parsed_body.fetch("status")
    cancel = @provider.requests.pop(true)
    assert_equal "/v1/sandboxes/#{id}/cancel", cancel.path
    assert_equal id, CompactJws.verify(cancel.body.fetch("lease"), @runtime_key, type: "ap-cancel+jwt").fetch("sub")
    assert @nomad.requests.empty?
  end

  test "harness uses its own Nomad job and gets pane access only after the ordinary GET reports running" do
    token = harness_launch
    queue_placement("harness_id")
    place_harness(token)
    assert_response :ok
    lease = HarnessLease.sole
    id = lease.harness_id
    request = @provider.requests.pop(true)
    assert_equal ["POST", "/v1/nomad/harnesses"], [request.method, request.path]
    assert_equal [id, 1, 1536], CompactJws.verify(request.body.fetch("lease"), @runtime_key, type: "ap-harness+jwt").values_at("sub", "cpus", "memory_mib")
    assert_scoped_dispatch("ap-harness", id, request)
    assert_equal({"harness_id" => id, "status" => "starting"}, response.parsed_body)
    assert_nil lease.signed_lease

    queue_placement("harness_id")
    get "/v1/harnesses/#{id}", headers: headers
    assert_response :ok
    assert_equal({"harness_id" => id, "status" => "starting"}, response.parsed_body)
    assert_equal "/v1/harnesses/#{id}", @provider.requests.pop(true).path
    @provider.replies << ->(_) { ["200 OK", JSON.generate(harness_id: id, status: "running")] }
    get "/v1/harnesses/#{id}", headers: headers
    assert_response :ok
    assert_equal "running", response.parsed_body.fetch("status")
    assert response.parsed_body.fetch("pane_token").present?
    assert @nomad.requests.empty?
  end

  test "on-demand harness retries ambiguous sandbox dispatch with the same reservation and never sends a tool" do
    token = CompactJws.sign(payload(harness_launch).merge("workspace_seconds" => 120), @operator, type: "ap-host+jwt")
    queue_placement("harness_id")
    place_harness(token)
    assert_response :ok
    harness = HarnessLease.sole
    assert_scoped_dispatch("ap-harness", harness.harness_id, @provider.requests.pop(true))
    assert_empty SandboxLease.all
    key = harness.token(BrokerSettings.current, "demand")
    demand(harness, key)
    assert_error 403, "launch_not_authorized"
    @provider.replies << ->(_) { ["200 OK", JSON.generate(harness_id: harness.harness_id, status: "running")] }
    get "/v1/harnesses/#{harness.harness_id}", headers: headers
    assert_response :ok
    @provider.requests.pop(true)
    @nomad.replies << ->(_) { ["200 OK", JSON.generate(sandbox_job_template)] }
    @nomad.replies << ->(_) { ["502 Bad Gateway", "{}"] }
    queue_placement("sandbox_id")
    demand(harness, key)
    assert_error 502, "provisioner_unconfirmed"
    id = SandboxLease.sole.sandbox_id
    first = @provider.requests.pop(true)
    assert_scoped_dispatch("ap-sandbox", id, first)
    queue_placement("sandbox_id")
    demand(harness, key)
    assert_response :ok
    assert_equal [id, "starting"], response.parsed_body.values_at("sandbox_id", "status")
    retry_request = @provider.requests.pop(true)
    assert_equal first.body, retry_request.body
    assert_scoped_dispatch("ap-sandbox", id, retry_request)
    @provider.replies << ->(_) { reply(id, "running") }
    demand(harness, key)
    assert_equal "running", response.parsed_body.fetch("status")
    assert_equal "GET", @provider.requests.pop(true).method
    assert @nomad.requests.empty?
    assert_equal 1, SandboxLease.count
  end

  test "an overlapping queued response accepts the same confirmed on-demand placement" do
    token = CompactJws.sign(payload(harness_launch).merge("workspace_seconds" => 120), @operator, type: "ap-host+jwt")
    @provider.replies << ->(req) { ["200 OK", JSON.generate(harness_id: placement_id(req), status: "running")] }
    place_harness(token)
    assert_response :ok
    @provider.requests.pop(true)
    harness = HarnessLease.sole
    key = harness.token(BrokerSettings.current, "demand")
    @provider.replies << lambda do |req|
      id = placement_id(req)
      SandboxLease.find_by!(sandbox_id: id).confirm!("starting")
      ["202 Accepted", JSON.generate(sandbox_id: id, status: "queued")]
    end
    demand(harness, key)
    assert_response :ok
    assert_equal [SandboxLease.sole.sandbox_id, "starting"], response.parsed_body.values_at("sandbox_id", "status")
    assert @nomad.requests.empty?
  end

  test "sandbox profiles honor requested resources up to protocol bounds and reject out-of-range before reservation" do
    command = payload(launch)
    [command, snapshot_claims, command.except("command").merge("workspace" => {"session_id" => SecureRandom.hex(16), "resume_from" => nil})].each do |claims|
      [{"cpus" => 65}, {"memory_mib" => 131_073}].each do |profile|
        submit(CompactJws.sign(claims.merge(profile), @operator))
        assert_error 403, "launch_not_authorized"
      end
    end
    assert_empty SandboxLease.all
    assert @provider.requests.empty?
    assert @nomad.requests.empty?

    custom = CompactJws.sign(command.merge("cpus" => 2, "memory_mib" => 2048), @operator)
    queue_placement("sandbox_id")
    submit(custom)
    assert_response :ok
    lease = SandboxLease.sole
    assert_equal [2, 2048], [lease.cpus, lease.memory_mib]
    assert_scoped_dispatch("ap-sandbox", lease.sandbox_id, @provider.requests.pop(true), cpus: 2, memory_mib: 2048)
  end

  test "on-demand workspace fails fast with 422 and logs when provisioner returns 4xx" do
    io = StringIO.new
    logger = Rails.logger
    Rails.logger = Logger.new(io)

    token = CompactJws.sign(payload(harness_launch).merge("workspace_seconds" => 120), @operator, type: "ap-host+jwt")
    @provider.replies << ->(req) { ["200 OK", JSON.generate(harness_id: placement_id(req), status: "running")] }
    place_harness(token)
    assert_response :ok
    @provider.requests.pop(true)

    harness = HarnessLease.sole
    key = harness.token(BrokerSettings.current, "demand")
    @provider.replies << ->(_) { ["403 Forbidden", JSON.generate(error: "invalid_lease")] }
    demand(harness, key)
    assert_response :unprocessable_entity
    assert_equal "workspace_startup_failed", response.parsed_body.fetch("error")
    assert_includes response.parsed_body.fetch("detail"), "HTTP 403: invalid_lease"
    assert_includes io.string, "provisioner request failed method=post status=403 error=invalid_lease"
    assert @nomad.requests.empty?
  ensure
    Rails.logger = logger
  end

  test "wrong kind, ID, extra fields, invalid JSON and expiry never authorize dispatch" do
    freeze_time do
      token = launch({"lease_seconds" => 10})
      @provider.replies << ->(req) { ["202 Accepted", JSON.generate(harness_id: placement_id(req), status: "queued")] }
      @provider.replies << ->(_) { ["202 Accepted", JSON.generate(sandbox_id: SecureRandom.hex(16), status: "queued")] }
      @provider.replies << ->(req) { ["202 Accepted", JSON.generate(sandbox_id: placement_id(req), status: "queued", namespace: "default")] }
      @provider.replies << ->(req) { ["202 Accepted", %({"sandbox_id":"#{placement_id(req)}","status":"queued","status":"queued"})] }
      @provider.replies << ->(req) { ["202 Accepted", "/* comment */" + JSON.generate(sandbox_id: placement_id(req), status: "queued")] }
      @provider.replies << ->(req) { ["202 Accepted", JSON.generate(sandbox_id: placement_id(req), status: "queued"), {"Content-Type" => "text/plain"}] }
      original = nil
      6.times do
        submit(token)
        assert_error 502, "provisioner_unconfirmed"
        request = @provider.requests.pop(true)
        original ||= request.body
        assert_equal original, request.body
        assert_equal "reserved", SandboxLease.sole.status
        assert @nomad.requests.empty?
      end
      @provider.replies << lambda do |req|
        travel 10.seconds
        ["202 Accepted", JSON.generate(sandbox_id: placement_id(req), status: "queued")]
      end
      submit(token)
      assert_error 502, "provisioner_unconfirmed"
      submit(token)
      assert_response :ok
      assert_equal "expired", response.parsed_body.fetch("status")
      assert_nil SandboxLease.sole.signed_lease
      assert @nomad.requests.empty?
      assert_equal 1, @provider.requests.size
    end
  end

  test "expiry during the Nomad handshake does not transmit a dispatch" do
    freeze_time do
      token = launch({"lease_seconds" => 10})
      queue_placement("sandbox_id")
      deadline = Time.now + 10.seconds
      @server_tls.max_version = OpenSSL::SSL::TLS1_2_VERSION
      @server_tls.verify_callback = ->(valid, _) { travel_to deadline; valid }
      submit(token)
      assert @nomad.requests.empty?
      assert_error 502, "provisioner_unconfirmed"
      assert_equal "reserved", SandboxLease.sole.status
    end
  end

  test "ambiguous dispatch and reserved GET leave signed bytes for retries with the same Nomad idempotency token" do
    token = harness_launch
    @nomad.replies << ->(_) { [nil, nil] }
    @nomad.replies << ->(_) { ["302 Found", @nomad_token, {"Location" => "#{@provider.origin}/must-not-follow"}] }
    @nomad.replies << ->(_) { ["200 OK", JSON.generate(DispatchedJobID: "ap-sandbox/dispatch-123")] }
    @nomad.replies << ->(_) { ["200 OK", JSON.generate(DispatchedJobID: "ap-harness/dispatch-123", extra: @nomad_token * 150)] }
    @nomad.replies << ->(_) { ["200 OK", JSON.generate(DispatchedJobID: "ap-harness/dispatch-123"), {"X-Over-Limit" => "x" * 24_000}] }
    original = nil
    5.times do
      queue_placement("harness_id")
      place_harness(token)
      assert_error 502, "provisioner_unconfirmed"
      lease = HarnessLease.sole
      request = @provider.requests.pop(true)
      original ||= request.body
      assert_equal original, request.body
      assert_equal original.fetch("lease"), lease.signed_lease
      assert_equal "reserved", lease.status
      assert_scoped_dispatch("ap-harness", lease.harness_id, request)
      queue_placement("harness_id")
      get "/v1/harnesses/#{lease.harness_id}", headers: headers
      assert_error 502, "provisioner_unconfirmed"
      @provider.requests.pop(true)
      assert_equal original.fetch("lease"), lease.reload.signed_lease
      assert @nomad.requests.empty?
    end
    queue_placement("harness_id")
    place_harness(token)
    assert_response :ok
    assert_scoped_dispatch("ap-harness", HarnessLease.sole.harness_id, @provider.requests.pop(true))
    assert_equal "starting", HarnessLease.sole.status
  end

  test "an unconfirmed command cannot be confirmed by queued GET or retried on a different runtime" do
    token = launch
    @nomad.replies << ->(_) { ["200 OK", JSON.generate(sandbox_job_template)] }
    @nomad.replies << ->(_) { ["503 Unavailable", ""] }
    queue_placement("sandbox_id")
    submit(token)
    assert_error 502, "provisioner_unconfirmed"
    lease = SandboxLease.sole
    assert_scoped_dispatch("ap-sandbox", lease.sandbox_id, @provider.requests.pop(true))

    queue_placement("sandbox_id")
    get "/v1/sandboxes/#{lease.sandbox_id}", headers: headers
    assert_error 502, "provisioner_unconfirmed"
    @provider.requests.pop(true)
    assert_equal lease.signed_lease, lease.reload.signed_lease
    assert_nil lease.confirmed_at

    @env["BROKER_RUNTIME_ID"] = "other-runtime"
    configure
    submit(token)
    assert_error 502, "provisioner_unconfirmed"
    assert @provider.requests.empty?
    assert @nomad.requests.empty?
  end

  test "tokens, keys, signed requests and untrusted receipt fields are not logged or returned" do
    io = StringIO.new
    logger = Rails.logger
    Rails.logger = Logger.new(io)
    token = launch
    @nomad.replies << ->(_) { ["200 OK", JSON.generate(sandbox_job_template)] }
    @nomad.replies << lambda do |_|
      ["200 OK", JSON.generate(EvalID: "eval-#{@nomad_token}"), {"Alt-Svc" => 'h2=":1"'}]
    end
    queue_placement("sandbox_id")
    stdout, stderr = capture_io { submit(token) }
    assert_response :ok
    lease = SandboxLease.sole
    request = @provider.requests.pop(true)
    assert_scoped_dispatch("ap-sandbox", lease.sandbox_id, request)
    assert_includes io.string, "nomad dispatch confirmed kind=sandbox placement_id=#{lease.sandbox_id}"
    [@nomad_token, File.read(@nomad_config.fetch("key_file")), request.body.fetch("lease"), token].each do |secret|
      refute_includes io.string, secret
      refute_includes stdout, secret
      refute_includes stderr, secret
      refute_includes response.body, secret
      refute_includes BrokerSettings.current.inspect, secret
    end
  ensure
    Rails.logger = logger
  end

  test "server trust is limited to the configured CA and verified hostname" do
    _, different_ca = certificate("different CA", ca: true)
    ca_file = write_file("wrong-ca.pem", different_ca.to_pem)
    hostname = @nomad.origin.sub("127.0.0.1", "localhost")
    token = launch
    [{"ca_file" => ca_file}, {"address" => hostname}].each do |override|
      configure_nomad(@nomad_config.merge(override))
      queue_placement("sandbox_id")
      submit(token)
      assert_error 502, "provisioner_unconfirmed"
      assert_equal "reserved", SandboxLease.sole.status
      assert @nomad.requests.empty?
    end
    configure_nomad(@nomad_config)
    queue_placement("sandbox_id")
    submit(token)
    assert_response :ok
  end

  test "operator configuration is strict and private material is bounded and cannot be symlinked" do
    key = @nomad_config.fetch("key_file")
    token = @nomad_config.fetch("token_file")
    File.symlink(key, link = File.join(@directory, "key-link"))
    File.symlink(token, token_link = File.join(@directory, "token-link"))
    [@nomad_config.merge("unknown" => @nomad_token), @nomad_config.except("cert_file"),
      @nomad_config.merge("key_file" => link), @nomad_config.merge("token_file" => token_link),
      @nomad_config.merge("key_file" => write_file("large.key", "x" * 16_385)),
      @nomad_config.merge("token_file" => write_file("large.token", "x" * 4097)),
      @nomad_config.merge("token_file" => write_file("public.token", @nomad_token, mode: 0o644)),
      @nomad_config.merge("ca_file" => "ca.pem"), @nomad_config.merge("namespace" => "default"),
      @nomad_config.merge("sandbox_job" => "../other"), @nomad_config.merge("address" => @nomad.origin + "/"),
      @nomad_config.merge("address" => @nomad.origin.sub("https", "http")),
      JSON.generate(@nomad_config).sub(/\}\z/, ',"namespace":"another"}'), "/* comment */#{JSON.generate(@nomad_config)}"].each do |config|
      error = assert_raises(ArgumentError) { configure_nomad(config) }
      assert_equal "Invalid BROKER_NOMAD_FILE configuration", error.message
      assert_nil error.cause
    end
    assert_raises(ArgumentError) { BrokerSettings.new(@env.merge("BROKER_NOMAD_FILE" => "nomad.json")) }
  end

  private

  def assert_scoped_dispatch(parent, id, provisioner, cpus: 1, memory_mib: 512)
    assert_equal "Bearer #{@env.fetch('BROKER_PROVISIONER_TOKEN')}", provisioner.headers.fetch("authorization")
    refute provisioner.headers.key?("x-nomad-token")
    if parent == "ap-sandbox"
      template_req = @nomad.requests.pop(true)
      assert_equal ["GET", "/v1/job/#{parent}?namespace=agent-plane"], [template_req.method, template_req.path]
      assert_equal @nomad_token, template_req.headers.fetch("x-nomad-token")
      refute template_req.headers.key?("authorization")

      submit_req = @nomad.requests.pop(true)
      assert_equal ["POST", "/v1/jobs?namespace=agent-plane"], [submit_req.method, submit_req.path]
      assert_equal @nomad_token, submit_req.headers.fetch("x-nomad-token")
      refute submit_req.headers.key?("authorization")
      job = submit_req.body.fetch("Job")
      assert_equal "#{parent}-#{id}", job.fetch("ID")
      assert_equal "batch", job.fetch("Type")
      assert_equal "agent-plane", job.fetch("Namespace")
      assert_nil job["ParameterizedJob"]
      assert_equal id, job.fetch("Meta").fetch("placement")
      resources = job.fetch("TaskGroups").first.fetch("Tasks").first.fetch("Resources")
      assert_operator NomadDispatch::SANDBOX_VMM_OVERHEAD_MIB, :>=, 1024,
        "sandbox cgroup headroom must reserve at least 1024 MiB for libkrun VMM + ap-runtime + host page cache overhead"
      expected_min_mem = [memory_mib, NomadDispatch::SANDBOX_MIN_MEMORY_MIB].min
      expected_max_mem = memory_mib + NomadDispatch::SANDBOX_VMM_OVERHEAD_MIB
      assert_equal({"CPU" => NomadDispatch::SANDBOX_MIN_CPU_MHZ, "MemoryMB" => expected_min_mem, "MemoryMaxMB" => expected_max_mem}, resources)
    else
      request = @nomad.requests.pop(true)
      assert_equal ["POST", "/v1/job/#{parent}/dispatch?namespace=agent-plane&idempotency_token=#{id}"], [request.method, request.path]
      assert_equal({"Meta" => {"placement" => id}}, request.body)
      assert_equal @nomad_token, request.headers.fetch("x-nomad-token")
      refute request.headers.key?("authorization")
    end
    unless @nomad.requests.empty?
      eval_req = @nomad.requests.pop(true)
      assert_equal "GET", eval_req.method
      assert eval_req.path.start_with?("/v1/evaluation/"), "unexpected nomad request: #{eval_req.method} #{eval_req.path}"
      assert_equal @nomad_token, eval_req.headers.fetch("x-nomad-token")
    end
  end

  def sandbox_job_template
    {
      "ID" => "ap-sandbox",
      "Name" => "ap-sandbox",
      "Namespace" => "agent-plane",
      "Type" => "batch",
      "Datacenters" => ["homelab"],
      "ParameterizedJob" => {"Payload" => "forbidden", "MetaRequired" => ["placement"]},
      "TaskGroups" => [
        {
          "Name" => "sandbox",
          "Count" => 1,
          "Tasks" => [
            {
              "Name" => "ap-runtime",
              "Driver" => "raw_exec",
              "Config" => {"command" => "/var/lib/agent-plane/bin/ap-runtime"},
              "Resources" => {"CPU" => 1000, "MemoryMB" => 512, "MemoryMaxMB" => 1024}
            }
          ]
        }
      ]
    }
  end

  def queue_placement(key)
    @provider.replies << ->(request) { ["202 Accepted", JSON.generate(key => placement_id(request), "status" => "queued")] }
  end

  def placement_id(request)
    request.body ? payload(request.body.fetch("lease")).fetch("sub") : request.path.split("/").last
  end

  def harness_launch
    claims = payload(launch).slice("aud", "jti", "project", "compartment", "repository", "policy_revision", "iat", "exp", "lease_seconds")
    CompactJws.sign(claims.merge("session_id" => SecureRandom.hex(16), "harness" => "pi", "interface" => "rpc",
      "model_id" => "local/model", "resume_from" => nil, "sandbox_id" => nil), @operator, type: "ap-host+jwt")
  end

  def place_harness(token)
    post "/v1/harnesses", params: JSON.generate(launch: token), headers: headers
  end

  def configure_nomad(config)
    File.write(@env.fetch("BROKER_NOMAD_FILE"), config.is_a?(Hash) ? JSON.generate(config) : config)
    configure
  end

  def write_file(name, data, mode: 0o600)
    File.join(@directory, name).tap { |path| File.write(path, data, perm: mode) }
  end

  def certificate(name, ca: false, issuer: nil, issuer_key: nil, usage: nil)
    key = OpenSSL::PKey::EC.generate("prime256v1")
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = SecureRandom.random_number(2**64) + 1
    cert.subject = OpenSSL::X509::Name.new([["CN", name]])
    cert.issuer = issuer ? issuer.subject : cert.subject
    cert.public_key = key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    extensions = OpenSSL::X509::ExtensionFactory.new
    extensions.subject_certificate = cert
    extensions.issuer_certificate = issuer || cert
    cert.add_extension(extensions.create_extension("basicConstraints", "CA:#{ca ? 'TRUE' : 'FALSE'}", true))
    cert.add_extension(extensions.create_extension("keyUsage", ca ? "keyCertSign" : "digitalSignature", true))
    cert.add_extension(extensions.create_extension("extendedKeyUsage", usage)) if usage
    cert.add_extension(extensions.create_extension("subjectAltName", "IP:127.0.0.1")) if usage == "serverAuth"
    cert.sign(issuer_key || key, OpenSSL::Digest.new("SHA256"))
    [key, cert]
  end
end
