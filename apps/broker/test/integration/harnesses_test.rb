require "rake"
require_relative "../support/placements_test_case"

class HarnessesTest < PlacementsTest
  setup do
    ModelRoute.delete_all
    @host = Tempfile.create("host-key")
    @host_key = SecureRandom.hex(32)
    @host.write(@host_key)
    @host.flush
    @inference_catalog_dir = nil
    @env.merge!("BROKER_HOST_KEY_FILE" => @host.path, "BROKER_PI_MODEL" => "local/model",
      "BROKER_CLAUDE_MODEL" => "claude-test", "BROKER_MAX_MEMORY_MIB" => "2048")
    @session_id = SecureRandom.hex(16)
    configure
  end

  teardown do
    ModelRoute.delete_all
    FileUtils.rm_rf(@inference_catalog_dir) if @inference_catalog_dir
    @host.close
    File.unlink(@host.path)
  end

  test "first workspace demand places one independently charged sandbox and requires fresh proof to wake it" do
    provider_status("running")
    place(hosted("workspace_seconds" => 90))
    assert_response :ok
    lease = HarnessLease.sole
    grant = payload(@provider.requests.pop(true).body.fetch("lease"))
    tokens = decrypt(grant)
    assert_nil grant.fetch("sandbox_id")
    assert_empty SandboxLease.all
    assert_not_includes tokens, "workspace_token"
    key = tokens.fetch("demand_key")
    refute_includes response.body, key

    [tokens.fetch("pane_token"), tokens.fetch("model_token"), tokens.fetch("tool_token")].each do |wrong|
      demand(lease, wrong)
      assert_error 403, "launch_not_authorized"
    end
    demand(lease, key, issued: Time.now.to_i - 31)
    assert_error 403, "launch_not_authorized"
    assert_empty SandboxLease.all
    assert @provider.requests.empty?

    demand(lease, key)
    assert_response :ok
    first = response.parsed_body
    id = first.fetch("sandbox_id")
    assert_equal %w[operation_id resume_from sandbox_id status], first.keys.sort
    assert_equal ["running", nil], first.values_at("status", "resume_from")
    sandbox = payload(@provider.requests.pop(true).body.fetch("lease"))
    assert_equal [1, 512, 90], [sandbox["cpus"], sandbox["memory_mib"], sandbox["exp"] - sandbox["iat"]]
    assert_equal @session_id, sandbox.dig("workspace", "session_id")
    assert_equal id, sandbox.dig("workspace", "id")
    assert_equal Digest::SHA256.hexdigest(handoff(tokens, id)), sandbox.dig("workspace", "token_sha256")
    demand(lease, key)
    assert_response :ok
    assert_equal first, response.parsed_body
    assert @provider.requests.empty?

    @provider.replies << ->(_) { reply(id, "suspended") }
    lifecycle(id, "suspend", @session_id)
    assert_response :ok
    @provider.requests.pop(true)
    demand(lease, key)
    assert_equal "suspended", response.parsed_body.fetch("status")
    demand(lease, key, after: id)
    assert_response :ok
    replacement = response.parsed_body
    refute_equal id, replacement.fetch("sandbox_id")
    wake = payload(@provider.requests.pop(true).body.fetch("lease"))
    assert_equal [id, id], wake.fetch("workspace").values_at("id", "resume_from")
    demand(lease, key, after: id)
    assert_equal replacement, response.parsed_body
    assert_equal 2, SandboxLease.count
    provider_status("suspended")
    stop(lease)
    assert_response :ok
    demand(lease, key)
    assert_error 403, "launch_not_authorized"
  end

  test "a replacement inherits only the current workspace token and cannot silently change workspace policy" do
    provider_status("running")
    place(hosted("workspace_seconds" => 300, "lease_seconds" => 30))
    assert_response :ok
    first = HarnessLease.sole
    original = decrypt(payload(@provider.requests.pop(true).body.fetch("lease")))
    demand(first, original.fetch("demand_key"))
    id = response.parsed_body.fetch("sandbox_id")
    @provider.requests.pop(true)
    provider_status("suspended")
    stop(first)
    assert_response :ok
    @provider.requests.pop(true)
    demand(first, original.fetch("demand_key"))
    assert_error 403, "launch_not_authorized"
    place(hosted("resume_from" => first.harness_id))
    assert_error 403, "launch_not_authorized"
    provider_status("running")
    place(hosted("resume_from" => first.harness_id, "workspace_seconds" => 300))
    assert_response :ok
    replacement = decrypt(payload(@provider.requests.pop(true).body.fetch("lease")))
    assert_equal id, replacement.fetch("current_sandbox")
    assert_equal handoff(original, id), replacement.fetch("workspace_token")
    refute_equal original.fetch("demand_key"), replacement.fetch("demand_key")
    demand(HarnessLease.last, original.fetch("demand_key"))
    assert_error 403, "launch_not_authorized"
    assert @provider.requests.empty?
  end

  test "on-demand placement is opt-in and cannot be combined with an existing binding" do
    [nil, false, 0, 3601, "60"].each do |seconds|
      place(hosted("workspace_seconds" => seconds))
      assert_error 403, "launch_not_authorized"
    end
    place(hosted("workspace_seconds" => 60, "sandbox_id" => SecureRandom.hex(16)))
    assert_error 403, "launch_not_authorized"
    provider_status("running")
    place(hosted)
    assert_response :ok
    lease = HarnessLease.sole
    demand(lease, lease.token(BrokerSettings.current, "demand"))
    assert_error 403, "launch_not_authorized"
    assert_empty SandboxLease.all
  end

  test "a failed first placement allows fresh demand but never reuses a consumed proof to start another disk" do
    provider_status("running")
    place(hosted("workspace_seconds" => 30))
    harness = HarnessLease.sole
    key = decrypt(payload(@provider.requests.pop(true).body.fetch("lease"))).fetch("demand_key")
    issued = Time.now.to_i
    @provider.replies << lambda do |request|
      id = payload(request.body.fetch("lease")).fetch("sub")
      ["200 OK", JSON.generate(sandbox_id: id, status: "exited", workspace_ready: false)]
    end
    demand(harness, key, issued: issued)
    assert_response :ok
    failed = response.parsed_body
    assert_equal "exited", failed.fetch("status")
    @provider.requests.pop(true)
    demand(harness, key, issued: issued)
    assert_response :ok
    assert_equal failed, response.parsed_body
    travel 31.seconds
    demand(harness, key)
    assert_response :ok
    assert_nil response.parsed_body.fetch("resume_from")
    refute_equal failed.fetch("sandbox_id"), response.parsed_body.fetch("sandbox_id")
    assert_equal 2, SandboxLease.count
  end

  test "workspace demand reconciles crashed running sandbox on after=sandbox_id and resumes intact disk" do
    @env.merge!("BROKER_MAX_MEMORY_MIB" => "4096", "BROKER_MAX_CPUS" => "4")
    configure
    provider_status("running")
    place(hosted("workspace_seconds" => 300))
    assert_response :ok
    harness = HarnessLease.sole
    key = decrypt(payload(@provider.requests.pop(true).body.fetch("lease"))).fetch("demand_key")

    demand(harness, key)
    assert_response :ok
    first_id = response.parsed_body.fetch("sandbox_id")
    assert_equal "running", response.parsed_body.fetch("status")
    @provider.requests.pop(true)

    @provider.replies << lambda do |request|
      assert_equal "GET", request.method
      assert_equal "/v1/sandboxes/#{first_id}", request.path
      ["200 OK", JSON.generate(
        sandbox_id: first_id,
        status: "exited",
        workspace_ready: true,
        exit_code: 1,
        stdout: "",
        stderr: "workspace VM stopped unexpectedly"
      )]
    end
    @provider.replies << lambda do |request|
      assert_equal "POST", request.method
      claims = payload(request.body.fetch("lease"))
      assert_equal first_id, claims.dig("workspace", "resume_from")
      ["200 OK", JSON.generate(sandbox_id: claims.fetch("sub"), status: "running")]
    end

    demand(harness, key, after: first_id)
    assert_response :ok
    recovered = response.parsed_body
    refute_equal first_id, recovered.fetch("sandbox_id")
    assert_equal first_id, recovered.fetch("resume_from")
    assert_equal "running", recovered.fetch("status")

    first = SandboxLease.find_by!(sandbox_id: first_id)
    second = SandboxLease.find_by!(sandbox_id: recovered.fetch("sandbox_id"))
    assert_equal "exited", first.status
    assert_equal true, first.workspace_ready
    assert_equal first.workspace_id, second.workspace_id
    assert_equal 2, SandboxLease.count
  end

  test "workspace demand with after=sandbox_id does not duplicate when sandbox is still running" do
    provider_status("running")
    place(hosted("workspace_seconds" => 300))
    assert_response :ok
    harness = HarnessLease.sole
    key = decrypt(payload(@provider.requests.pop(true).body.fetch("lease"))).fetch("demand_key")

    demand(harness, key)
    assert_response :ok
    first_id = response.parsed_body.fetch("sandbox_id")
    @provider.requests.pop(true)

    @provider.replies << lambda do |request|
      assert_equal "GET", request.method
      assert_equal "/v1/sandboxes/#{first_id}", request.path
      ["200 OK", JSON.generate(sandbox_id: first_id, status: "running")]
    end

    demand(harness, key, after: first_id)
    assert_response :ok
    assert_equal first_id, response.parsed_body.fetch("sandbox_id")
    assert_equal "running", response.parsed_body.fetch("status")
    assert_equal 1, SandboxLease.count
  end

  test "workspace demand with after=sandbox_id returns 409 when crashed sandbox has workspace_ready false" do
    provider_status("running")
    place(hosted("workspace_seconds" => 300))
    assert_response :ok
    harness = HarnessLease.sole
    key = decrypt(payload(@provider.requests.pop(true).body.fetch("lease"))).fetch("demand_key")

    demand(harness, key)
    assert_response :ok
    first_id = response.parsed_body.fetch("sandbox_id")
    @provider.requests.pop(true)

    @provider.replies << lambda do |request|
      assert_equal "GET", request.method
      assert_equal "/v1/sandboxes/#{first_id}", request.path
      ["200 OK", JSON.generate(
        sandbox_id: first_id,
        status: "exited",
        workspace_ready: false,
        exit_code: 1,
        stdout: "",
        stderr: "workspace disk lost"
      )]
    end

    demand(harness, key, after: first_id)
    assert_error 409, "operation_conflict"
    first = SandboxLease.find_by!(sandbox_id: first_id)
    assert_equal "exited", first.status
    assert_equal false, first.workspace_ready
    assert_equal 1, SandboxLease.count
  end

  test "workspace demand trips circuit breaker after repeated startup failures and returns failure_detail" do
    @env.merge!("BROKER_MAX_MEMORY_MIB" => "4096", "BROKER_MAX_CPUS" => "4")
    configure
    provider_status("running")
    place(hosted("workspace_seconds" => 30))
    harness = HarnessLease.sole
    key = decrypt(payload(@provider.requests.pop(true).body.fetch("lease"))).fetch("demand_key")

    2.times do |attempt|
      @provider.replies << lambda do |request|
        id = payload(request.body.fetch("lease")).fetch("sub")
        ["200 OK", JSON.generate(
          sandbox_id: id, status: "exited", workspace_ready: false,
          exit_code: 127, stdout: "", stderr: ".agents/setup failed (exit 127): bundle: not found"
        )]
      end
      demand(harness, key, issued: Time.now.to_i)
      assert_response :ok
      body = response.parsed_body
      assert_equal "exited", body.fetch("status")
      assert_equal ".agents/setup failed (exit 127): bundle: not found", body.fetch("failure_detail")
      @provider.requests.pop(true)
      travel 2.seconds if attempt == 0
    end

    assert_equal 2, SandboxLease.count

    travel 2.seconds
    demand(harness, key, issued: Time.now.to_i)
    assert_response :unprocessable_entity
    assert_equal "workspace_startup_failed", response.parsed_body.fetch("error")
    assert_equal ".agents/setup failed (exit 127): bundle: not found", response.parsed_body.fetch("detail")
    assert_equal 2, SandboxLease.count
    assert @provider.requests.empty?
  end

  test "workspace demand respects template granted sandbox cpu and memory and resets breaker on catalog reload" do
    catalog_dir = Dir.mktmpdir("ap-catalog-demand")
    FileUtils.mkdir_p(File.join(catalog_dir, "templates"))
    File.write(File.join(catalog_dir, "routes.yml"), YAML.dump({
      "local" => {"provider" => "openai", "inference_policies" => ["unrestricted"], "allowed_harnesses" => ["pi"]}
    }))
    File.write(File.join(catalog_dir, "models.yml"), YAML.dump({
      "models" => [{"id" => "local/model", "route" => "local", "harnesses" => ["pi"]}]
    }))
    File.write(File.join(catalog_dir, "templates", "puma.yml"), YAML.dump({
      "name" => "puma",
      "scope" => "reusable",
      "harnesses" => ["pi"],
      "inference" => {"routes" => ["local"], "default" => {"model" => "local/model"}, "models" => ["*"], "policy" => "unrestricted"},
      "grants" => {
        "sandbox" => {
          "granted" => {"cpu" => 2, "memory" => "2GiB", "network" => "public"}
        }
      }
    }))
    File.write(File.join(catalog_dir, "projects.yml"), YAML.dump({
      "default_template" => "puma",
      "projects" => [
        {
          "name" => "puma/puma",
          "compartment" => "oss",
          "inference_policy" => "unrestricted",
          "repositories" => [{"url" => "https://github.com/puma/puma.git", "path" => "/work/puma"}],
          "default_template" => "puma",
          "setup" => "bundle install"
        }
      ]
    }))
    system("git", "-C", catalog_dir, "init", "-q", exception: true)
    system("git", "-C", catalog_dir, "config", "user.email", "test@example.com", exception: true)
    system("git", "-C", catalog_dir, "config", "user.name", "Test", exception: true)
    system("git", "-C", catalog_dir, "add", ".", exception: true)
    system("git", "-C", catalog_dir, "commit", "-q", "-m", "initial", exception: true)

    @env.merge!(
      "BROKER_CATALOG_PATH" => catalog_dir,
      "BROKER_POLICY_REVISION" => "HEAD",
      "BROKER_MAX_MEMORY_MIB" => "4096",
      "BROKER_MAX_CPUS" => "4"
    )
    configure
    provider_status("running")
    place(hosted(
      "project" => "puma/puma",
      "compartment" => "oss",
      "repository" => "puma/puma",
      "policy_revision" => "HEAD",
      "template" => "puma",
      "workspace_seconds" => 30
    ))
    assert_response :ok
    harness = HarnessLease.sole
    key = decrypt(payload(@provider.requests.pop(true).body.fetch("lease"))).fetch("demand_key")

    2.times do |attempt|
      @provider.replies << lambda do |request|
        claims = payload(request.body.fetch("lease"))
        assert_equal 2, claims.fetch("cpus")
        assert_equal 2048, claims.fetch("memory_mib")
        ["200 OK", JSON.generate(
          sandbox_id: claims.fetch("sub"), status: "exited", workspace_ready: false,
          exit_code: 127, stdout: "", stderr: ".agents/setup failed (exit 127): bundle: not found"
        )]
      end
      demand(harness, key, issued: Time.now.to_i)
      assert_response :ok
      @provider.requests.pop(true)
      travel 2.seconds if attempt == 0
    end

    travel 2.seconds
    demand(harness, key, issued: Time.now.to_i)
    assert_response :unprocessable_entity
    assert_equal "workspace_startup_failed", response.parsed_body.fetch("error")

    File.write(File.join(catalog_dir, "projects.yml"), YAML.dump({
      "default_template" => "puma",
      "projects" => [
        {
          "name" => "puma/puma",
          "compartment" => "oss",
          "inference_policy" => "unrestricted",
          "repositories" => [{"url" => "https://github.com/puma/puma.git", "path" => "/work/puma"}],
          "default_template" => "puma",
          "setup" => "apt-get install -y ruby-full ruby-bundler && bundle install"
        }
      ]
    }))
    system("git", "-C", catalog_dir, "add", "projects.yml", exception: true)
    system("git", "-C", catalog_dir, "commit", "-q", "-m", "fix setup", exception: true)
    post "/v1/admin/catalog/reload", headers: headers
    assert_response :ok
    assert_equal ["puma/puma"], response.parsed_body.fetch("setup_changed_projects")

    @provider.replies << lambda do |request|
      claims = payload(request.body.fetch("lease"))
      ["200 OK", JSON.generate(sandbox_id: claims.fetch("sub"), status: "running")]
    end
    travel 2.seconds
    demand(harness, key, issued: Time.now.to_i)
    assert_response :ok
    assert_equal "running", response.parsed_body.fetch("status")
    @provider.requests.pop(true)

    claims = snapshot_claims.merge(
      "project" => "puma/puma", "compartment" => "oss",
      "repository" => "puma/puma", "policy_revision" => "HEAD"
    )
    submit(CompactJws.sign(claims, @operator))
    assert_response :ok
    snapshot = payload(@provider.requests.pop(true).body.fetch("lease"))
    assert_equal [2, 2048], snapshot.values_at("cpus", "memory_mib")
  ensure
    FileUtils.rm_rf(catalog_dir) if catalog_dir
  end

  test "a proof which found a live workspace cannot undo a later suspend" do
    @env.merge!("BROKER_MAX_MEMORY_MIB" => "4096", "BROKER_MAX_CPUS" => "4")
    configure
    provider_status("running")
    place(hosted("workspace_seconds" => 90))
    harness = HarnessLease.sole
    key = decrypt(payload(@provider.requests.pop(true).body.fetch("lease"))).fetch("demand_key")
    demand(harness, key)
    id = response.parsed_body.fetch("sandbox_id")
    @provider.requests.pop(true)
    issued = Time.now.to_i
    @provider.replies << ->(_) { reply(id, "running") }
    demand(harness, key, after: id, issued: issued)
    assert_response :ok
    @provider.requests.pop(true)
    @provider.replies << ->(_) { reply(id, "suspended") }
    lifecycle(id, "suspend", @session_id)
    assert_response :ok
    @provider.requests.pop(true)
    travel 5.seconds
    demand(harness, key, after: id, issued: issued)
    assert_response :ok
    assert_equal "suspended", response.parsed_body.fetch("status")
    assert @provider.requests.empty?
    demand(harness, key, after: id)
    assert_response :ok
    assert_equal id, response.parsed_body.fetch("resume_from")
  end

  test "replacement can reconcile a previously unconfirmed first placement" do
    provider_status("running")
    place(hosted("lease_seconds" => 30, "workspace_seconds" => 90))
    original = HarnessLease.sole
    key = decrypt(payload(@provider.requests.pop(true).body.fetch("lease"))).fetch("demand_key")
    @provider.replies << ->(_) { ["502 Bad Gateway", "{}"] }
    demand(original, key)
    assert_error 502, "provisioner_unconfirmed"
    prior = @provider.requests.pop(true)
    provider_status("suspended")
    stop(original)
    assert_response :ok
    @provider.requests.pop(true)
    provider_status("running")
    place(hosted("resume_from" => original.harness_id, "workspace_seconds" => 90))
    assert_response :ok
    sealed = decrypt(payload(@provider.requests.pop(true).body.fetch("lease")))
    demand(HarnessLease.last, sealed.fetch("demand_key"))
    assert_response :ok
    assert_equal sealed.fetch("current_sandbox"), response.parsed_body.fetch("sandbox_id")
    assert_equal prior.body, @provider.requests.pop(true).body
    assert_equal 1, SandboxLease.count
  end

  test "a snapshot build cannot be attached to a hosted session" do
    submit(CompactJws.sign(snapshot_claims, @operator))
    assert_response :ok
    id = response.parsed_body.fetch("sandbox_id")
    @provider.requests.pop(true)

    place(hosted("sandbox_id" => id))
    assert_error 403, "launch_not_authorized"
    assert_empty HarnessLease.all
    assert @provider.requests.empty?
  end

  test "SWARM2-001: GET /v1/harnesses/:id transitions purged/404 stopping harness to suspended and starting harness to exited" do
    provider_status("running")
    place(hosted)
    assert_response :ok
    stopping_lease = HarnessLease.sole
    stopping_lease.update_columns(status: "stopping")
    @provider.requests.pop(true)

    @provider.replies << ->(_) { ["404 Not Found", JSON.generate(error: "runtime_rejected")] }
    get "/v1/harnesses/#{stopping_lease.harness_id}", headers: headers
    assert_response :ok
    assert_equal "suspended", response.parsed_body.fetch("status")
    assert_equal "suspended", stopping_lease.reload.status

    @session_id = SecureRandom.hex(16)
    provider_status("starting")
    place(hosted)
    assert_response :ok
    starting_lease = HarnessLease.where(session_id: @session_id).sole
    @provider.requests.pop(true)

    @provider.replies << ->(_) { ["404 Not Found", JSON.generate(error: "runtime_rejected")] }
    get "/v1/harnesses/#{starting_lease.harness_id}", headers: headers
    assert_response :ok
    assert_equal "exited", response.parsed_body.fetch("status")
    assert_equal "exited", starting_lease.reload.status
  end

  test "model grants require both identities and are bound to one call and the live session budget" do
    lease = start_inference
    assert_raises(ArgumentError) { BrokerSettings.new(@env.merge("BROKER_GATEWAY_TOKEN" => "x" * 64)) }
    request = proof(lease)
    exchange(request, token: @env.fetch("BROKER_DISPATCHER_TOKEN"))
    assert_error 401, "unauthorized"
    [request.merge(model: "other"), request.merge(route: "messages"), request.merge(harness_id: SecureRandom.hex(16)),
     proof(lease, issued: Time.now.to_i - 35), proof(lease, issued: Time.now.to_i + 5),
     proof(lease, purpose: "pane"), request.merge(extra: "extra")].each do |forgery|
      exchange(forgery)
      assert_error 403, "inference_not_authorized"
    end
    assert_empty InferenceCall.all
    exchange(request)
    assert_response :ok
    ticket = response.parsed_body.fetch("ticket")
    assert_equal [@session_id, 1, 2], response.parsed_body.values_at("session_id", "request_number", "request_limit")
    refute_includes InferenceCall.sole.attributes.to_s, ticket
    exchange(request)
    assert_error 403, "inference_not_authorized"
    invoke(ticket, model: "other")
    assert_error 403, "inference_not_authorized"
    invoke(ticket, route: "messages")
    assert_error 403, "inference_not_authorized"
    assert_nil InferenceCall.sole.forwarded_at
    call = InferenceCall.consume!(BrokerSettings.current, "chat/completions", ticket, "local/model")
    assert_not_nil call.reload.forwarded_at
    invoke(ticket)
    assert_error 403, "inference_not_authorized"

    exchange(proof(lease))
    assert_response :ok
    ticket = response.parsed_body.fetch("ticket")
    exchange(proof(lease))
    assert_response 429
    assert_equal "session_budget_exhausted", response.parsed_body["error"]
    assert_equal "request_limit_exceeded", response.parsed_body["reason"]
    travel 16.seconds
    invoke(ticket)
    assert_error 403, "inference_not_authorized"
    provider_status("suspended")
    stop(lease)
    assert_response :ok
    @provider.requests.pop(true)
    provider_status("running")
    place(hosted("resume_from" => lease.harness_id))
    assert_response :ok
    exchange(proof(HarnessLease.order(:id).last))
    assert_response 429
    assert_equal "session_budget_exhausted", response.parsed_body["error"]
    assert_equal "request_limit_exceeded", response.parsed_body["reason"]
    exchange(proof(lease))
    assert_error 403, "inference_not_authorized"
  end

  test "a single stream forwards validated events and records actual usage without disclosing identities" do
    lease = start_inference
    content = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\r\n\r\n" \
      "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":4}}\n\ndata: [DONE]\n\n"
    with_model(lease, content) do |ticket, peer|
      invoke(ticket)
      assert_response :ok
      assert_equal content.gsub("\r\n", "\n"), response.body
      body = peer.value
      assert_equal "upstream-model", body.fetch("model")
      assert_equal [3, 4, "completed"], InferenceCall.sole.values_at(:input_tokens, :output_tokens, :outcome)
    end
  end

  test "a private provider key only reaches the authorized upstream and rotation fences old grants" do
    key = SecureRandom.hex(32)
    lease = start_inference({}, pi_api_key: key)
    refute_includes @provider.requests.pop(true).body.to_s, key
    content = "data: {\"choices\":[{}]}\n\ndata: [DONE]\n\n"
    with_model(lease, content, expected: {"authorization" => "Bearer #{key}"}) do |ticket, peer|
      invoke(ticket)
      assert_response :ok
      assert_equal content, response.body
      refute_includes peer.value.to_s, key
      refute_includes InferenceCall.sole.attributes.to_s, key
    end
    exchange(proof(lease))
    ticket = response.parsed_body.fetch("ticket")
    @env.delete("BROKER_ROUTE_PI_API_API_KEY")
    configure
    invoke(ticket)
    assert_error 403, "inference_not_authorized"
    assert_nil InferenceCall.last.forwarded_at
  end

  test "messages injects only the API key and version, and refuses a reflected key" do
    key = SecureRandom.hex(32)
    lease = start_inference({"harness" => "claude", "interface" => "stream-json", "model_id" => "claude-test"}, claude_api_key: key)
    expected = {"x-api-key" => key, "anthropic-version" => "2023-06-01"}
    ["message", key].each do |value|
      content = "data: {\"type\":\"message_start\",\"value\":\"#{value}\"}\n\ndata: {\"type\":\"message_stop\"}\n\n"
      with_model(lease, content, expected: expected) do |ticket, peer|
        invoke(ticket, route: "messages", model: "claude-test")
        value == key ? assert_error(502, "inference_unavailable") : assert_response(:ok)
        refute_includes response.body, key
        assert_equal "upstream-model", peer.value.fetch("model")
      end
    end
  end

  test "an authorized provider can pause across a lease check without starving the socket" do
    lease = start_inference
    lease.update!(expires_at: Time.now.to_i + 7)
    checks = 0
    count = ->(*) { checks += 1 }
    content = "data: {\"choices\":[{}]}\n\ndata: [DONE]\n\n"
    with_model(lease, content, before_headers: -> { sleep 2.4 }) do |ticket, peer|
      ActiveSupport::Notifications.subscribed(count, "sql.active_record") { invoke(ticket) }
      assert_response :ok
      assert_equal content, response.body
      assert_operator checks, :<, 80
      assert peer.value
    end
  end

  test "slow provider headers emit SSE keepalives before data arrives" do
    lease = start_inference
    content = "data: {\"choices\":[{}]}\n\ndata: [DONE]\n\n"
    original = InferenceStream::KEEPALIVE_INTERVAL
    silence_warnings { InferenceStream.const_set(:KEEPALIVE_INTERVAL, 0.2) }
    with_model(lease, content, before_headers: -> { sleep 0.55 }) do |ticket, peer|
      invoke(ticket)
      assert_response :ok
      assert_includes response.body, ": keepalive\n\n"
      assert response.body.end_with?(content)
      assert_equal "completed", InferenceCall.sole.outcome
      assert peer.value
    end
  ensure
    silence_warnings { InferenceStream.const_set(:KEEPALIVE_INTERVAL, original) } if original
  end

  test "idle timeout aborts a silently stalled upstream stream" do
    assert_operator InferenceStream::IDLE_TIMEOUT, :<=, 120,
      "InferenceStream::IDLE_TIMEOUT (#{InferenceStream::IDLE_TIMEOUT}s) must be <= 120s so stalled upstream calls fail fast and retry"
    lease = start_inference
    original_idle = InferenceStream::IDLE_TIMEOUT
    silence_warnings { InferenceStream.const_set(:IDLE_TIMEOUT, 0.6) }
    with_model(lease, "data: {\"choices\":[{}]}\n\ndata: [DONE]\n\n", before_headers: -> { sleep 3 }) do |ticket, _peer|
      Timeout.timeout(6) { invoke(ticket) }
      assert_error 502, "inference_unavailable"
      assert_equal "upstream_error", InferenceCall.sole.outcome
    end
  ensure
    silence_warnings { InferenceStream.const_set(:IDLE_TIMEOUT, original_idle) } if original_idle
  end

  test "canceling a pending TCP connect closes the underlying socket" do
    connection = InferenceStream::Connection.new(URI("https://model.invalid"), addresses: [HTTPX::Resolver::Entry.new("127.0.0.1")])
    client, peer = Socket.pair(:UNIX, :STREAM, 0)
    connection.io.instance_variable_set(:@io, client)
    connection.force_close(true)
    assert client.closed?
    assert_nil peer.read_nonblock(1, exception: false)
  ensure
    client&.close
    peer&.close
  end

  test "periodic lease checks do not postpone the TLS handshake deadline" do
    lease = start_inference
    server = TCPServer.new("127.0.0.1", 0)
    ticket = model_ticket(lease, server, "https")
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    Timeout.timeout(9) { invoke(ticket) }
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    assert_error 502, "inference_unavailable"
    assert_in_delta 5, elapsed, 1.5
    assert_equal "upstream_error", InferenceCall.sole.outcome
    socket = server.accept_nonblock
    assert_not_empty Timeout.timeout(1) { socket.read }
  ensure
    socket&.close
    server&.close
  end

  test "revocation while waiting for provider headers does not become an upstream failure" do
    lease = start_inference
    with_model(lease, nil, before_headers: -> { lease.update!(status: "stopping") }) do |ticket, peer|
      invoke(ticket)
      assert_error 502, "inference_unavailable"
      assert peer.value
      assert_equal "revoked", InferenceCall.sole.outcome
    end
  end

  test "a provider failure, including an empty stream, closes without disclosing or retrying" do
    lease = start_inference
    ["", "data: {\"error\":{\"message\":\"private provider detail\"}}\n\ndata: [DONE]\n\n"].each do |payload|
      with_model(lease, payload, stalled: !payload.empty?) do |ticket, peer|
        invoke(ticket)
        assert_error 502, "inference_unavailable"
        assert_equal "upstream_error", InferenceCall.order(:id).last.outcome
        assert peer.value
      end
    end
  end

  test "suspending during an idle provider stream closes the connection before another event" do
    lease = start_inference
    with_model(lease, "data: {\"choices\":[{}]}\n\n", stalled: true) do |ticket, peer|
      stream = InferenceStream.reserve(BrokerSettings.current, "chat/completions", ticket, "local/model")
      begin
        assert stream.open({"stream" => true, "messages" => []})
        provider_status("suspended")
        stop(lease)
        assert_response :ok
        assert peer.value
        assert_raises(IOError) { stream.each { flunk "revoked data was delivered" } }
        assert_equal "revoked", InferenceCall.sole.outcome
      ensure
        stream.close
      end
    end
  end

  test "disconnecting after the first event immediately releases provider and stream capacity" do
    lease = start_inference
    with_model(lease, "data: {\"choices\":[{}]}\n\n", stalled: true) do |ticket, peer|
      stream = InferenceStream.reserve(BrokerSettings.current, "chat/completions", ticket, "local/model")
      assert stream.open({"stream" => true, "messages" => []})
      assert_raises(Errno::EPIPE) { stream.each { raise Errno::EPIPE } }
      assert peer.value
      assert_equal "interrupted", InferenceCall.sole.outcome
      assert_empty InferenceStream::SLOTS
    ensure
      stream&.close
    end
  end

  test "tickets are rechecked after waiting for the SQLite writer" do
    lease = start_inference
    exchange(proof(lease))
    ticket = response.parsed_body.fetch("ticket")
    db = SQLite3::Database.new(ActiveRecord::Base.connection_db_config.database)
    db.execute("BEGIN IMMEDIATE")
    worker = Thread.new do
      InferenceCall.consume!(BrokerSettings.current, "chat/completions", ticket, "local/model")
    rescue InferenceCall::Forbidden
      :denied
    end
    sleep 0.15
    travel 16.seconds
    db.execute("ROLLBACK")
    assert_equal :denied, worker.value
    assert_nil InferenceCall.sole.forwarded_at
  ensure
    db&.close
    worker&.join
  end

  test "premature EOF and cross-protocol terminal events cannot indicate success" do
    parser = InferenceEvents.new("chat/completions")
    parser.feed("data: {\"choices\":[{}]}\n\n") { }
    refute parser.complete?
    assert_raises(InferenceStream::Interrupted) { parser.feed("data: {\"type\":\"message_stop\"}\n\n") { } }
    parser = InferenceEvents.new("messages")
    assert_raises(JSON::ParserError) { parser.feed("data: [DONE]\n\n") { } }
  end

  test "a model ticket does not survive gateway rotation, route revocation or suspension" do
    lease = start_inference
    exchange(proof(lease))
    ticket = response.parsed_body.fetch("ticket")
    old_gateway = @env.fetch("BROKER_GATEWAY_TOKEN")
    @env["BROKER_GATEWAY_TOKEN"] = SecureRandom.hex(32)
    configure
    invoke(ticket)
    assert_error 403, "inference_not_authorized"
    @env["BROKER_GATEWAY_TOKEN"] = old_gateway

    old_key = @env.delete("BROKER_ROUTE_PI_API_API_KEY")
    configure
    invoke(ticket)
    assert_error 403, "inference_not_authorized"
    @env["BROKER_ROUTE_PI_API_API_KEY"] = old_key
    configure
    provider_status("suspended")
    stop(lease)
    assert_response :ok
    invoke(ticket)
    assert_error 403, "inference_not_authorized"
    exchange(proof(lease))
    assert_error 403, "inference_not_authorized"
    assert_nil InferenceCall.sole.forwarded_at
  end

  test "separate encrypted identity, exact retry, confirmed suspension and fresh pane access" do
    token = hosted
    @provider.replies << ->(_) { [nil, nil] }
    place(token)
    assert_error 502, "provisioner_unconfirmed"
    original = @provider.requests.pop(true)
    assert_equal "/v1/harnesses", original.path
    lease = HarnessLease.sole
    assert_equal "reserved", lease.status
    assert_not_includes lease.signed_lease, lease.token(BrokerSettings.current, "model")
    grant = CompactJws.verify(original.body.fetch("lease"), @runtime_key, type: "ap-harness+jwt")
    assert_equal %w[aud compartment cpus exp harness iat interface jti memory_mib model_id project sandbox_id sealed session_id sub],
      grant.keys.sort
    assert_nil grant["sandbox_id"]
    assert_equal ["lab-runtime", lease.harness_id, @session_id, "pi", "rpc", "local/model", 1, 1536],
      grant.values_at("aud", "sub", "session_id", "harness", "interface", "model_id", "cpus", "memory_mib")
    secrets = decrypt(grant)
    assert_equal %w[files generation model_token pane_token repository], secrets.keys.sort
    assert_includes secrets.dig("files", "runtime-env.md").to_s, "<runtime_environment>"
    assert_equal 1, secrets.fetch("generation")
    assert_raises(OpenSSL::Cipher::CipherError) { decrypt(grant.merge("sub" => SecureRandom.hex(16))) }
    provider_status("running")
    place(token)
    assert_response :ok
    assert_equal original.body, @provider.requests.pop(true).body
    assert_nil lease.reload.signed_lease
    assert_equal secrets.fetch("pane_token"), response.parsed_body.fetch("pane_token")
    refute_includes response.body, secrets.fetch("model_token")
    place(token)
    assert_response :ok
    assert @provider.requests.empty?
    place(hosted("resume_from" => lease.harness_id))
    assert_error 409, "operation_conflict"

    provider_status("running")
    stop(lease)
    assert_response :ok
    assert_equal({"status" => "stopping", "harness_id" => lease.harness_id}, response.parsed_body)
    stop_grant = @provider.requests.pop(true)
    assert_equal "/v1/harnesses/#{lease.harness_id}/suspend", stop_grant.path
    assert_equal lease.harness_id, CompactJws.verify(stop_grant.body.fetch("lease"), @runtime_key, type: "ap-harness-suspend+jwt")["sub"]
    provider_status("suspended")
    get "/v1/harnesses/#{lease.harness_id}", headers: headers
    assert_response :ok
    assert_equal "suspended", response.parsed_body.fetch("status")
    @provider.requests.pop(true)
    @env["BROKER_MAX_MEMORY_MIB"] = "4096"
    configure
    provider_status("running")
    place(hosted("resume_from" => lease.harness_id, "interface" => "tui"))
    assert_response :ok
    refute_equal secrets.fetch("pane_token"), response.parsed_body.fetch("pane_token")
    second = @provider.requests.pop(true).body.fetch("lease")
    assert_equal 2, decrypt(CompactJws.verify(second, @runtime_key, type: "ap-harness+jwt")).fetch("generation")
    assert_empty SandboxLease.all
  end

  test "a session may use only its own running sandbox on the configured host" do
    submit(workspace_launch(@session_id))
    id = response.parsed_body.fetch("sandbox_id")
    @provider.requests.pop(true)
    place(hosted("session_id" => SecureRandom.hex(16), "sandbox_id" => id))
    assert_error 403, "launch_not_authorized"
    place(hosted("sandbox_id" => SecureRandom.hex(16)))
    assert_error 403, "launch_not_authorized"
    assert @provider.requests.empty?
    provider_status("starting")
    place(hosted("sandbox_id" => id, "harness" => "claude", "interface" => "stream-json", "model_id" => "claude-test"))
    assert_response :ok
    refute response.parsed_body.key?("pane_token")
    grant = CompactJws.verify(@provider.requests.pop(true).body.fetch("lease"), @runtime_key, type: "ap-harness+jwt")
    secrets = decrypt(grant)
    assert_equal BrokerSettings.current.workspace_token(@session_id, id), secrets.fetch("workspace_token")
    assert_equal 5, secrets.except("generation", "repository", "files", "mcp_tokens", "mcp_servers").values.uniq.size
    assert secrets.dig("mcp_tokens", "sandbox")&.start_with?("ap_mcp_")
    refute_includes response.body, secrets.fetch("tool_token")
    assert_equal 1, SandboxLease.count
  end

  test "a wake authorizes the live harness and a later harness receives only the new placement credential" do
    @env.merge!("BROKER_MAX_MEMORY_MIB" => "4096", "BROKER_MAX_CPUS" => "4")
    configure
    submit(workspace_launch(@session_id))
    id = response.parsed_body.fetch("sandbox_id")
    @provider.requests.pop(true)
    provider_status("starting")
    place(hosted("sandbox_id" => id, "lease_seconds" => 60))
    first = payload(@provider.requests.pop(true).body.fetch("lease"))
    original = decrypt(first)
    @provider.replies << ->(_) { reply(id, "suspended") }
    lifecycle(id, "suspend", @session_id)
    assert_response :ok
    @provider.requests.pop(true)
    provider_status("starting")
    submit(workspace_launch(@session_id, id))
    assert_error 409, "operation_conflict"
    assert_equal "GET", @provider.requests.pop(true).method
    assert_equal 1, SandboxLease.count
    provider_status("running")
    submit(workspace_launch(@session_id, id))
    assert_response :ok
    assert_equal "GET", @provider.requests.pop(true).method
    wake = payload(@provider.requests.pop(true).body.fetch("lease"))
    mac = OpenSSL::HMAC.digest("SHA512", original.fetch("handoff_key"), "ap-workspace-v1:#{wake.fetch('sub')}")
    credential = Base64.urlsafe_encode64(mac, padding: false)
    assert_equal Digest::SHA256.hexdigest(credential), wake.dig("workspace", "token_sha256")
    refute_equal original.fetch("workspace_token"), credential
    refute_includes JSON.generate(wake), credential
    first_lease = HarnessLease.find_by!(harness_id: first.fetch("sub"))
    provider_status("suspended")
    stop(first_lease)
    assert_response :ok
    @provider.requests.pop(true)
    provider_status("running")
    place(hosted("sandbox_id" => wake.fetch("sub"), "resume_from" => first.fetch("sub")))
    assert_response :ok
    replacement = decrypt(payload(@provider.requests.pop(true).body.fetch("lease")))
    assert_equal credential, replacement.fetch("workspace_token")
    refute_equal original.fetch("handoff_key"), replacement.fetch("handoff_key")
  end

  test "rejects oversized or malformed placement replies without exposing them" do
    token = hosted
    [200, 500].each do |code|
      @provider.replies << ->(_) { ["#{code} Test", "untrusted" * 3000] }
      place(token)
      assert_error 502, "provisioner_unconfirmed"
      assert_equal "identity", @provider.requests.pop(true).headers["accept-encoding"]
      assert_equal "reserved", HarnessLease.sole.status
    end
  end

  test "hosted scope limits are enforced before signing" do
    %w[BROKER_PROJECT BROKER_COMPARTMENT].each do |name|
      assert_raises(ArgumentError) { BrokerSettings.new(@env.merge(name => "x" * 257)) }
      assert_raises(ArgumentError) { BrokerSettings.new(@env.merge(name => "\u00a0")) }
      assert BrokerSettings.new(@env.merge(name => "x" * 256))
    end
  end

  test "contradictory starting evidence cannot refresh a running pane token" do
    provider_status("running")
    place(hosted)
    assert_response :ok
    lease = HarnessLease.sole
    provider_status("starting")
    get "/v1/harnesses/#{lease.harness_id}", headers: headers
    assert_error 502, "provisioner_unconfirmed"
    assert_equal "running", lease.reload.status
    provider_status("running")
    get "/v1/harnesses/#{lease.harness_id}", headers: headers
    assert_response :ok
    assert response.parsed_body.key?("pane_token")
  end

  test "TLS placement requests offer only the bounded HTTP protocol" do
    server = TCPServer.new("127.0.0.1", 0)
    @env["BROKER_PROVISIONER_URL"] = "https://127.0.0.1:#{server.local_address.ip_port}"
    configure
    tls = OpenSSL::SSL::SSLContext.new
    tls.key = key = OpenSSL::PKey::RSA.generate(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.subject = cert.issuer = OpenSSL::X509::Name.parse("/CN=localhost")
    cert.public_key = key.public_key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 60
    cert.sign(key, OpenSSL::Digest.new("SHA256"))
    tls.cert = cert
    offered = Queue.new
    tls.alpn_select_cb = ->(protocols) { offered << protocols; "http/1.1" }
    peer = Thread.new do
      OpenSSL::SSL::SSLServer.new(server, tls).accept.close
    rescue OpenSSL::SSL::SSLError
      nil
    end
    place(hosted)
    assert_error 502, "provisioner_unconfirmed"
    assert_equal ["http/1.1"], offered.pop(timeout: 3)
  ensure
    server&.close
    peer&.kill
    peer&.join
  end

  test "the expiration task removes sealed bootstrap material without releasing the operation ID" do
    token = hosted
    @provider.replies << ->(_) { [nil, nil] }
    place(token)
    assert_error 502, "provisioner_unconfirmed"
    lease = HarnessLease.sole
    assert_not_nil lease.signed_lease
    travel 301.seconds
    Rails.application.load_tasks unless Rake::Task.task_defined?("broker:expire_leases")
    capture_io { Rake::Task["broker:expire_leases"].execute }
    assert_nil lease.reload.signed_lease
    place(token)
    assert_response :ok
    assert_equal({"harness_id" => lease.harness_id, "status" => "expired"}, response.parsed_body)
    assert_equal 1, @provider.requests.size
  end

  test "refuses unauthorized routes, signatures and stale lifecycle authority" do
    post "/v1/harnesses", params: {launch: hosted}, as: :json
    assert_error 401, "unauthorized"
    [launch, hosted("compartment" => "other"), hosted("model_id" => "unapproved"), hosted("lease_seconds" => 3601),
      hosted("harness" => "other"), hosted("interface" => "stream-json"), hosted("extra" => true),
      hosted("resume_from" => SecureRandom.hex(16)), hosted("exp" => Time.now.to_i - 1)].each do |token|
      place(token)
      assert_error 403, "launch_not_authorized"
    end
    assert @provider.requests.empty?
    provider_status("running")
    place(hosted)
    assert_response :ok
    lease = HarnessLease.sole
    stop(lease, "session_id" => SecureRandom.hex(16))
    assert_error 403, "launch_not_authorized"
    stop(lease, "exp" => Time.now.to_i + 70)
    assert_error 403, "launch_not_authorized"
    travel 301.seconds
    provider_status("running")
    get "/v1/harnesses/#{lease.harness_id}", headers: headers
    assert_response :ok
    assert_equal "running", response.parsed_body["status"]
    assert_equal lease.harness_id, response.parsed_body["harness_id"]
    assert response.parsed_body["pane_token"].present?
  end

  test "multiple concurrent harness and sandbox leases exceeding aggregate bounds are all allowed" do
    3.times do
      provider_status("running")
      place(hosted("session_id" => SecureRandom.hex(16)))
      assert_response :ok
    end
    submit(launch({"cpus" => 2, "memory_mib" => 2048}))
    assert_response :ok
    assert_equal 3, HarnessLease.count
    assert_equal 1, SandboxLease.count
  end

  test "POST /v1/harnesses/:id/suspend is idempotent for already stopped leases" do
    provider_status("running")
    place(hosted)
    assert_response :ok
    lease = HarnessLease.sole
    @provider.requests.pop(true)

    %w[suspended exited expired].each do |terminal_status|
      lease.update_columns(status: terminal_status)
      stop(lease)
      assert_response :ok
      assert_equal terminal_status, response.parsed_body.fetch("status")
      assert_equal lease.harness_id, response.parsed_body.fetch("harness_id")
      assert @provider.requests.empty?
    end
  end

  test "authorized cross-harness handoff launches replacement harness on same session and wakes preserved workspace disk" do
    @env.merge!("BROKER_MAX_MEMORY_MIB" => "4096", "BROKER_MAX_CPUS" => "4")
    configure
    provider_status("running")
    place(hosted("workspace_seconds" => 300))
    assert_response :ok
    first = HarnessLease.sole
    @provider.requests.pop(true)

    demand(first, first.token(BrokerSettings.current, "demand"))
    assert_response :ok
    first_ws = SandboxLease.current_workspace(@session_id)
    assert_not_nil first_ws
    @provider.requests.pop(true)

    first.update_columns(status: "suspended")
    first_ws.update_columns(status: "suspended")

    place(hosted("resume_from" => first.harness_id, "harness" => "claude", "interface" => "stream-json",
      "model_id" => "claude-test", "workspace_seconds" => 300))
    assert_error 403, "launch_not_authorized"

    provider_status("running")
    place(hosted("resume_from" => first.harness_id, "harness" => "claude", "interface" => "stream-json",
      "model_id" => "claude-test", "workspace_seconds" => 300, "handoff" => true))
    assert_response :ok
    replacement_id = response.parsed_body.fetch("harness_id")
    refute_equal first.harness_id, replacement_id
    replacement = HarnessLease.find_by!(harness_id: replacement_id)
    assert_equal "claude", replacement.harness
    assert_equal "claude-test", replacement.model_id
    assert_equal @session_id, replacement.session_id
    @provider.requests.pop(true)

    demand(replacement, replacement.token(BrokerSettings.current, "demand"), after: first_ws.sandbox_id)
    assert_response :ok
    assert_equal first_ws.sandbox_id, response.parsed_body.fetch("resume_from")
    woken = SandboxLease.find_by!(sandbox_id: response.parsed_body.fetch("sandbox_id"))
    assert_equal first_ws.workspace_id, woken.workspace_id
    assert_equal replacement.harness_id, woken.bound_harness_id
  end

  private

  def model_ticket(lease, server, scheme)
    path = InferenceCall::ROUTES.fetch(lease.harness)
    route_env_key = lease.harness == "claude" ? "BROKER_ROUTE_CLAUDE_API_UPSTREAM_URL" : "BROKER_ROUTE_PI_API_UPSTREAM_URL"
    @env[route_env_key] = "#{scheme}://127.0.0.1:#{server.local_address.ip_port}/v1/#{path}"
    configure
    exchange(proof(lease))
    response.parsed_body.fetch("ticket")
  end

  def with_model(lease, content, stalled: false, before_headers: nil, expected: nil)
    expected ||= if lease.harness == "claude"
      {"x-api-key" => @claude_api_key, "anthropic-version" => "2023-06-01"}
    else
      {"authorization" => "Bearer #{@pi_api_key}"}
    end
    server = TCPServer.new("127.0.0.1", 0)
    ticket = model_ticket(lease, server, "http")
    peer = Thread.new do
      socket = server.accept
      begin
        head = +""
        head << socket.gets until head.end_with?("\r\n\r\n")
        credentials = head.scan(/^(authorization|x-api-key|x-agent-plane-ticket|anthropic-version): ([^\r\n]+)/i)
        raise "wrong credentials" unless credentials.size == expected.size && credentials.to_h.transform_keys(&:downcase) == expected
        data = JSON.parse(socket.read(Integer(head[/content-length: (\d+)/i, 1])))
        before_headers&.call
        if content
          length = content.bytesize + (stalled ? 1024 : 0)
          socket.write("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: #{length}\r\nConnection: close\r\n\r\n#{content}")
        end
        raise "provider socket not closed" unless socket.wait_readable(6) && socket.read(1).nil?
        data
      ensure
        socket.close
      end
    end
    Timeout.timeout(10) { yield ticket, peer }
  ensure
    server&.close
    peer&.kill
    peer&.join
  end

  def start_inference(overrides = {}, pi_api_key: "test-pi-key-#{SecureRandom.hex(16)}", claude_api_key: "test-claude-key-#{SecureRandom.hex(16)}")
    @pi_api_key = pi_api_key
    @claude_api_key = claude_api_key
    @inference_catalog_dir ||= Dir.mktmpdir("harnesses-test-catalog-")
    FileUtils.mkdir_p(File.join(@inference_catalog_dir, "templates"))
    File.write(File.join(@inference_catalog_dir, "routes.yml"), <<~YAML)
      pi-api:
        provider: openai
        billing: api_key
        priority: 10
        inference_policies: [unrestricted]
        allowed_harnesses: [pi]
      claude-api:
        provider: anthropic
        billing: api_key
        priority: 10
        inference_policies: [unrestricted]
        allowed_harnesses: [claude]
    YAML
    File.write(File.join(@inference_catalog_dir, "models.yml"), <<~YAML)
      models:
        - id: local/model
          upstream_model: upstream-model
          route: pi-api
          harnesses: [pi]
        - id: claude-test
          upstream_model: upstream-model
          route: claude-api
          harnesses: [claude]
    YAML
    File.write(File.join(@inference_catalog_dir, "projects.yml"), <<~YAML)
      projects:
        - name: example
          compartment: lab
          inference_policy: unrestricted
          default_template: default
          repositories:
            - git/git
    YAML
    File.write(File.join(@inference_catalog_dir, "templates", "default.yml"), <<~YAML)
      name: default
      scope: reusable
      inference_policy: unrestricted
      harnesses: [pi, claude]
      default_model: local/model
      model_set: ["*"]
      allowed_routes: [pi-api, claude-api]
    YAML
    @env.merge!(
      "BROKER_CATALOG_PATH" => @inference_catalog_dir,
      "BROKER_GATEWAY_TOKEN" => SecureRandom.hex(32),
      "BROKER_SESSION_REQUEST_LIMIT" => "2",
      "BROKER_ROUTE_PI_API_API_KEY" => @pi_api_key,
      "BROKER_ROUTE_PI_API_UPSTREAM_URL" => "https://model.invalid/v1/chat/completions",
      "BROKER_ROUTE_CLAUDE_API_API_KEY" => @claude_api_key,
      "BROKER_ROUTE_CLAUDE_API_UPSTREAM_URL" => "https://model.invalid/v1/messages"
    )
    configure
    InferenceCall.delete_all
    provider_status("running")
    place(hosted(overrides))
    assert_response :ok
    HarnessLease.sole
  end

  def proof(lease, issued: Time.now.to_i, purpose: "model")
    nonce = SecureRandom.hex(16)
    route = InferenceCall::ROUTES.fetch(lease.harness)
    msg = ["ap-model-request-v1", lease.harness_id, route, lease.model_id, issued, nonce].join("\n")
    key = lease.token(BrokerSettings.current, purpose)
    signature = OpenSSL::HMAC.hexdigest("SHA256", key, msg)
    {harness_id: lease.harness_id, route: route, model: lease.model_id, proof: "v1.#{issued}.#{nonce}.#{signature}"}
  end

  def exchange(body, token: @env.fetch("BROKER_GATEWAY_TOKEN"))
    post "/v1/inference/exchange", params: JSON.generate(body), headers: headers(token)
  end

  def invoke(ticket, route: "chat/completions", model: "local/model")
    post "/v1/inference/#{route}", params: JSON.generate(model: model, stream: true, messages: []),
      headers: headers(@env.fetch("BROKER_GATEWAY_TOKEN")).merge("X-Agent-Plane-Ticket" => ticket)
  end

  def bindings
    payload(launch).slice("aud", "project", "compartment", "policy_revision", "repository", "iat", "exp")
      .merge("session_id" => @session_id)
  end

  def handoff(tokens, id)
    mac = OpenSSL::HMAC.digest("SHA512", tokens.fetch("handoff_key"), "ap-workspace-v1:#{id}")
    Base64.urlsafe_encode64(mac, padding: false)
  end

  def hosted(overrides = {})
    claims = bindings.merge("jti" => SecureRandom.hex(16), "harness" => "pi", "interface" => "rpc",
      "model_id" => "local/model", "lease_seconds" => 300, "resume_from" => nil, "sandbox_id" => nil)
    CompactJws.sign(claims.merge(overrides), @operator, type: "ap-host+jwt")
  end

  def place(token)
    post "/v1/harnesses", params: JSON.generate(launch: token), headers: headers
  end

  def stop(lease, overrides = {})
    claims = bindings.merge("sub" => lease.harness_id, "exp" => Time.now.to_i + 30).merge(overrides)
    token = CompactJws.sign(claims, @operator, type: "ap-host-suspend+jwt")
    post "/v1/harnesses/#{lease.harness_id}/suspend", params: JSON.generate(launch: token), headers: headers
  end

  def provider_status(status)
    @provider.replies << lambda do |request|
      id = request.body ? payload(request.body.fetch("lease")).fetch("sub") : request.path.split("/").last
      ["200 OK", JSON.generate(harness_id: id, status: status)]
    end
  end

  def decrypt(grant)
    bytes = Base64.urlsafe_decode64(grant.fetch("sealed"))
    cipher = OpenSSL::Cipher.new("aes-256-gcm").decrypt
    cipher.key = [@host_key].pack("H*")
    cipher.iv = bytes.byteslice(0, 12)
    cipher.auth_tag = bytes.byteslice(-16, 16)
    cipher.auth_data = "ap-harness-v1:#{grant.fetch('aud')}:#{grant.fetch('sub')}"
    JSON.parse(cipher.update(bytes.byteslice(12...-16)) + cipher.final)
  end
end
