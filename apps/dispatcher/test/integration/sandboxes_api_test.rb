require "test_helper"

class SandboxesApiTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false
  setup { SandboxOperation.delete_all }
  teardown { SandboxOperation.delete_all }

  PATH = "/v1/sandboxes"
  WORKSPACES_PATH = "/v1/workspaces"
  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  SESSION_ID = "3" * 32
  NEXT_OPERATION_ID = "4" * 32
  NEXT_SANDBOX_ID = "5" * 32

  test "forwards the exact signed launch and service bearer to the Broker over a Unix socket" do
    with_broker(unix: true) do
      token = sign
      reply 200, sandbox("running")
      submit(token)
      assert_response :ok
      assert_equal sandbox("running"), response.parsed_body
      method, path, headers, body = @broker_requests.pop(true)
      assert_equal ["POST", PATH], [method, path]
      assert_equal "localhost", headers.fetch("host")
      assert_equal "Bearer #{BROKER_TOKEN}", headers.fetch("authorization")
      assert_equal "application/json", headers.fetch("content-type").split(";", 2).first
      assert_equal({"launch" => token}, JSON.parse(body))
      assert_equal Digest::SHA256.hexdigest(token), SandboxOperation.sole.launch_digest

      reply 200, sandbox("running")
      get "#{PATH}/#{SANDBOX_ID}", headers: AUTH
      assert_response :ok
      assert_equal sandbox_snapshot("running"), response.parsed_body
      method, path, headers = @broker_requests.pop(true)
      assert_equal ["GET", "#{PATH}/#{SANDBOX_ID}"], [method, path]
      assert_equal "Bearer #{BROKER_TOKEN}", headers.fetch("authorization")
    end
  end

  test "authenticates every endpoint and scopes inspect and list to owned records" do
    with_broker do
      post PATH, params: {launch: sign}, as: :json
      assert_response :unauthorized
      assert_equal "Bearer", response.headers["WWW-Authenticate"]
      get PATH, headers: {"Authorization" => "Bearer #{BROKER_TOKEN}"}
      assert_response :unauthorized
      get "#{PATH}/#{SANDBOX_ID}"
      assert_response :unauthorized

      settings = Rails.application.config.x.dispatcher
      SandboxOperation.create!(settings.launch_bindings.except("aud").merge(
        owner: "someone-else", broker_id: settings.broker_id, operation_id: OPERATION_ID,
        sandbox_id: SANDBOX_ID, launch_digest: "digest", status: "running"
      ))
      get "#{PATH}/#{SANDBOX_ID}", headers: AUTH
      assert_response :not_found
      assert_equal({"error" => "unknown_sandbox"}, response.parsed_body)
      get PATH, headers: AUTH
      assert_response :ok
      assert_equal "no-store", response.headers["Cache-Control"]
      assert_equal({"sandboxes" => []}, response.parsed_body)
      assert @broker_requests.empty?
    end
  end

  test "refuses malformed bodies and does not forward invalid or mismatched signed launches" do
    with_broker do
      post PATH, params: '{"launch":"a","launch":"b"}', headers: AUTH.merge("Content-Type" => "application/json")
      assert_response :bad_request
      post "#{PATH}?project=other", params: {launch: sign}, headers: AUTH, as: :json
      assert_response :bad_request
      post PATH, params: {launch: sign, project: "other"}, headers: AUTH, as: :json
      assert_response :bad_request

      now = Time.now.to_i
      claims = launch_claims(now)
      %w[aud project compartment policy_revision repository].each do |binding|
        submit(sign(claims.merge(binding => "mismatch")))
        assert_response :forbidden
      end
      [sign(claims, key: OpenSSL::PKey.generate_key("ED25519")), sign(claims, header: {alg: "none", typ: "JWT"}),
       sign(claims, header: '{"alg":"EdDSA","alg":"EdDSA","typ":"JWT"}'), sign(claims.merge("iat" => now + 10)),
       sign(launch_claims(now - 61)), sign(claims.merge("exp" => now + 301)), sign(claims.merge("command" => "bad\0command")),
       sign(claims.merge("cpus" => 1.0)), sign(claims.merge("jti" => "A" * 32)), "#{sign(claims)}="].each do |token|
        submit(token)
        assert_response :forbidden
      end
      assert_empty SandboxOperation.all
      assert @broker_requests.empty?
    end
  end

  test "accepts only an authenticated exact snapshot build launch within the command limits" do
    with_broker do
      now = Time.now.to_i
      claims = launch_claims(now).except("command").merge("snapshot" => "build")
      post PATH, params: {launch: sign(claims)}, as: :json
      assert_response :unauthorized

      invalid = [nil, false, true, "BUILD", {"build" => true}].map { |value| claims.merge("snapshot" => value) }
      invalid += %w[aud project compartment policy_revision repository].map { |key| claims.merge(key => "other") }
      invalid += [claims.merge("command" => nil), claims.merge("workspace" => workspace_claims.fetch("workspace")),
        claims.except("snapshot"), claims.merge("cpus" => 5), claims.merge("memory_mib" => 255),
        claims.merge("lease_seconds" => 3601), claims.merge("exp" => now), claims.merge("iat" => now + 10)]
      tokens = invalid.map { |payload| sign(payload) } + [sign(claims, key: OpenSSL::PKey.generate_key("ED25519")),
        sign(claims, header: {alg: "EdDSA", typ: "ap-snapshot+jwt"})]
      tokens.each do |token|
        submit(token)
        assert_response :forbidden
      end
      assert_empty SandboxOperation.all
      assert @broker_requests.empty?
    end
  end

  test "replays snapshot builds and records standalone output without allowing cancellation or workspace access" do
    with_broker do
      claims = launch_claims.except("command").merge("snapshot" => "build")
      token = sign(claims)
      reply nil
      submit(token)
      assert_response :bad_gateway
      assert_forwarded(PATH, token)
      assert_predicate SandboxOperation.sole, :snapshot_build?

      ActiveRecord::Base.connection_pool.disconnect!
      reset!
      travel 61.seconds do
        reply 200, sandbox("running")
        submit(token)
        assert_response :ok
        assert_equal sandbox("running"), response.parsed_body
        assert_forwarded(PATH, token)
        submit(sign)
        assert_response :conflict
        submit_lifecycle("cancel", signed_lifecycle("cancel", lifecycle_claims.except("session_id")))
        assert_response :forbidden
        submit_lifecycle("suspend", signed_lifecycle("suspend"))
        assert_response :forbidden
        get WORKSPACES_PATH, headers: AUTH
        assert_response :ok
        assert_empty response.parsed_body.fetch("workspaces")
        get "#{WORKSPACES_PATH}/#{SESSION_ID}/#{SANDBOX_ID}/previews", headers: AUTH
        assert_response :not_found
        assert @broker_requests.empty?

        output = sandbox("exited").merge("exit_code" => 0, "stdout" => "setup output", "stderr" => "")
        reply 200, output
        get "#{PATH}/#{SANDBOX_ID}", headers: AUTH
        assert_response :ok
        assert_equal sandbox_snapshot("exited").merge("exit_code" => 0, "stdout" => "setup output", "stderr" => ""), response.parsed_body
        get PATH, headers: AUTH
        assert_equal({"sandboxes" => [sandbox_snapshot("exited").merge("exit_code" => 0, "stdout" => "setup output", "stderr" => "")]}, response.parsed_body)
        assert_equal 1, SandboxOperation.count
      end
    end
  end

  test "retries the same operation after an unconfirmed request and reconnect, even after authorization expiry" do
    with_broker do
      token = sign
      reply nil
      submit(token)
      assert_response :bad_gateway
      assert_equal({"error" => "broker_unconfirmed"}, response.parsed_body)
      assert_nil SandboxOperation.sole.sandbox_id
      get PATH, headers: AUTH
      assert_equal({"sandboxes" => []}, response.parsed_body)

      ActiveRecord::Base.connection_pool.disconnect!
      reset!
      travel 61.seconds do
        reply 200, sandbox("running")
        submit(token)
        assert_response :ok
        assert_equal [token, token], 2.times.map { JSON.parse(@broker_requests.pop(true).last).fetch("launch") }
        submit(sign(launch_claims.merge("command" => "different")))
        assert_response :conflict
      end
      assert_equal 1, SandboxOperation.count
      assert_equal SANDBOX_ID, SandboxOperation.sole.sandbox_id
      assert @broker_requests.empty?
    end
  end

  test "recovers an unconfirmed workspace wake with the same signed launch after expiry for its owner" do
    with_broker do
      reply 200, sandbox("suspended")
      submit(sign(workspace_claims))
      assert_response :ok
      @broker_requests.pop(true)

      wake = sign(workspace_claims(resume_from: SANDBOX_ID).merge("jti" => NEXT_OPERATION_ID))
      reply nil
      submit(wake)
      assert_response :bad_gateway
      assert_forwarded(PATH, wake)
      pending = SandboxOperation.find_by!(operation_id: NEXT_OPERATION_ID)
      assert_nil pending.sandbox_id

      ActiveRecord::Base.connection_pool.disconnect!
      reset!
      travel 61.seconds do
        pending.update!(owner: "someone-else")
        submit(wake)
        assert_response :forbidden
        assert_equal "someone-else", pending.reload.owner
        assert @broker_requests.empty?
        pending.update!(owner: "operator")

        receipt = {"sandbox_id" => NEXT_SANDBOX_ID, "status" => "expired"}
        reply 200, receipt
        submit(wake)
        assert_response :ok
        assert_equal receipt, response.parsed_body
        assert_forwarded(PATH, wake)
        assert_equal "operator", pending.reload.owner
        assert_equal NEXT_SANDBOX_ID, pending.sandbox_id
        assert_equal 2, SandboxOperation.count

        get WORKSPACES_PATH, headers: AUTH
        assert_response :ok
        assert_includes response.parsed_body.fetch("workspaces"),
          receipt.merge(registry_fields(session_id: SESSION_ID), "session_id" => SESSION_ID, "resume_from" => SANDBOX_ID)
      end
    end
  end

  test "records exited output and preserves it after a stale launch reply and expiry" do
    with_broker do
      token = sign
      reply 200, sandbox("exited")
      submit(token)
      assert_response :ok
      assert_equal sandbox("exited"), response.parsed_body

      output = {"exit_code" => 17, "stdout" => "hello\n", "stderr" => "bad\n"}
      reply 200, sandbox("exited").merge(output, "ignored" => "internal")
      get "#{PATH}/#{SANDBOX_ID}", headers: AUTH
      assert_response :ok
      assert_equal sandbox_snapshot("exited").merge(output), response.parsed_body

      reply 200, sandbox("running")
      submit(token)
      assert_response :ok
      assert_equal sandbox("exited"), response.parsed_body
      ActiveRecord::Base.connection_pool.disconnect!
      reset!
      get PATH, headers: AUTH
      assert_equal({"sandboxes" => [sandbox_snapshot("exited").merge(output)]}, response.parsed_body)

      reply 200, sandbox("expired")
      get "#{PATH}/#{SANDBOX_ID}", headers: AUTH
      assert_response :ok
      assert_equal sandbox_snapshot("exited").merge(output), response.parsed_body
      assert_equal output, SandboxOperation.sole.output
      get PATH, headers: AUTH
      assert_equal({"sandboxes" => [sandbox_snapshot("exited").merge(output)]}, response.parsed_body)
    end
  end

  test "delayed command output supersedes provisional lease expiry" do
    with_broker do
      reply 200, sandbox("running")
      submit(sign)
      reply 200, sandbox("expired")
      get "#{PATH}/#{SANDBOX_ID}", headers: AUTH
      assert_equal sandbox_snapshot("expired"), response.parsed_body
      completion = sandbox("exited").merge("exit_code" => 7, "stdout" => "done", "stderr" => "")
      reply 200, completion
      get "#{PATH}/#{SANDBOX_ID}", headers: AUTH
      assert_equal sandbox_snapshot("exited").merge("exit_code" => 7, "stdout" => "done", "stderr" => ""), response.parsed_body
      get PATH, headers: AUTH
      assert_equal({"sandboxes" => [sandbox_snapshot("exited").merge("exit_code" => 7, "stdout" => "done", "stderr" => "")]}, response.parsed_body)
    end
  end

  test "passes through documented Broker launch errors and rejects unexpected replies" do
    with_broker do
      token = sign
      {400 => "invalid_request", 401 => "unauthorized", 403 => "launch_not_authorized", 409 => "capacity_exhausted", 502 => "provisioner_unconfirmed"}.each do |status, code|
        reply status, {"error" => code}
        submit(token)
        assert_response status
        assert_equal({"error" => code}, response.parsed_body)
      end
      reply 200, sandbox("invented")
      submit(token)
      assert_response :bad_gateway
      assert_nil SandboxOperation.sole.sandbox_id

      reply 200, sandbox("running")
      submit(token)
      assert_response :ok
      reply 200, sandbox("exited")
      get "#{PATH}/#{SANDBOX_ID}", headers: AUTH
      assert_response :bad_gateway
      reply 200, sandbox("running").merge("sandbox_id" => "3" * 32)
      get "#{PATH}/#{SANDBOX_ID}", headers: AUTH
      assert_response :bad_gateway
      assert_nil SandboxOperation.sole.output
    end
  end

  test "standalone placements can start without accepting workspace states or regressing after launch" do
    with_broker do
      token = sign
      %w[suspended archived].each do |status|
        reply 200, sandbox(status)
        submit(token)
        assert_response :bad_gateway
        assert_nil SandboxOperation.sole.status
      end
      reply 200, sandbox("starting")
      submit(token)
      assert_response :ok
      assert_equal sandbox("starting"), response.parsed_body

      %w[starting running starting].zip(%w[starting running running]) do |status, expected|
        reply 200, sandbox(status)
        get "#{PATH}/#{SANDBOX_ID}", headers: AUTH
        assert_response :ok
        assert_equal sandbox_snapshot(expected), response.parsed_body
      end
      assert_equal "running", SandboxOperation.sole.status
      %w[suspended archived].each do |status|
        reply 200, sandbox(status)
        get "#{PATH}/#{SANDBOX_ID}", headers: AUTH
        assert_response :bad_gateway
        assert_equal "running", SandboxOperation.sole.status
      end
    end
  end

  test "records a primary workspace and wakes it with a fresh launch without exposing credentials" do
    with_broker do
      primary = sign(workspace_claims)
      reply 200, sandbox("starting").merge("session_id" => "untrusted", "identity_token" => "secret")
      submit(primary)
      assert_response :ok
      assert_equal sandbox("starting"), response.parsed_body
      assert_forwarded(PATH, primary)

      reply 200, sandbox("running").merge("session_id" => "untrusted", "resume_from" => SANDBOX_ID, "stdout" => "discard")
      get "#{PATH}/#{SANDBOX_ID}", headers: AUTH
      assert_response :ok
      assert_equal sandbox_snapshot("running", session_id: SESSION_ID).merge("session_id" => SESSION_ID, "resume_from" => nil), response.parsed_body
      @broker_requests.pop(true)

      suspend = signed_lifecycle("suspend")
      reply 200, sandbox("suspended").merge("identity_token" => "secret")
      submit_lifecycle("suspend", suspend)
      assert_response :ok
      assert_equal sandbox("suspended"), response.parsed_body
      assert_forwarded("#{PATH}/#{SANDBOX_ID}/suspend", suspend)

      wake_claims = workspace_claims(resume_from: SANDBOX_ID)
      submit(sign(wake_claims))
      assert_response :conflict
      assert_equal({"error" => "operation_conflict"}, response.parsed_body)
      assert @broker_requests.empty?

      wake = sign(wake_claims.merge("jti" => NEXT_OPERATION_ID))
      next_sandbox = {"sandbox_id" => NEXT_SANDBOX_ID, "status" => "starting"}
      reply 200, next_sandbox
      submit(wake)
      assert_response :ok
      assert_equal next_sandbox, response.parsed_body
      assert_forwarded(PATH, wake)

      reply 200, sandbox("starting")
      submit(primary)
      assert_response :ok
      assert_equal sandbox("suspended"), response.parsed_body
      assert_forwarded(PATH, primary)

      ActiveRecord::Base.connection_pool.disconnect!
      reset!
      get PATH, headers: AUTH
      assert_response :ok
      assert_equal({"sandboxes" => [
        sandbox_snapshot("suspended", session_id: SESSION_ID).merge("session_id" => SESSION_ID, "resume_from" => nil),
        next_sandbox.merge(registry_fields(session_id: SESSION_ID), "session_id" => SESSION_ID, "resume_from" => SANDBOX_ID)
      ]}, response.parsed_body)
      assert_equal Digest::SHA256.hexdigest(wake), SandboxOperation.find_by!(sandbox_id: NEXT_SANDBOX_ID).launch_digest

      output = {"exit_code" => 1, "stdout" => "out", "stderr" => "err"}
      exited = next_sandbox.merge("status" => "exited")
      reply 200, exited.merge(output)
      get "#{PATH}/#{NEXT_SANDBOX_ID}", headers: AUTH
      assert_response :ok
      assert_equal exited.merge(registry_fields(session_id: SESSION_ID), output, "session_id" => SESSION_ID, "resume_from" => SANDBOX_ID), response.parsed_body

      reply 200, exited.merge(output, "recover_from" => NEXT_SANDBOX_ID)
      get "#{PATH}/#{NEXT_SANDBOX_ID}", headers: AUTH
      assert_response :bad_gateway
      reply 200, exited.merge(output, "recover_from" => SANDBOX_ID)
      get "#{PATH}/#{NEXT_SANDBOX_ID}", headers: AUTH
      assert_response :ok
      assert_equal SANDBOX_ID, response.parsed_body.fetch("recover_from")
    end
  end

  test "rejects anything other than the exact workspace alternative and requires an owned matching prior placement to wake" do
    with_broker do
      claims = workspace_claims
      workspace = claims.fetch("workspace")
      [claims.merge("command" => "also present"), claims.except("workspace"), claims.merge("workspace" => nil),
       claims.merge("workspace" => workspace.except("resume_from")), claims.merge("workspace" => workspace.merge("session_id" => "A" * 32)),
       claims.merge("workspace" => workspace.merge("resume_from" => 123)),
       claims.merge("workspace" => workspace.merge("token" => "not accepted")), workspace_claims(resume_from: SANDBOX_ID)].each do |invalid|
        submit(sign(invalid))
        assert_response :forbidden
        assert_equal({"error" => "launch_not_authorized"}, response.parsed_body)
      end
      assert_empty SandboxOperation.all
      assert @broker_requests.empty?

      reply 200, sandbox("suspended")
      submit(sign(claims))
      assert_response :ok
      @broker_requests.pop(true)
      previous = SandboxOperation.sole
      wake = workspace_claims(resume_from: SANDBOX_ID).merge("jti" => NEXT_OPERATION_ID)
      submit(sign(wake.merge("workspace" => wake.fetch("workspace").merge("session_id" => "a" * 32))))
      assert_response :forbidden

      {owner: "someone-else", broker_id: "other-broker", project: "other-project", compartment: "other-compartment",
       policy_revision: "other-revision", repository: "other/repo", session_id: nil}.each do |field, other|
        original = previous[field]
        previous.update!(field => other)
        submit(sign(wake))
        assert_response :forbidden
        previous.update!(field => original)
      end
      assert_equal 1, SandboxOperation.count
      assert @broker_requests.empty?
    end
  end

  test "checks lifecycle type, signature, freshness, body, and recorded workspace bindings before forwarding" do
    with_broker do
      now = Time.now.to_i
      reply 200, sandbox("running")
      submit(sign(workspace_claims))
      assert_response :ok
      @broker_requests.pop(true)

      post "#{PATH}/#{SANDBOX_ID}/archive", params: {launch: signed_lifecycle("archive")}, as: :json
      assert_response :unauthorized
      assert_equal "Bearer", response.headers["WWW-Authenticate"]
      assert_equal "no-store", response.headers["Cache-Control"]
      post "#{PATH}/#{SANDBOX_ID}/archive", params: '{"launch":"a","launch":"b"}', headers: AUTH.merge("Content-Type" => "application/json")
      assert_response :bad_request
      post "#{PATH}/#{SANDBOX_ID}/archive?ignored=1", params: {launch: signed_lifecycle("archive")}, headers: AUTH, as: :json
      assert_response :bad_request

      claims = lifecycle_claims(now)
      %w[aud compartment policy_revision project repository session_id sub].each do |field|
        submit_lifecycle("archive", signed_lifecycle("archive", claims.merge(field => "mismatch")))
        assert_response :forbidden
      end
      [sign(claims), signed_lifecycle("suspend", claims), signed_lifecycle("archive", claims, key: OpenSSL::PKey.generate_key("ED25519")),
       signed_lifecycle("archive", claims.merge("jti" => OPERATION_ID)), signed_lifecycle("archive", claims.except("session_id")),
       signed_lifecycle("archive", claims.merge("iat" => now + 10)), signed_lifecycle("archive", claims.merge("iat" => now - 61)),
       signed_lifecycle("archive", claims.merge("iat" => now - 60, "exp" => now)),
       signed_lifecycle("archive", claims.merge("iat" => now.to_f))].each do |token|
        submit_lifecycle("archive", token)
        assert_response :forbidden
      end

      placement = SandboxOperation.sole
      placement.update!(project: "original-project")
      submit_lifecycle("archive", signed_lifecycle("archive"))
      assert_response :forbidden
      owner = placement.owner
      placement.update!(owner: "someone-else", project: claims.fetch("project"))
      submit_lifecycle("archive", signed_lifecycle("archive"))
      assert_response :not_found
      placement.update!(owner: owner, session_id: nil)
      submit_lifecycle("archive", signed_lifecycle("archive"))
      assert_response :forbidden
      assert @broker_requests.empty?
    end
  end

  test "defers lifecycle state conflicts to the broker and sanitizes lifecycle and workspace status replies" do
    with_broker do
      reply 200, sandbox("running")
      submit(sign(workspace_claims))
      assert_response :ok
      @broker_requests.pop(true)

      archive = signed_lifecycle("archive")
      reply 409, {"error" => "operation_conflict", "secret" => "not returned"}
      submit_lifecycle("archive", archive)
      assert_response :conflict
      assert_equal({"error" => "operation_conflict"}, response.parsed_body)
      assert_forwarded("#{PATH}/#{SANDBOX_ID}/archive", archive)
      assert_equal "running", SandboxOperation.sole.status

      reply 409, {"error" => "invalid_state"}
      submit_lifecycle("archive", archive)
      assert_response :bad_gateway
      assert_forwarded("#{PATH}/#{SANDBOX_ID}/archive", archive)

      reply 200, sandbox("exited")
      submit_lifecycle("archive", archive)
      assert_response :bad_gateway
      assert_forwarded("#{PATH}/#{SANDBOX_ID}/archive", archive)
      assert_equal "running", SandboxOperation.sole.status

      suspend = signed_lifecycle("suspend")
      reply 200, sandbox("archived")
      submit_lifecycle("suspend", suspend)
      assert_response :bad_gateway
      assert_forwarded("#{PATH}/#{SANDBOX_ID}/suspend", suspend)
      assert_equal "running", SandboxOperation.sole.status

      reply 200, sandbox("running")
      submit_lifecycle("suspend", suspend)
      assert_response :ok
      assert_equal sandbox("running"), response.parsed_body
      assert_forwarded("#{PATH}/#{SANDBOX_ID}/suspend", suspend)

      reply 200, sandbox("archived").merge("sandbox_id" => NEXT_SANDBOX_ID)
      submit_lifecycle("archive", archive)
      assert_response :bad_gateway
      assert_forwarded("#{PATH}/#{SANDBOX_ID}/archive", archive)
      assert_equal "running", SandboxOperation.sole.status

      reply 200, sandbox("archived").merge("stderr" => "not returned")
      submit_lifecycle("archive", archive)
      assert_response :ok
      assert_equal sandbox("archived"), response.parsed_body
      assert_forwarded("#{PATH}/#{SANDBOX_ID}/archive", archive)

      reply 200, sandbox("suspended")
      submit_lifecycle("suspend", suspend)
      assert_response :bad_gateway
      assert_equal({"error" => "broker_unconfirmed"}, response.parsed_body)
      assert_forwarded("#{PATH}/#{SANDBOX_ID}/suspend", suspend)

      get PATH, headers: AUTH
      assert_equal({"sandboxes" => [sandbox_snapshot("archived", session_id: SESSION_ID).merge("session_id" => SESSION_ID, "resume_from" => nil)]}, response.parsed_body)
    end
  end

  test "cancel requires an operator, a confirmed standalone placement and exact current bindings" do
    with_broker do
      now = Time.now.to_i
      claims = lifecycle_claims(now).except("session_id")
      token = signed_lifecycle("cancel", claims)
      path = "#{PATH}/#{SANDBOX_ID}/cancel"

      post path, params: {launch: token}, as: :json
      assert_response :unauthorized
      assert_equal "Bearer", response.headers["WWW-Authenticate"]
      post path, params: {launch: token, session_id: SESSION_ID}, headers: AUTH, as: :json
      assert_response :bad_request
      post path, params: "/* comment */#{JSON.generate(launch: token)}", headers: AUTH.merge("Content-Type" => "application/json")
      assert_response :bad_request
      submit_lifecycle("cancel", token)
      assert_response :not_found

      reply 200, sandbox("running")
      submit(sign(workspace_claims))
      assert_response :ok
      @broker_requests.pop(true)
      submit_lifecycle("cancel", token)
      assert_response :forbidden

      placement = SandboxOperation.sole
      placement.update!(session_id: nil, owner: "someone-else")
      submit_lifecycle("cancel", token)
      assert_response :not_found
      placement.update!(owner: "operator", project: "other-project")
      [token, signed_lifecycle("cancel", claims.merge("project" => "other-project"))].each do |mismatch|
        submit_lifecycle("cancel", mismatch)
        assert_response :forbidden
      end
      placement.update!(project: claims.fetch("project"))

      invalid_claims = %w[aud compartment policy_revision project repository sub].map { |key| claims.merge(key => "wrong") }
      invalid_claims.concat([
        claims.merge("session_id" => nil), claims.except("repository"),
        claims.merge("iat" => now - 61, "exp" => now - 1), claims.merge("exp" => now + 60),
        claims.merge("iat" => now + 30), claims.merge("iat" => now.to_f)
      ])
      invalid_tokens = invalid_claims.map { |invalid| signed_lifecycle("cancel", invalid) } + [
        signed_lifecycle("suspend", claims), signed_lifecycle("cancel", claims, key: OpenSSL::PKey.generate_key("ED25519")),
        signed_lifecycle("cancel", "/* comment */#{JSON.generate(claims)}")
      ]
      invalid_tokens.each do |invalid|
        submit_lifecycle("cancel", invalid)
        assert_response :forbidden
      end
      assert_equal 1, SandboxOperation.count
      assert @broker_requests.empty?
    end
  end

  test "cancel forwards the signed request and preserves terminal output across stale receipts" do
    with_broker(unix: true) do
      reply 200, sandbox("running")
      submit(sign)
      assert_response :ok
      @broker_requests.pop(true)
      token = signed_lifecycle("cancel", lifecycle_claims.except("session_id"))
      path = "#{PATH}/#{SANDBOX_ID}/cancel"

      reply 200, sandbox("running")
      submit_lifecycle("cancel", token)
      assert_response :ok
      assert_equal sandbox("running"), response.parsed_body
      assert_forwarded(path, token)
      assert_equal "running", SandboxOperation.sole.status

      reply 200, sandbox("exited")
      submit_lifecycle("cancel", token)
      assert_response :ok
      assert_equal sandbox("exited"), response.parsed_body
      assert_forwarded(path, token)
      assert_nil SandboxOperation.sole.output

      completion = sandbox("exited").merge("exit_code" => 17, "stdout" => "out", "stderr" => "err")
      expected_completion = sandbox_snapshot("exited").merge("exit_code" => 17, "stdout" => "out", "stderr" => "err")
      reply 200, completion
      get "#{PATH}/#{SANDBOX_ID}", headers: AUTH
      assert_response :ok
      assert_equal expected_completion, response.parsed_body
      @broker_requests.pop(true)

      reply 200, sandbox("running")
      submit_lifecycle("cancel", token)
      assert_response :ok
      assert_equal sandbox("exited"), response.parsed_body
      assert_forwarded(path, token)
      reply 200, sandbox("running")
      get "#{PATH}/#{SANDBOX_ID}", headers: AUTH
      assert_response :ok
      assert_equal expected_completion, response.parsed_body
      assert_equal 1, SandboxOperation.count
    end
  end

  test "cancel does not report running after GET observes lease expiry" do
    with_broker do
      reply 200, sandbox("running")
      submit(sign)
      assert_response :ok
      @broker_requests.pop(true)

      reply 200, sandbox("expired")
      get "#{PATH}/#{SANDBOX_ID}", headers: AUTH
      assert_response :ok
      assert_equal sandbox_snapshot("expired"), response.parsed_body
      @broker_requests.pop(true)

      token = signed_lifecycle("cancel", lifecycle_claims.except("session_id"))
      reply 200, sandbox("running")
      submit_lifecycle("cancel", token)
      assert_response :bad_gateway
      assert_equal({"error" => "broker_unconfirmed"}, response.parsed_body)
      assert_equal sandbox_snapshot("expired"), SandboxOperation.sole.snapshot
      assert_forwarded("#{PATH}/#{SANDBOX_ID}/cancel", token)
    end
  end

  test "cancel rejects non-200 or malformed Broker receipts before updating status" do
    with_broker do
      reply 200, sandbox("running")
      submit(sign)
      assert_response :ok
      @broker_requests.pop(true)
      token = signed_lifecycle("cancel", lifecycle_claims.except("session_id"))
      invalid = [sandbox("expired"), sandbox("suspended"), sandbox("exited").merge("stdout" => "not returned"),
        sandbox("exited").merge("sandbox_id" => NEXT_SANDBOX_ID), sandbox("exited").except("status"),
        %({"sandbox_id":"#{SANDBOX_ID}","status":"running","status":"exited"}), "/* comment */#{JSON.generate(sandbox("exited"))}"]

      ([[201, sandbox("exited")]] + invalid.map { |body| [200, body] }).each do |status, body|
        reply status, body
        submit_lifecycle("cancel", token)
        assert_response :bad_gateway
        assert_equal({"error" => "broker_unconfirmed"}, response.parsed_body)
        assert_equal sandbox_snapshot("running"), SandboxOperation.sole.snapshot
        assert_forwarded("#{PATH}/#{SANDBOX_ID}/cancel", token)
      end
    end
  end

  test "workspace discovery pages only confirmed owned workspace metadata without querying Broker" do
    with_broker do
      get WORKSPACES_PATH
      assert_response :unauthorized
      assert_equal "Bearer", response.headers["WWW-Authenticate"]

      configuration = Rails.application.config.x.dispatcher
      defaults = configuration.launch_bindings.except("aud").merge(
        owner: "operator", broker_id: configuration.broker_id, launch_digest: "digest", status: "exited",
        session_id: SESSION_ID, resume_from: SANDBOX_ID, output: {"exit_code" => 1, "stdout" => "out", "stderr" => "err"}
      )
      rows = 105.times.map do |number|
        id = "%032x" % (number + 1)
        defaults.merge(operation_id: id, sandbox_id: id)
      end
      rows[0][:session_id] = nil
      rows[1][:owner] = "someone-else"
      rows[2][:broker_id] = "other-broker"
      rows[3][:sandbox_id] = nil
      ids = SandboxOperation.insert_all!(rows, returning: [:id]).rows.flatten
      expected = rows.drop(4).map do |row|
        row.slice(:sandbox_id, :status, :session_id, :resume_from).stringify_keys.merge(registry_fields(session_id: SESSION_ID))
      end

      get WORKSPACES_PATH, headers: AUTH
      assert_response :ok
      assert_equal "no-store", response.headers["Cache-Control"]
      first_page = response.parsed_body
      assert_equal expected.first(100), first_page.fetch("workspaces")
      assert_equal ids[-2], first_page.fetch("next_after")

      get "#{WORKSPACES_PATH}?after=0", headers: AUTH
      assert_response :ok
      assert_equal first_page, response.parsed_body
      get "#{WORKSPACES_PATH}?after=#{first_page.fetch("next_after")}", headers: AUTH
      assert_response :ok
      assert_equal({"workspaces" => expected.last(1), "next_after" => nil}, response.parsed_body)

      [ids.last, 2**64].each do |cursor|
        get "#{WORKSPACES_PATH}?after=#{cursor}", headers: AUTH
        assert_response :ok
        assert_equal({"workspaces" => [], "next_after" => nil}, response.parsed_body)
      end
      %w[after=-1 after=1.5 after= after=1e2 after=invalid after[]=1].each do |query|
        get "#{WORKSPACES_PATH}?#{query}", headers: AUTH
        assert_response :bad_request
        assert_equal({"error" => "invalid_request"}, response.parsed_body)
      end
      assert @broker_requests.empty?
    end
  end

  test "workspace discovery replaces provisional expiry with confirmed cleanup and ignores stale expiry" do
    with_broker do
      [[OPERATION_ID, SANDBOX_ID, %w[suspended archived]], [NEXT_OPERATION_ID, NEXT_SANDBOX_ID, %w[exited]]].each do |jti, id, cleanup|
        claims = workspace_claims.merge("jti" => jti, "workspace" => {"session_id" => jti, "resume_from" => nil})
        token = sign(claims)
        reply 200, {"sandbox_id" => id, "status" => "running"}
        submit(token)
        assert_response :ok

        output = {"exit_code" => 1, "stdout" => "out", "stderr" => "err"}
        metadata = registry_fields(session_id: jti).merge("session_id" => jti, "resume_from" => nil)
        ["expired", *cleanup].each do |status|
          snapshot = {"sandbox_id" => id, "status" => status}
          snapshot.merge!(output) if status == "exited"
          reply 200, snapshot
          get "#{PATH}/#{id}", headers: AUTH
          assert_response :ok
          assert_equal snapshot.merge(metadata), response.parsed_body
          get WORKSPACES_PATH, headers: AUTH
          assert_includes response.parsed_body.fetch("workspaces"), snapshot.slice("sandbox_id", "status").merge(metadata)
        end

        final_state = {"sandbox_id" => id, "status" => cleanup.last}
        reply 200, {"sandbox_id" => id, "status" => "expired"}
        submit(token)
        assert_response :ok
        assert_equal final_state, response.parsed_body

        reply 200, {"sandbox_id" => id, "status" => "running"}
        get "#{PATH}/#{id}", headers: AUTH
        assert_response :ok
        final_state.merge!(output) if cleanup.last == "exited"
        assert_equal final_state.merge(metadata), response.parsed_body

        if cleanup.last == "exited"
          reply 200, {"sandbox_id" => id, "status" => "archived"}
          get "#{PATH}/#{id}", headers: AUTH
          assert_response :ok
          assert_equal metadata.merge("sandbox_id" => id, "status" => "archived"), response.parsed_body
        end
      end
    end
  end

  test "requires distinct tokens and a strict Unix socket path or safe HTTP origin" do
    %w[unix:relative.sock unix:/tmp/broker.sock unix://host/tmp/broker.sock unix:////tmp/broker.sock unix:///tmp/../broker.sock
       unix:///tmp/%00.sock unix:///tmp/broker.sock?query unix:///tmp/broker.sock#fragment unix:/// http://broker].each do |url|
      assert_raises(ArgumentError) { configure(url) }
    end
    assert_raises(ArgumentError) { configure("http://127.0.0.1", "DISPATCHER_OPERATOR_TOKEN" => BROKER_TOKEN) }
    configure("https://broker.example.test")
    assert_equal "https://broker.example.test/v1/sandboxes", Rails.application.config.x.dispatcher.broker_uri.to_s
  end

  test "catalog mode launches standalone sandboxes for non-default catalog projects" do
    catalog_dir = Dir.mktmpdir("ap-disp-sandbox-catalog-")
    begin
      rev = init_catalog_git_repo(catalog_dir)
      with_broker do
        configure(@broker_url,
          "DISPATCHER_CATALOG_PATH" => catalog_dir,
          "DISPATCHER_POLICY_REVISION" => rev)
        claims = launch_claims.merge(
          "project" => "acme/web",
          "compartment" => "acme",
          "repository" => "acme/web",
          "policy_revision" => rev,
          "command" => "echo AP_RUN_OK"
        )
        token = sign(claims)
        reply 200, sandbox("running")
        submit(token)
        assert_response :ok
        assert_equal sandbox("running"), response.parsed_body
        assert_forwarded(PATH, token)

        op = SandboxOperation.sole
        assert_equal "acme/web", op.project
        assert_equal "acme", op.compartment
        assert_equal "acme/web", op.repository
        assert_equal rev, op.policy_revision
      end
    ensure
      FileUtils.rm_rf(catalog_dir)
    end
  end

  test "catalog mode allows suspend, wake, and archive for non-default catalog workspaces using default client bindings (SWARM4-007, SWARM4-008)" do
    catalog_dir = Dir.mktmpdir("ap-disp-ws-lifecycle-catalog-")
    begin
      rev = init_catalog_git_repo(catalog_dir)
      with_broker do
        configure(@broker_url,
          "DISPATCHER_CATALOG_PATH" => catalog_dir,
          "DISPATCHER_POLICY_REVISION" => rev)

        session_id = "a" * 32
        start_claims = launch_claims.except("command").merge(
          "project" => "acme/web",
          "compartment" => "acme",
          "repository" => "acme/web",
          "policy_revision" => rev,
          "workspace" => {"session_id" => session_id, "resume_from" => nil}
        )
        reply 200, sandbox("running")
        submit(sign(start_claims))
        assert_response :ok

        # Suspend signed with default client.json bindings (project/compartment/repository differ from acme/web)
        now = Time.now.to_i
        suspend_claims = {
          "aud" => launch_claims.fetch("aud"),
          "sub" => SANDBOX_ID,
          "session_id" => session_id,
          "project" => "default-project",
          "compartment" => "default-compartment",
          "repository" => "default/repo",
          "policy_revision" => rev,
          "iat" => now,
          "exp" => now + 60
        }
        suspend_token = signed_lifecycle("suspend", suspend_claims)
        reply 200, sandbox("suspended")
        submit_lifecycle("suspend", suspend_token)
        assert_response :ok
        assert_equal "suspended", response.parsed_body["status"]

        # Wake signed with default client.json bindings (inherits prior acme/web placement)
        wake_claims = launch_claims.except("command").merge(
          "jti" => "b" * 32,
          "project" => "default-project",
          "compartment" => "default-compartment",
          "repository" => "default/repo",
          "policy_revision" => rev,
          "workspace" => {"session_id" => session_id, "resume_from" => SANDBOX_ID}
        )
        woken_id = "c" * 32
        reply 200, {"sandbox_id" => woken_id, "status" => "running"}
        submit(sign(wake_claims))
        assert_response :ok
        woken_op = SandboxOperation.find_by!(sandbox_id: woken_id)
        assert_equal "acme/web", woken_op.project
        assert_equal "acme", woken_op.compartment
        assert_equal "acme/web", woken_op.repository
      end
    ensure
      FileUtils.rm_rf(catalog_dir)
    end
  end

  test "reconciles stale running and starting workspaces against Broker on GET /v1/workspaces" do
    with_broker do
      reply 200, sandbox("running")
      submit(sign(workspace_claims))
      assert_response :ok
      @broker_requests.pop(true)
      SandboxOperation.sole.update_columns(updated_at: 2.minutes.ago)

      reply 200, sandbox("expired")
      get WORKSPACES_PATH, headers: AUTH
      assert_response :ok
      assert_equal "expired", response.parsed_body.fetch("workspaces").sole.fetch("status")
      assert_equal "expired", SandboxOperation.sole.status
    end
  end

  test "marks orphaned stale workspaces expired on Broker 502 provisioner_unconfirmed without aborting reconciliation" do
    with_broker do
      reply 200, sandbox("running")
      submit(sign(workspace_claims))
      assert_response :ok
      @broker_requests.pop(true)
      SandboxOperation.sole.update_columns(updated_at: 2.minutes.ago)

      reply 502, {"error" => "provisioner_unconfirmed"}
      get WORKSPACES_PATH, headers: AUTH
      assert_response :ok
      assert_equal "expired", response.parsed_body.fetch("workspaces").sole.fetch("status")
      assert_equal "expired", SandboxOperation.sole.status
    end
  end

  private

  def submit(token)
    post PATH, params: {launch: token}, headers: AUTH, as: :json
  end

  def sandbox(status)
    {"sandbox_id" => SANDBOX_ID, "status" => status}
  end

  def registry_fields(session_id: nil)
    {
      "project" => "test-project",
      "compartment" => "test-compartment",
      "repositories" => ["owner/repo"],
      "sandbox_runtime" => "firecracker",
      "compute_surface" => "nomad",
      "started_by_type" => session_id ? "session" : "operator",
      "started_by_id" => session_id || "operator",
      "started_by_client" => nil
    }
  end

  def sandbox_snapshot(status, session_id: nil)
    sandbox(status).merge(registry_fields(session_id: session_id))
  end

  def workspace_claims(resume_from: nil)
    launch_claims.except("command").merge("workspace" => {"session_id" => SESSION_ID, "resume_from" => resume_from})
  end

  def lifecycle_claims(now = Time.now.to_i)
    launch_claims(now).slice("aud", "compartment", "policy_revision", "project", "repository").merge(
      "sub" => SANDBOX_ID, "session_id" => SESSION_ID, "iat" => now - 1, "exp" => now + 59
    )
  end

  def signed_lifecycle(action, claims = lifecycle_claims, key: SIGNING_KEY)
    sign(claims, header: {alg: "EdDSA", typ: "ap-#{action}+jwt"}, key: key)
  end

  def submit_lifecycle(action, token)
    post "#{PATH}/#{SANDBOX_ID}/#{action}", params: {launch: token}, headers: AUTH, as: :json
  end

  def assert_forwarded(path, token)
    method, target, headers, body = @broker_requests.pop(true)
    assert_equal ["POST", path], [method, target]
    assert_equal "Bearer #{BROKER_TOKEN}", headers.fetch("authorization")
    assert_equal({"launch" => token}, JSON.parse(body))
  end

  def init_catalog_git_repo(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "routes.yml"), "claude-code:\n  provider: anthropic\n  billing: subscription\n  priority: 1\n  inference_policies: [unrestricted, usa-no-train]\n  allowed_harnesses: [pi]\n")
    File.write(File.join(dir, "models.yml"), "models:\n  - id: claude-opus-5-5\n    route: claude-code\n    harnesses: [pi]\n")
    File.write(File.join(dir, "templates/github.yml"), "name: github\nscope: reusable\ninference_policy: usa-no-train\nharness: pi\nmodel: claude-opus-5-5\nmodel_set: [claude-opus-5-5]\nmodel_route: claude-code\n")
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: github
      projects:
        - name: acme/web
          title: Acme
          compartment: acme
          inference_policy: usa-no-train
          repositories:
            - url: https://github.com/acme/web.git
              path: /work/web
          default_template: github
    YAML
    raise "git init failed" unless system("git", "-C", dir, "init", "-b", "main", out: File::NULL, err: File::NULL)
    system("git", "-C", dir, "config", "user.name", "Test")
    system("git", "-C", dir, "config", "user.email", "test@example.com")
    system("git", "-C", dir, "add", ".")
    raise "git commit failed" unless system("git", "-C", dir, "commit", "-m", "init", out: File::NULL, err: File::NULL)
    `git -C #{Shellwords.escape(dir)} rev-parse HEAD`.strip
  end
end
