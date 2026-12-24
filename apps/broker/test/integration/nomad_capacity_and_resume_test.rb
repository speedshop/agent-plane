require "tmpdir"
require_relative "../support/placements_test_case"

class NomadCapacityAndResumeTest < PlacementsTest
  setup do
    @directory = Dir.mktmpdir("broker-nomad-cap")
    ca_key, ca = certificate("test CA", ca: true)
    server_key, server = certificate("nomad", issuer: ca, issuer_key: ca_key, usage: "serverAuth")
    client_key, client = certificate("broker", issuer: ca, issuer_key: ca_key, usage: "clientAuth")
    context = OpenSSL::SSL::SSLContext.new
    context.cert = server
    context.key = server_key
    context.cert_store = OpenSSL::X509::Store.new
    context.cert_store.add_cert(ca)
    context.verify_mode = OpenSSL::SSL::VERIFY_PEER | OpenSSL::SSL::VERIFY_FAIL_IF_NO_PEER_CERT
    @nomad_token = SecureRandom.uuid
    @eval_reply = ->(eval_id) { {"ID" => eval_id, "Status" => "complete"} }
    @nomad = LoopbackProvisioner.new(ssl_context: context) do |request|
      if request.method == "GET" && request.path.start_with?("/v1/evaluation/")
        eval_id = request.path.split("/").last.split("?").first
        ["200 OK", JSON.generate(@eval_reply.call(eval_id))]
      elsif request.method == "DELETE" && request.path.start_with?("/v1/job/")
        ["200 OK", JSON.generate(EvalID: SecureRandom.uuid)]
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
    @env.merge!(
      "BROKER_NOMAD_FILE" => write_file("nomad.json", JSON.generate(@nomad_config)),
      "BROKER_HOST_KEY_FILE" => write_file("host.key", SecureRandom.hex(32)),
      "BROKER_PI_MODEL" => "local/model",
      "BROKER_MAX_MEMORY_MIB" => "2048"
    )
    configure
  end

  teardown do
    @nomad&.stop
    FileUtils.remove_entry(@directory) if @directory
  end

  test "BUG-013: Nomad FailedTGAllocs fails fast with 503 capacity_exhausted and purges the unplaceable job" do
    @eval_reply = lambda do |eval_id|
      {
        "ID" => eval_id,
        "Status" => "complete",
        "FailedTGAllocs" => {
          "harness" => {
            "NodesEvaluated" => 1,
            "NodesExhausted" => 1,
            "DimensionExhausted" => {"memory" => 1}
          }
        }
      }
    end

    token = harness_launch
    queue_placement("harness_id")
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    place_harness(token)
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

    assert_error 503, "capacity_exhausted"
    assert_operator elapsed, :<, 2.0, "Nomad FailedTGAllocs should fail fast"

    requests = []
    requests << @nomad.requests.pop(true) until @nomad.requests.empty?
    assert requests.any? { |r| r.method == "GET" && r.path.start_with?("/v1/evaluation/") },
      "Broker should inspect Nomad evaluation"
    assert requests.any? { |r| r.method == "DELETE" && r.path.include?("ap-harness%2Fdispatch-123-abcd") },
      "Broker should purge unplaceable dispatched job"
  end

  test "provisioner 503 capacity_exhausted surfaces as 503 capacity_exhausted instead of 502 provisioner_unconfirmed" do
    @provider.replies << ->(_) { ["503 Service Unavailable", JSON.generate(error: "capacity_exhausted")] }
    place_harness(harness_launch)
    assert_error 503, "capacity_exhausted"

    @provider.replies << ->(_) { ["503 Service Unavailable", JSON.generate(error: "capacity_exhausted")] }
    submit(launch)
    assert_error 503, "capacity_exhausted"
  end

  test "BUG-002: brand-new harness launch rejects suspended status from provisioner instead of returning 200 suspended" do
    @env.delete("BROKER_NOMAD_FILE")
    configure

    @provider.replies << lambda do |req|
      id = CompactJws.verify(req.body.fetch("lease"), @runtime_key, type: "ap-harness+jwt").fetch("sub")
      ["200 OK", JSON.generate(harness_id: id, status: "suspended")]
    end

    place_harness(harness_launch)
    assert_error 502, "provisioner_unconfirmed"
  end

  test "BUG-021: resuming a stopping harness refreshes live status from provisioner and succeeds instead of 409 operation_conflict" do
    @env.delete("BROKER_NOMAD_FILE")
    configure

    @provider.replies << lambda do |req|
      id = CompactJws.verify(req.body.fetch("lease"), @runtime_key, type: "ap-harness+jwt").fetch("sub")
      ["200 OK", JSON.generate(harness_id: id, status: "running")]
    end
    token1 = harness_launch
    place_harness(token1)
    assert_response :ok
    first_id = response.parsed_body.fetch("harness_id")
    session_id = payload(token1).fetch("session_id")
    @provider.requests.pop(true)

    HarnessLease.find_by!(harness_id: first_id).update_columns(status: "stopping")

    @provider.replies << ->(_) { ["200 OK", JSON.generate(harness_id: first_id, status: "suspended")] }
    @provider.replies << lambda do |req|
      next_id = CompactJws.verify(req.body.fetch("lease"), @runtime_key, type: "ap-harness+jwt").fetch("sub")
      ["200 OK", JSON.generate(harness_id: next_id, status: "running")]
    end

    resume_token = harness_launch(session_id: session_id, resume_from: first_id)
    place_harness(resume_token)
    assert_response :ok
    assert_equal "running", response.parsed_body.fetch("status")
    refute_equal first_id, response.parsed_body.fetch("harness_id")
  end

  private

  def harness_launch(session_id: SecureRandom.hex(16), resume_from: nil)
    now = Time.now.to_i
    CompactJws.sign(
      {
        "aud" => "lab-broker",
        "compartment" => "lab",
        "exp" => now + 60,
        "harness" => "pi",
        "iat" => now,
        "interface" => "rpc",
        "jti" => SecureRandom.hex(16),
        "lease_seconds" => 600,
        "model_id" => "local/model",
        "policy_revision" => "revision-1",
        "project" => "example",
        "repository" => "git/git",
        "resume_from" => resume_from,
        "sandbox_id" => nil,
        "session_id" => session_id
      },
      @operator,
      type: "ap-host+jwt"
    )
  end

  def place_harness(token)
    post "/v1/harnesses", params: JSON.generate(launch: token), headers: headers
  end

  def queue_placement(id_field)
    @provider.replies << lambda do |req|
      type = (id_field == "harness_id") ? "ap-harness+jwt" : "JWT"
      id = CompactJws.verify(req.body.fetch("lease"), @runtime_key, type: type).fetch("sub")
      ["202 Accepted", JSON.generate(id_field => id, status: "queued")]
    end
  end

  def sandbox_job_template
    {
      "ID" => "ap-sandbox",
      "Name" => "ap-sandbox",
      "Namespace" => "agent-plane",
      "Type" => "batch",
      "TaskGroups" => [{"Name" => "sandbox", "Tasks" => [{"Name" => "sandbox", "Resources" => {"CPU" => 1000, "MemoryMB" => 512}}]}]
    }
  end

  def write_file(name, content)
    path = File.join(@directory, name)
    File.write(path, content)
    File.chmod(0o600, path)
    path
  end

  def certificate(cn, issuer: nil, issuer_key: nil, ca: false, usage: nil)
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = SecureRandom.random_number(1..1_000_000)
    cert.subject = OpenSSL::X509::Name.parse("/CN=#{cn}")
    cert.issuer = issuer ? issuer.subject : cert.subject
    cert.public_key = key.public_key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    ef = OpenSSL::X509::ExtensionFactory.new
    ef.subject_certificate = cert
    ef.issuer_certificate = issuer || cert
    cert.add_extension(ef.create_extension("basicConstraints", ca ? "CA:TRUE" : "CA:FALSE", true))
    cert.add_extension(ef.create_extension("keyUsage", ca ? "keyCertSign,cRLSign" : "digitalSignature,keyEncipherment", true))
    cert.add_extension(ef.create_extension("extendedKeyUsage", usage, false)) if usage
    cert.add_extension(ef.create_extension("subjectAltName", "IP:127.0.0.1", false)) if usage == "serverAuth"
    cert.sign(issuer_key || key, OpenSSL::Digest::SHA256.new)
    [key, cert]
  end
end
