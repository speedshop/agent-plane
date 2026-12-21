require "fileutils"
require "tmpdir"
require "yaml"
require_relative "../support/placements_test_case"

class ProvisionerNomadContractTest < PlacementsTest
  PROVISIONER_ROOT = File.expand_path("../../../provisioner", __dir__)

  setup do
    @directory = Dir.mktmpdir("broker-provisioner-contract")
    @catalog_dir = File.join(@directory, "catalog")
    FileUtils.mkdir_p(File.join(@catalog_dir, "templates"))

    File.write(File.join(@catalog_dir, "projects.yml"), YAML.dump({
      "projects" => [
        {
          "name" => "acme",
          "compartment" => "acme",
          "repositories" => ["https://github.com/owner/repo.git"],
          "default_template" => "large-sandbox"
        }
      ]
    }))
    File.write(File.join(@catalog_dir, "templates", "large-sandbox.yml"), YAML.dump({
      "name" => "large-sandbox",
      "scope" => "compartment-pinned",
      "project" => "acme",
      "compartment" => "acme",
      "repositories" => ["github.com/owner/repo"],
      "harnesses" => ["pi"],
      "inference" => {
        "routes" => ["local"],
        "default" => {"model" => "local/model"},
        "models" => ["local/model"],
        "policy" => "default"
      },
      "grants" => {
        "sandbox" => {
          "granted" => {
            "cpu" => 8,
            "memory" => "16GiB",
            "network" => "public"
          }
        }
      }
    }))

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
    @nomad = LoopbackProvisioner.new(ssl_context: context) do |request|
      if request.method == "GET" && request.path.start_with?("/v1/job/ap-sandbox")
        ["200 OK", JSON.generate(sandbox_job_template)]
      elsif request.method == "POST" && request.path.start_with?("/v1/jobs")
        ["200 OK", JSON.generate(EvalID: SecureRandom.uuid)]
      else
        parent = request.path.split("/").fetch(3)
        ["200 OK", JSON.generate(DispatchedJobID: "#{parent}/dispatch-123-abcd", EvalID: SecureRandom.uuid)]
      end
    end

    @nomad_config = {
      "address" => @nomad.origin,
      "namespace" => "sandboxes",
      "sandbox_job" => "ap-sandbox",
      "harness_job" => "ap-harness",
      "ca_file" => write_file("ca.pem", ca.to_pem),
      "cert_file" => write_file("client.pem", client.to_pem),
      "key_file" => write_file("client.key", client_key.private_to_pem),
      "token_file" => write_file("nomad.token", "#{@nomad_token}\n")
    }

    @env.merge!(
      "BROKER_CATALOG_PATH" => @catalog_dir,
      "BROKER_NOMAD_FILE" => write_file("nomad.json", JSON.generate(@nomad_config)),
      "BROKER_HOST_KEY_FILE" => write_file("host.key", SecureRandom.hex(32)),
      "BROKER_PI_MODEL" => "local/model"
    )
    configure
    @provisioner_verifier = load_provisioner_sandbox_lease_verifier
  end

  teardown do
    @nomad&.stop
    FileUtils.remove_entry(@directory) if @directory
  end

  test "broker-signed template-granted workspace lease is accepted by provisioner Nomad verifier and submitted with dynamic Nomad resources" do
    revision = BrokerSettings.current.catalog.resolved_revision
    now = Time.now.to_i
    harness_token = CompactJws.sign({
      "aud" => @env.fetch("BROKER_ID"),
      "jti" => SecureRandom.hex(16),
      "project" => "acme",
      "compartment" => "acme",
      "repository" => "owner/repo",
      "policy_revision" => revision,
      "template" => "large-sandbox",
      "iat" => now,
      "exp" => now + 60,
      "lease_seconds" => 120,
      "workspace_seconds" => 120,
      "session_id" => SecureRandom.hex(16),
      "harness" => "pi",
      "interface" => "rpc",
      "model_id" => "local/model",
      "resume_from" => nil,
      "sandbox_id" => nil
    }, @operator, type: "ap-host+jwt")

    @provider.replies << ->(req) { ["200 OK", JSON.generate(harness_id: payload(req.body.fetch("lease")).fetch("sub"), status: "running")] }
    post "/v1/harnesses", params: JSON.generate(launch: harness_token), headers: headers
    assert_response :ok
    @provider.requests.pop(true)

    harness = HarnessLease.sole
    demand_key = harness.token(BrokerSettings.current, "demand")

    provisioner_config = Data.define(:lease_public_key, :runtime_id, :nomad?).new(
      @runtime_key,
      @env.fetch("BROKER_RUNTIME_ID"),
      true
    )

    verified_claims = nil
    @provider.replies << lambda do |req|
      compact = req.body.fetch("lease")
      verified_claims = @provisioner_verifier.verify(compact, provisioner_config)
      ["202 Accepted", JSON.generate(sandbox_id: verified_claims.fetch("sub"), status: "queued")]
    end

    demand(harness, demand_key)
    assert_response :ok
    assert_equal "starting", response.parsed_body.fetch("status")

    assert_equal 8, verified_claims.fetch("cpus")
    assert_equal 16_384, verified_claims.fetch("memory_mib")

    template_req = @nomad.requests.pop(true)
    assert_equal ["GET", "/v1/job/ap-sandbox?namespace=sandboxes"], [template_req.method, template_req.path]

    submit_req = @nomad.requests.pop(true)
    assert_equal ["POST", "/v1/jobs?namespace=sandboxes"], [submit_req.method, submit_req.path]
    job = submit_req.body.fetch("Job")
    assert_equal "ap-sandbox-#{verified_claims.fetch("sub")}", job.fetch("ID")
    assert_nil job["ParameterizedJob"]
    resources = job.fetch("TaskGroups").first.fetch("Tasks").first.fetch("Resources")
    assert_equal({"CPU" => 100, "MemoryMB" => 256, "MemoryMaxMB" => 16_384 + NomadDispatch::SANDBOX_VMM_OVERHEAD_MIB}, resources)
  end

  private

  def load_provisioner_sandbox_lease_verifier
    ns = Module.new
    ns.module_eval(File.read(File.join(PROVISIONER_ROOT, "app/services/signed_lease.rb")))
    ns.module_eval(File.read(File.join(PROVISIONER_ROOT, "app/services/compute_surface.rb")))
    ns.module_eval(File.read(File.join(PROVISIONER_ROOT, "app/services/sandbox_lease.rb")))
    ns::SandboxLease
  end

  def sandbox_job_template
    {
      "ID" => "ap-sandbox",
      "Name" => "ap-sandbox",
      "Namespace" => "sandboxes",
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
              "Resources" => {"CPU" => 1000, "MemoryMB" => 512, "MemoryMaxMB" => 0}
            }
          ]
        }
      ]
    }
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
    cert.add_extension(extensions.create_extension("basicConstraints", "CA:#{ca ? "TRUE" : "FALSE"}", true))
    cert.add_extension(extensions.create_extension("keyUsage", ca ? "keyCertSign" : "digitalSignature", true))
    cert.add_extension(extensions.create_extension("extendedKeyUsage", usage)) if usage
    cert.add_extension(extensions.create_extension("subjectAltName", "IP:127.0.0.1")) if usage == "serverAuth"
    cert.sign(issuer_key || key, OpenSSL::Digest.new("SHA256"))
    [key, cert]
  end
end
