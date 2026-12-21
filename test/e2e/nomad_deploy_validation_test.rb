# frozen_string_literal: true

require "minitest/autorun"
require "open3"

class NomadDeployValidationTest < Minitest::Test
  REPO_ROOT = File.expand_path("../..", __dir__)
  NOMAD_DIR = File.join(REPO_ROOT, "deploy/nomad")
  DEPLOY_ALL = File.join(REPO_ROOT, "deploy/deploy-all")

  EXPECTED_SERVICE_JOBS = %w[
    broker.nomad.hcl
    dispatcher.nomad.hcl
    provisioner.nomad.hcl
    model-gateway.nomad.hcl
    mcp-gateway.nomad.hcl
    egress-gateway.nomad.hcl
    preview-gateway.nomad.hcl
    t3-server.nomad.hcl
  ].freeze

  EXPECTED_BATCH_JOBS = %w[
    sandbox.nomad.hcl
    harness.nomad.hcl
  ].freeze

  SECRET_PATTERNS = [
    /gh[pousr]_[A-Za-z0-9]{20,}/,
    /sk-ant-[A-Za-z0-9_-]{20,}/,
    /sk-proj-[A-Za-z0-9_-]{20,}/,
    /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
    /(?:SECRET_KEY_BASE|BROKER_DISPATCHER_TOKEN|DISPATCHER_OPERATOR_TOKEN|EGRESS_BROKER_TOKEN)\s*=\s*"?[A-Za-z0-9_\-\/+=]{24,}"?(?!\s*\}\})/
  ].freeze

  def test_all_expected_nomad_specs_exist
    actual = Dir.glob(File.join(NOMAD_DIR, "*.nomad.hcl")).map { |p| File.basename(p) }.sort
    expected = (EXPECTED_SERVICE_JOBS + EXPECTED_BATCH_JOBS).sort
    assert_equal expected, actual
  end

  def test_service_jobs_have_rolling_update_health_check_and_services_namespace
    EXPECTED_SERVICE_JOBS.each do |filename|
      content = File.read(File.join(NOMAD_DIR, filename))

      assert_match(/namespace\s*=\s*"services"/, content, "#{filename} must use services namespace")
      assert_match(/type\s*=\s*"service"/, content, "#{filename} must be type = service")
      assert_match(/datacenters\s*=\s*\["dc1"\]/, content, "#{filename} must target dc1 datacenter")
      assert_match(/driver\s*=\s*"docker"/, content, "#{filename} must use docker driver")
      assert_match(/attribute\s*=\s*"\$\{meta\.ap_role\}"/, content, "#{filename} must constrain to control-plane")
      assert_match(/value\s*=\s*"control-plane"/, content, "#{filename} must constrain ap_role = control-plane")

      update_block = extract_block(content, "update")
      refute_nil update_block, "#{filename} must declare an update stanza"
      assert_match(/max_parallel\s*=\s*1\b/, update_block, "#{filename} update must set max_parallel = 1")
      assert_match(/health_check\s*=\s*"checks"/, update_block, "#{filename} update must set health_check = \"checks\"")
      assert_match(/auto_revert\s*=\s*true\b/, update_block, "#{filename} update must set auto_revert = true")

      assert_match(/provider\s*=\s*"nomad"/, content, "#{filename} service must use provider = \"nomad\"")
      assert_match(/type\s*=\s*"http"/, content, "#{filename} service check must be HTTP")
      assert_match(/path\s*=\s*"\/health"/, content, "#{filename} service check must probe /health")
    end
  end

  def test_batch_jobs_use_sandboxes_namespace_parameterized_and_smolvm_constraint
    EXPECTED_BATCH_JOBS.each do |filename|
      content = File.read(File.join(NOMAD_DIR, filename))

      assert_match(/namespace\s*=\s*"sandboxes"/, content, "#{filename} must use sandboxes namespace")
      assert_match(/type\s*=\s*"batch"/, content, "#{filename} must be type = batch")
      assert_match(/datacenters\s*=\s*\["dc1"\]/, content, "#{filename} must target dc1 datacenter")
      assert_match(/attribute\s*=\s*"\$\{meta\.smolvm\}"/, content, "#{filename} must constrain on meta.smolvm")
      assert_match(/value\s*=\s*"true"/, content, "#{filename} must require meta.smolvm == true")
      assert_match(/parameterized\s*\{/, content, "#{filename} must be a parameterized job")
      assert_match(/meta_required\s*=\s*\["placement"\]/, content, "#{filename} must require placement metadata")
    end
  end

  def test_required_host_volumes_and_service_discovery
    broker = File.read(File.join(NOMAD_DIR, "broker.nomad.hcl"))
    assert_match(/source\s*=\s*"broker-data"/, broker)
    assert_match(/source\s*=\s*"agent-plane-catalog"/, broker)

    dispatcher = File.read(File.join(NOMAD_DIR, "dispatcher.nomad.hcl"))
    assert_match(/source\s*=\s*"dispatcher-data"/, dispatcher)
    assert_match(/source\s*=\s*"agent-plane-catalog"/, dispatcher)
    assert_match(/nomadService\s+"broker"/, dispatcher)

    provisioner = File.read(File.join(NOMAD_DIR, "provisioner.nomad.hcl"))
    assert_match(/source\s*=\s*"provisioner-data"/, provisioner)

    t3 = File.read(File.join(NOMAD_DIR, "t3-server.nomad.hcl"))
    assert_match(/nomadService\s+"dispatcher"/, t3)
    assert_match(/AP_DISPATCHER_URL=/, t3)
  end

  def test_no_hardcoded_secrets_in_nomad_specs
    Dir.glob(File.join(NOMAD_DIR, "*.nomad.hcl")).sort.each do |path|
      content = File.read(path)
      SECRET_PATTERNS.each do |pattern|
        refute_match(pattern, content, "#{File.basename(path)} matched secret pattern #{pattern.inspect}")
      end
    end
  end

  def test_unified_gateway_dockerfile_and_nomad_subcommands
    dockerfile = File.join(REPO_ROOT, "gateways/Dockerfile")
    assert File.file?(dockerfile), "gateways/Dockerfile must exist"
    content = File.read(dockerfile)
    assert_match(%r{FROM mirror\.gcr\.io/library/golang:}, content)
    assert_match(%r{go build .*-o /ap-gateway \./cmd/ap-gateway}, content)
    assert_match(%r{ENTRYPOINT \["/ap-gateway"\]}, content)

    {
      "model-gateway.nomad.hcl" => "model",
      "mcp-gateway.nomad.hcl" => "mcp",
      "egress-gateway.nomad.hcl" => "egress",
      "preview-gateway.nomad.hcl" => "preview"
    }.each do |filename, subcmd|
      job = File.read(File.join(NOMAD_DIR, filename))
      assert_match(/ap-gateway:latest/, job, "#{filename} must default to the unified ap-gateway image")
      assert_match(/args\s*=\s*\["#{subcmd}"/, job, "#{filename} must pass the #{subcmd} subcommand")
    end
  end

  def test_deploy_all_is_executable_and_supports_dry_run_in_dependency_order
    assert File.executable?(DEPLOY_ALL), "deploy/deploy-all must be executable"

    out, err, status = Open3.capture3(DEPLOY_ALL, "--dry-run")
    assert status.success?, "deploy-all --dry-run failed: #{err}"

    lines = out.lines.map(&:strip)
    assert_equal 10, lines.length
    assert lines.all? { |l| l.start_with?("[dry-run] nomad job run ") }

    order = lines.map { |l| File.basename(l.split.last) }
    assert_operator order.index("provisioner.nomad.hcl"), :<, order.index("broker.nomad.hcl")
    assert_operator order.index("broker.nomad.hcl"), :<, order.index("dispatcher.nomad.hcl")
    assert_operator order.index("dispatcher.nomad.hcl"), :<, order.index("t3-server.nomad.hcl")
    assert_operator order.index("broker.nomad.hcl"), :<, order.index("egress-gateway.nomad.hcl")
    assert_operator order.index("broker.nomad.hcl"), :<, order.index("sandbox.nomad.hcl")
    assert_operator order.index("broker.nomad.hcl"), :<, order.index("harness.nomad.hcl")
  end

  private

  def extract_block(content, name)
    match = content.match(/\b#{Regexp.escape(name)}\s*\{([^{}]*)\}/m)
    match&.[](1)
  end
end
