require "test_helper"
require "fileutils"
require "socket"

class ArchiveAndReinvocationPolicyTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}.freeze
  BROKER_ID = "test-broker".freeze
  PROJECT = "test-project".freeze
  COMPARTMENT = "test-compartment".freeze
  REPOSITORY = "owner/repo".freeze
  POLICY_REVISION = "test-revision".freeze
  SESSION_ID = "a7" * 16
  HARNESS_ID = "b7" * 16
  SANDBOX_ID = "c7" * 16
  SANDBOX_ENDPOINT_ID = "sbx-ep-original-77".freeze

  ENV_KEYS = %w[
    SANDBOX_IDLE_SUSPEND_SECONDS
    HARNESS_IDLE_SUSPEND_SECONDS
    ARCHIVE_AFTER_SECONDS
    DISK_HIGH_WATER_PERCENT
    ARCHIVED_SESSION_REINVOCATION_POLICY
    DISPATCHER_PROVISIONER_URL
    DISPATCHER_PROVISIONER_TOKEN
  ].freeze

  setup do
    @prev_env = ENV_KEYS.each_with_object({}) { |k, acc| acc[k] = ENV[k] }
    ENV_KEYS.each { |k| ENV.delete(k) }
    cleanup_records!
  end

  teardown do
    cleanup_records!
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
    @prev_env.each do |k, v|
      v.nil? ? ENV.delete(k) : ENV[k] = v
    end
  end

  def cleanup_records!
    SessionEvent.delete_all
    SessionInvocation.delete_all
    SessionTranscript.delete_all
    TranscriptEntry.delete_all
    SessionState.delete_all
    SessionUsage.delete_all
    HostedPlacement.delete_all
    SandboxOperation.delete_all
  end

  def create_running_session(session_id: SESSION_ID, harness_id: HARNESS_ID, sandbox_id: SANDBOX_ID, sandbox_endpoint_id: SANDBOX_ENDPOINT_ID, template_name: nil)
    HostedPlacement.create!(
      owner: "operator",
      broker_id: BROKER_ID,
      project: PROJECT,
      compartment: COMPARTMENT,
      policy_revision: POLICY_REVISION,
      repository: REPOSITORY,
      session_id: session_id,
      harness: "claude",
      interface: "pane",
      model_id: "claude-sonnet-4-6",
      sandbox_id: sandbox_id,
      sandbox_endpoint_id: sandbox_endpoint_id,
      template_name: template_name,
      operation_id: SecureRandom.hex(16),
      launch_digest: "launch-#{SecureRandom.hex(8)}",
      harness_id: harness_id,
      status: "running"
    )
  end

  def write_catalog(dir, lifecycle_yaml: nil)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: coding
      projects:
        - name: #{PROJECT}
          compartment: #{COMPARTMENT}
          default_template: coding
          repositories:
            - #{REPOSITORY}
    YAML
    template_body = +<<~YAML
      name: coding
      scope: reusable
      harnesses: [claude, codex]
      inference:
        default:
          model: claude-sonnet-4-6
          thinking: medium
        models: [claude-sonnet-4-6]
    YAML
    template_body << lifecycle_yaml if lifecycle_yaml
    File.write(File.join(dir, "templates", "coding.yml"), template_body)
  end

  test "parses and validates per-template lifecycle thresholds in TemplateCatalog and resolves overrides over plane defaults" do
    @catalog_dir = Dir.mktmpdir("ap-disp-thresholds-catalog-")
    write_catalog(@catalog_dir, lifecycle_yaml: <<~YAML)
      lifecycle:
        sandbox_idle_suspend_seconds: 420
        harness_idle_suspend_seconds: 960
        archive_after_seconds: 14400
        disk_high_water_percent: 75
        archived_reinvocation: resume
    YAML

    catalog = TemplateCatalog.load(@catalog_dir, revision: POLICY_REVISION)
    tpl = catalog.templates.fetch("coding")

    ENV["SANDBOX_IDLE_SUSPEND_SECONDS"] = "900"
    ENV["HARNESS_IDLE_SUSPEND_SECONDS"] = "1800"
    ENV["ARCHIVE_AFTER_SECONDS"] = "86400"
    ENV["DISK_HIGH_WATER_PERCENT"] = "80"
    ENV["ARCHIVED_SESSION_REINVOCATION_POLICY"] = "refuse"

    resolved = LifecycleThresholds.resolve(template: tpl)
    assert_equal 420, resolved[:sandbox_idle_suspend_seconds]
    assert_equal 960, resolved[:harness_idle_suspend_seconds]
    assert_equal 14400, resolved[:archive_after_seconds]
    assert_equal 75, resolved[:disk_high_water_percent]
    assert_equal "resume", resolved[:archived_session_reinvocation_policy]

    # Surface disk_high_water_percent takes precedence over template
    with_surface = LifecycleThresholds.resolve(template: tpl, surface: {"disk_high_water_percent" => 65})
    assert_equal 65, with_surface[:disk_high_water_percent]

    # Invalid lifecycle config is rejected at catalog load time
    bad_dir = Dir.mktmpdir("ap-disp-bad-lifecycle-")
    begin
      write_catalog(bad_dir, lifecycle_yaml: <<~YAML)
        lifecycle:
          archived_reinvocation: bogus
      YAML
      assert_raises(TemplateCatalog::InvalidCatalog) do
        TemplateCatalog.load(bad_dir, revision: POLICY_REVISION)
      end
    ensure
      FileUtils.rm_rf(bad_dir)
    end
  end

  test "explicit session archive notifies provisioner, marks archived, keeps session and encrypted transcript readable, and refuses reinvocation by default" do
    archive_requests = []
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    server_thread = Thread.new do
      client = server.accept
      request_line = client.gets
      headers = {}
      while (line = client.gets) && line != "\r\n"
        key, value = line.split(":", 2)
        headers[key.downcase] = value.strip if key && value
      end
      content_length = headers["content-length"].to_i
      raw_body = content_length > 0 ? client.read(content_length) : ""
      archive_requests << {
        request_line: request_line.to_s.strip,
        auth: headers["authorization"],
        body: JSON.parse(raw_body)
      }
      reply_body = JSON.generate({"sandbox_id" => SANDBOX_ID, "status" => "archived"})
      client.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{reply_body.bytesize}\r\nConnection: close\r\n\r\n#{reply_body}")
      client.close
    rescue IOError, Errno::EBADF
      nil
    end

    begin
      ENV["DISPATCHER_PROVISIONER_URL"] = "http://127.0.0.1:#{port}"
      ENV["DISPATCHER_PROVISIONER_TOKEN"] = "prov-archive-notify-token-1234567890"

      with_broker do
        placement = create_running_session

        SessionTranscript.append!(
          placement: placement,
          role: "user",
          content: "initial task before archiving"
        )

        # Explicit client archive with final transcript entry flush
        post "/v1/sessions/#{SESSION_ID}/archive",
          params: {
            reason: "client_requested",
            transcript_entries: [
              {"role" => "assistant", "content" => "final summary before archive"}
            ]
          },
          headers: AUTH,
          as: :json
        assert_response :ok
        archived = response.parsed_body
        assert_equal "archived", archived["status"]
        assert_equal true, archived["archived"]
        assert_equal "client_requested", archived["archive_reason"]
        assert archived["archived_at"].present?
        assert_nil archived["sandbox_id"]
        assert_nil archived["sandbox_endpoint_id"]
        assert_equal 2, archived["transcript_entries"]

        # Provisioner was notified to clean up disk & harness state
        assert_equal 1, archive_requests.size
        assert_includes archive_requests.first[:request_line], "POST /v1/managed_sandboxes/#{SANDBOX_ID}/archive"
        assert_equal "Bearer prov-archive-notify-token-1234567890", archive_requests.first[:auth]
        assert_equal({"reason" => "client_requested"}, archive_requests.first[:body])

        # Session record remains readable via GET /v1/sessions/:id
        get "/v1/sessions/#{SESSION_ID}", headers: AUTH
        assert_response :ok
        shown = response.parsed_body
        assert_equal "archived", shown["status"]
        assert_equal "client_requested", shown["archive_reason"]

        # Durable encrypted transcript remains readable
        get "/v1/sessions/#{SESSION_ID}/transcript", headers: AUTH
        assert_response :ok
        entries = response.parsed_body.fetch("entries")
        assert_equal ["initial task before archiving", "final summary before archive"], entries.map { |e| e["content"] }

        # Default reinvocation policy is "refuse" -> 409 session_archived
        post "/v1/sessions/#{SESSION_ID}/invocations",
          params: {prompt: "try to invoke archived session"},
          headers: AUTH,
          as: :json
        assert_response :conflict
        assert_equal "session_archived", response.parsed_body["error"]

        # Session remains archived
        assert_equal "archived", HostedPlacement.confirmed.where(session_id: SESSION_ID).order(:id).last.status
      end
    ensure
      server.close unless server.closed?
      server_thread.join(2)
    end
  end

  test "resumes an archived session from durable transcript with a fresh sandbox when configured via template or plane policy" do
    @catalog_dir = Dir.mktmpdir("ap-disp-resume-archive-catalog-")
    write_catalog(@catalog_dir, lifecycle_yaml: <<~YAML)
      lifecycle:
        archived_reinvocation: resume
    YAML

    with_broker do
      configure(
        "http://127.0.0.1:4567",
        "DISPATCHER_CATALOG_PATH" => @catalog_dir,
        "DISPATCHER_POLICY_REVISION" => POLICY_REVISION
      )

      # Plane default is refuse, but template overrides to resume
      ENV["ARCHIVED_SESSION_REINVOCATION_POLICY"] = "refuse"

      placement = create_running_session(template_name: "coding")
      SessionTranscript.append!(placement: placement, role: "user", content: "earlier work")
      SessionTranscript.append!(placement: placement, role: "assistant", content: "earlier answer")

      post "/v1/sessions/#{SESSION_ID}/archive", headers: AUTH
      assert_response :ok
      assert_equal "archived", response.parsed_body["status"]

      # Re-invoking resumes from durable transcript with a fresh sandbox
      post "/v1/sessions/#{SESSION_ID}/invocations",
        params: {prompt: "continue from durable transcript"},
        headers: AUTH,
        as: :json
      assert_response :created
      inv = response.parsed_body

      assert_equal true, inv["resumed_from_archive"]
      assert_equal HARNESS_ID, inv["resumed_from"]
      assert_equal 2, inv["transcript_entries"]
      assert inv["sandbox_id"].present?
      assert_not_equal SANDBOX_ID, inv["sandbox_id"]
      assert inv["sandbox_endpoint_id"].present?
      assert_not_equal SANDBOX_ENDPOINT_ID, inv["sandbox_endpoint_id"]

      latest = HostedPlacement.confirmed.where(session_id: SESSION_ID).order(:id).last
      assert_equal "running", latest.status
      assert_not_equal HARNESS_ID, latest.harness_id
      assert_equal inv["sandbox_id"], latest.sandbox_id
      assert_equal inv["sandbox_endpoint_id"], latest.sandbox_endpoint_id

      # Transcript now has all 3 entries (2 prior + 1 new)
      get "/v1/sessions/#{SESSION_ID}/transcript", headers: AUTH
      assert_response :ok
      assert_equal ["earlier work", "earlier answer", "continue from durable transcript"],
        response.parsed_body.fetch("entries").map { |e| e["content"] }
    end
  end

  test "resumes an archived session when plane env ARCHIVED_SESSION_REINVOCATION_POLICY=resume without catalog" do
    with_broker do
      ENV["ARCHIVED_SESSION_REINVOCATION_POLICY"] = "resume"

      placement = create_running_session
      SessionTranscript.append!(placement: placement, role: "user", content: "plane-policy prior prompt")

      post "/v1/sessions/#{SESSION_ID}/archive", headers: AUTH
      assert_response :ok

      post "/v1/sessions/#{SESSION_ID}/invocations",
        params: {prompt: "resume via plane policy"},
        headers: AUTH,
        as: :json
      assert_response :created
      inv = response.parsed_body
      assert_equal true, inv["resumed_from_archive"]
      assert_equal 1, inv["transcript_entries"]
      assert_not_equal SANDBOX_ID, inv["sandbox_id"]
      assert_not_equal SANDBOX_ENDPOINT_ID, inv["sandbox_endpoint_id"]
    end
  end
end
