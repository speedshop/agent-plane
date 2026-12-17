# frozen_string_literal: true

require "minitest/autorun"
require "fileutils"
require "json"
require "open3"
require "openssl"
require "securerandom"
require "socket"
require "tmpdir"

# End-to-end test booting the real provisioner, broker, and dispatcher Rails
# processes over Unix sockets and driving them through the real `ap` Rust CLI
# against an in-process fake compute runtime that verifies Broker Ed25519 leases.
class ControlPlaneE2ETest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def self.ap_binary
    @ap_binary ||= begin
      target_dir = ENV.fetch("CARGO_TARGET_DIR", File.join(ROOT, "target"))
      bin = File.join(target_dir, "debug", "ap")
      unless File.executable?(bin)
        ok = system("cargo", "build", "--manifest-path", File.join(ROOT, "Cargo.toml"), "-p", "ap", out: File::NULL, err: File::NULL)
        raise "failed to build ap binary" unless ok
      end
      bin
    end
  end

  def setup
    @tmpdir = Dir.mktmpdir("ap-e2e-", "/tmp")
    File.chmod(0o700, @tmpdir)
    @pids = []

    @repo = "octocat/Hello-World"
    @compartment = "personal"
    @host_id = SecureRandom.uuid
    @audience = SecureRandom.uuid
    @revision = SecureRandom.uuid

    @operator_token = SecureRandom.hex(32)
    @dispatcher_token = SecureRandom.hex(32)
    @broker_token = SecureRandom.hex(32)
    @provisioner_token = SecureRandom.hex(32)

    @operator_key = OpenSSL::PKey.generate_key("ED25519")
    @signing_key = OpenSSL::PKey.generate_key("ED25519")

    @operator_priv_path = write_private("operator-private.pem", @operator_key.private_to_pem)
    @operator_pub_path = write_private("operator.pem", @operator_key.public_to_pem)
    @signing_priv_path = write_private("signing.pem", @signing_key.private_to_pem)
    @signing_pub_path = write_private("broker.pem", @signing_key.public_to_pem)

    @runtime_sock = File.join(@tmpdir, "runtime.sock")
    @provisioner_sock = File.join(@tmpdir, "provisioner.sock")
    @broker_sock = File.join(@tmpdir, "broker.sock")
    @dispatcher_sock = File.join(@tmpdir, "dispatcher.sock")

    write_private("operator.token", @operator_token)
    write_private("client.json", JSON.generate({
      dispatcher_url: "unix://#{@dispatcher_sock}",
      broker_id: @audience,
      project: @repo,
      compartment: @compartment,
      policy_revision: @revision,
      repository: @repo
    }))

    @runtime_events = []
    @sandboxes = {}
    @runtime_mutex = Mutex.new
    start_fake_runtime!

    start_rails_service!("apps/provisioner", @provisioner_sock, {
      "RAILS_ENV" => "production",
      "SECRET_KEY_BASE" => SecureRandom.hex(32),
      "PROVISIONER_DATA_DIR" => File.join(@tmpdir, "provisioner-data"),
      "PROVISIONER_RUNTIME_ID" => @host_id,
      "PROVISIONER_BROKER_TOKEN" => @broker_token,
      "PROVISIONER_RUNTIME_TOKEN" => @provisioner_token,
      "PROVISIONER_LEASE_PUBLIC_KEY_FILE" => @signing_pub_path,
      "PROVISIONER_RUNTIME_SOCKET" => @runtime_sock
    })

    start_rails_service!("apps/broker", @broker_sock, {
      "RAILS_ENV" => "production",
      "SECRET_KEY_BASE" => SecureRandom.hex(32),
      "BROKER_DB_PATH" => File.join(@tmpdir, "broker-data", "broker.sqlite3"),
      "BROKER_ID" => @audience,
      "BROKER_PROJECT" => @repo,
      "BROKER_COMPARTMENT" => @compartment,
      "BROKER_REPOSITORY" => @repo,
      "BROKER_POLICY_REVISION" => @revision,
      "BROKER_OPERATOR_PUBLIC_KEY_FILE" => @operator_pub_path,
      "BROKER_LEASE_PRIVATE_KEY_FILE" => @signing_priv_path,
      "BROKER_DISPATCHER_TOKEN" => @dispatcher_token,
      "BROKER_PROVISIONER_TOKEN" => @broker_token,
      "BROKER_RUNTIME_ID" => @host_id,
      "BROKER_PROVISIONER_URL" => "unix://#{@provisioner_sock}",
      "BROKER_MAX_CPUS" => "4",
      "BROKER_MAX_MEMORY_MIB" => "4096",
      "BROKER_MAX_LEASE_SECONDS" => "300"
    })

    start_rails_service!("apps/dispatcher", @dispatcher_sock, {
      "RAILS_ENV" => "production",
      "SECRET_KEY_BASE" => SecureRandom.hex(32),
      "DISPATCHER_DATA_DIR" => File.join(@tmpdir, "dispatcher-data"),
      "DISPATCHER_OPERATOR_TOKEN" => @operator_token,
      "DISPATCHER_OPERATOR_PUBLIC_KEY_FILE" => @operator_pub_path,
      "DISPATCHER_BROKER_TOKEN" => @dispatcher_token,
      "DISPATCHER_BROKER_ID" => @audience,
      "DISPATCHER_BROKER_URL" => "unix://#{@broker_sock}",
      "DISPATCHER_PROJECT" => @repo,
      "DISPATCHER_COMPARTMENT" => @compartment,
      "DISPATCHER_REPOSITORY" => @repo,
      "DISPATCHER_POLICY_REVISION" => @revision
    })
  end

  def teardown
    @pids.each do |pid|
      Process.kill("TERM", pid) rescue nil
    end
    @pids.each do |pid|
      Process.waitpid(pid) rescue nil
    end
    @runtime_server&.close rescue nil
    @runtime_thread&.kill rescue nil
    FileUtils.rm_rf(@tmpdir) if @tmpdir && Dir.exist?(@tmpdir)
  end

  def test_ap_run_end_to_end_verifies_signed_lease_and_returns_output
    stdout, stderr, status = run_ap("run", "--github", @repo, "--", "echo hello-e2e")
    assert_equal 0, status.exitstatus, "ap run failed: stdout=#{stdout.inspect} stderr=#{stderr.inspect}"
    assert_includes stdout, "hello-e2e"

    creates = @runtime_events.select { |e| e[:action] == :create }
    assert_equal 1, creates.size
    assert_equal @host_id, creates.first[:claims]["aud"]
    assert_equal @repo, creates.first[:claims]["repository"]
    assert_equal "echo hello-e2e", creates.first[:claims]["command"]
  end

  def test_unauthorized_repository_fails_closed
    _stdout, _stderr, status = run_ap("run", "--github", "evil/unauthorized", "--", "echo nope")
    refute_equal 0, status.exitstatus, "expected unauthorized repository to be rejected"
    assert_empty @runtime_events, "unauthorized launch must never reach compute runtime"
  end

  def test_ap_cancel_propagates_signed_cancel_lease_to_runtime
    # Start a sandbox that stays running until cancelled.
    t = Thread.new { run_ap("run", "--github", @repo, "--", "sleep-until-cancelled") }

    sandbox_id = wait_until(10) do
      @runtime_mutex.synchronize { @sandboxes.keys.first }
    end
    assert sandbox_id, "expected sandbox to start on fake runtime"

    # Wait until dispatcher has recorded the running sandbox before cancelling.
    recorded = wait_until(10) do
      out, _err, st = run_ap("sandbox", sandbox_id)
      st.exitstatus == 0 && out.include?("running")
    end
    assert recorded, "expected dispatcher to record running sandbox #{sandbox_id}"

    stdout, stderr, status = run_ap("cancel", sandbox_id)
    assert_equal 0, status.exitstatus, "ap cancel failed: stdout=#{stdout.inspect} stderr=#{stderr.inspect}"

    _run_out, _run_err, _run_status = t.value
    cancels = @runtime_events.select { |e| e[:action] == :cancel }
    assert_equal 1, cancels.size
    assert_equal sandbox_id, cancels.first[:sandbox_id]

    _show_out, show_err, show_status = run_ap("sandbox", sandbox_id)
    assert_equal 143, show_status.exitstatus, "expected cancelled sandbox exit code 143: #{show_err}"
    assert_includes show_err, "cancelled"
  end

  private

  def write_private(name, content)
    path = File.join(@tmpdir, name)
    File.write(path, content)
    File.chmod(0o600, path)
    path
  end

  def run_ap(*args)
    Open3.capture3(self.class.ap_binary, "--home", @tmpdir, *args)
  end

  def start_rails_service!(rel_dir, sock_path, env)
    dir = File.join(ROOT, rel_dir)
    data_dir = env["PROVISIONER_DATA_DIR"] || env["DISPATCHER_DATA_DIR"] || File.dirname(env["BROKER_DB_PATH"])
    FileUtils.mkdir_p(data_dir)
    log_path = File.join(@tmpdir, "#{File.basename(rel_dir)}.log")

    migrate_ok = Bundler.with_unbundled_env do
      system(env, "bundle", "exec", "bin/rails", "db:migrate", chdir: dir, out: log_path, err: log_path)
    end
    raise "db:migrate failed for #{rel_dir}: #{File.read(log_path)}" unless migrate_ok

    pid = Bundler.with_unbundled_env do
      Process.spawn(
        env,
        "bundle", "exec", "puma", "-C", "-", "-t", "2:4", "-b", "unix://#{sock_path}",
        chdir: dir, out: [log_path, "a"], err: [log_path, "a"]
      )
    end
    @pids << pid

    ready = wait_until(20) { File.socket?(sock_path) }
    raise "#{rel_dir} did not bind #{sock_path}:\n#{File.read(log_path)}" unless ready
  end

  def start_fake_runtime!
    File.delete(@runtime_sock) if File.exist?(@runtime_sock)
    @runtime_server = UNIXServer.new(@runtime_sock)
    File.chmod(0o600, @runtime_sock)

    @runtime_thread = Thread.new do
      loop do
        conn = @runtime_server.accept rescue break
        Thread.new(conn) { |c| handle_runtime_conn(c) }
      end
    end
  end

  def handle_runtime_conn(conn)
    request_line = conn.gets
    return unless request_line

    method, path, = request_line.split(" ", 3)
    headers = {}
    while (line = conn.gets) && line != "\r\n"
      k, v = line.split(":", 2)
      headers[k.downcase.strip] = v.strip if k && v
    end
    len = headers["content-length"].to_i
    body = len > 0 ? conn.read(len) : ""

    if headers["authorization"] != "Bearer #{@provisioner_token}"
      return write_http(conn, 401, {error: "unauthorized"})
    end

    if method == "POST" && path == "/v1/sandboxes"
      payload = JSON.parse(body)
      claims = verify_jws!(payload.fetch("lease"))
      sid = claims.fetch("sub")
      cmd = claims.fetch("command")
      record = if cmd == "sleep-until-cancelled"
        {sandbox_id: sid, status: "running"}
      else
        {sandbox_id: sid, status: "exited", exit_code: 0, stdout: "#{cmd.sub(/\Aecho\s+/, "")}\n", stderr: ""}
      end
      @runtime_mutex.synchronize do
        @sandboxes[sid] = record
        @runtime_events << {action: :create, sandbox_id: sid, claims: claims}
      end
      write_http(conn, 200, record)
    elsif method == "GET" && path =~ %r{\A/v1/sandboxes/([0-9a-f]{32})\z}
      sid = Regexp.last_match(1)
      record = @runtime_mutex.synchronize { @sandboxes[sid] }
      record ? write_http(conn, 200, record) : write_http(conn, 404, {error: "not_found"})
    elsif method == "POST" && path =~ %r{\A/v1/sandboxes/([0-9a-f]{32})/cancel\z}
      sid = Regexp.last_match(1)
      payload = JSON.parse(body)
      claims = verify_jws!(payload.fetch("lease"))
      @runtime_mutex.synchronize do
        @runtime_events << {action: :cancel, sandbox_id: sid, claims: claims}
        @sandboxes[sid] = {sandbox_id: sid, status: "exited", exit_code: 143, stdout: "", stderr: "cancelled\n"}
      end
      write_http(conn, 200, {sandbox_id: sid, status: "exited"})
    else
      write_http(conn, 404, {error: "not_found"})
    end
  rescue => e
    write_http(conn, 400, {error: e.message}) rescue nil
  ensure
    conn.close rescue nil
  end

  def verify_jws!(token)
    header_b64, payload_b64, sig_b64 = token.split(".", 3)
    raise "malformed jws" unless header_b64 && payload_b64 && sig_b64

    sig = decode_b64url(sig_b64)
    verified = @signing_key.verify(nil, sig, "#{header_b64}.#{payload_b64}")
    raise "invalid broker lease signature" unless verified

    JSON.parse(decode_b64url(payload_b64))
  end

  def decode_b64url(str)
    padded = str.tr("-_", "+/")
    padded += "=" * ((4 - padded.length % 4) % 4)
    padded.unpack1("m0")
  end

  def write_http(conn, status, obj)
    json = JSON.generate(obj)
    conn.write("HTTP/1.1 #{status} OK\r\nContent-Type: application/json\r\nContent-Length: #{json.bytesize}\r\nConnection: close\r\n\r\n#{json}")
  end

  def wait_until(seconds)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    loop do
      val = yield
      return val if val
      return nil if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
      sleep 0.05
    end
  end
end
