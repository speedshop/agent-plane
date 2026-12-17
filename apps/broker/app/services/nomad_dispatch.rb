require "cgi"
require "ipaddr"
require "openssl"
require "uri"

class NomadDispatch
  class CapacityExhausted < StandardError; end

  EVAL_POLL_WINDOW_SECONDS = 0.5
  EVAL_POLL_INTERVAL_SECONDS = 0.05
  CONFIG_KEYS = %w[address ca_file cert_file harness_job key_file namespace sandbox_job token_file].freeze
  NAME = /\A[A-Za-z0-9][A-Za-z0-9_-]{0,127}\z/
  DNS_LABEL = /\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/
  SANDBOX_PROFILE = [1, 512].freeze
  SANDBOX_MIN_CPU_MHZ = 100
  SANDBOX_MIN_MEMORY_MIB = 256
  SANDBOX_VMM_OVERHEAD_MIB = 512
  raise "SANDBOX_VMM_OVERHEAD_MIB must be >= 256 MiB" if SANDBOX_VMM_OVERHEAD_MIB < 256
  MAX_REPLY_BYTES = 4096
  MAX_JOB_BYTES = 65_536
  STRIPPED_JOB_FIELDS = %w[
    CreateIndex Dispatched JobModifyIndex ModifyIndex ParameterizedJob
    ParentID Stable Status StatusDescription SubmitTime Version
  ].freeze

  def initialize(path)
    config = CompactJws.parse_json(read_file(path, 8192), allow_comments: false)
    unless config.is_a?(Hash) && config.keys.sort == CONFIG_KEYS && config.values.all?(String)
      raise ArgumentError
    end

    @address = origin(config.fetch("address"))
    @namespace, @sandbox_job, @harness_job = config.values_at("namespace", "sandbox_job", "harness_job")
    unless [@namespace, @sandbox_job, @harness_job].all? { |name| NAME.match?(name) } &&
        @namespace != "default" && @sandbox_job != @harness_job
      raise ArgumentError
    end

    certificates = OpenSSL::X509::Certificate.load(read_file(config.fetch("cert_file"), 64 * 1024))
    cert = certificates.shift
    key = OpenSSL::PKey.read(read_file(config.fetch("key_file"), 16 * 1024, secret: true), "")
    raise ArgumentError unless cert&.check_private_key(key)

    anchors = OpenSSL::X509::Certificate.load(read_file(config.fetch("ca_file"), 64 * 1024))
    raise ArgumentError if anchors.empty?
    store = OpenSSL::X509::Store.new
    anchors.each { |anchor| store.add_cert(anchor) }
    @ssl = {cert: cert, key: key, extra_chain_cert: certificates, cert_store: store,
      verify_mode: OpenSSL::SSL::VERIFY_PEER, verify_hostname: true, min_version: OpenSSL::SSL::TLS1_2_VERSION}
    @token = read_file(config.fetch("token_file"), 4096, secret: true).delete_suffix("\n").freeze
    raise ArgumentError unless BrokerSettings::TOKEN.match?(@token)
  rescue ArgumentError, JSON::ParserError, URI::Error, SystemCallError, IOError, OpenSSL::OpenSSLError
    raise ArgumentError, "Invalid BROKER_NOMAD_FILE configuration", cause: nil
  end

  def inspect = "#<NomadDispatch>"

  def dispatch(lease, settings)
    lease.reload
    if lease.is_a?(SandboxLease)
      placement = lease.sandbox_id
      kind = "sandbox"
      raise ProvisionerClient::Unconfirmed unless lease.placed_on?(settings)
      profile_ok = lease.cpus.between?(BrokerSettings::CPU_RANGE.begin, BrokerSettings::CPU_RANGE.end) &&
        lease.memory_mib.between?(BrokerSettings::MEMORY_RANGE.begin, BrokerSettings::MEMORY_RANGE.end)
    elsif lease.is_a?(HarnessLease)
      placement = lease.harness_id
      kind = "harness"
      profile_ok = [lease.cpus, lease.memory_mib] == [HarnessLaunch::CPU, HarnessLaunch::MEMORY]
    else
      raise ProvisionerClient::Unconfirmed
    end
    unless LaunchAuthorization::OPERATION_ID.match?(placement) && profile_ok &&
        lease.class.authorized(settings).exists?(lease.id) && lease.status == "reserved" &&
        lease.signed_lease.present? && lease.expires_at > Time.now.to_i
      raise ProvisionerClient::Unconfirmed
    end

    if lease.is_a?(SandboxLease)
      dispatch_sandbox_job(lease, placement)
    else
      dispatch_parameterized_job(@harness_job, lease, placement)
    end

    Rails.logger.info("nomad dispatch confirmed kind=#{kind} placement_id=#{placement} cpus=#{lease.cpus} memory_mib=#{lease.memory_mib}")
  rescue HTTPX::Error, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError, JSON::ParserError
    raise ProvisionerClient::Unconfirmed, cause: nil
  end

  private

  def dispatch_parameterized_job(parent, lease, placement)
    endpoint = "#{@address}/v1/job/#{parent}/dispatch?namespace=#{@namespace}&idempotency_token=#{placement}"
    remaining = lease.expires_at - Time.now.to_f
    raise ProvisionerClient::Unconfirmed unless remaining.positive?

    session = NomadHttp.session(MAX_REPLY_BYTES, timeout: [remaining, 20].min, ssl: @ssl)
    request = session.build_request(:post, endpoint, headers: {"X-Nomad-Token" => @token}, json: {Meta: {placement: placement}})
    request.on(:headers) { raise ProvisionerClient::Unconfirmed if Time.now.to_i >= lease.expires_at }
    reply = session.request(request)
    ensure_ok_reply!(reply, step: "dispatch_parameterized_job")

    result = NomadHttp.json(reply)
    dispatched_id = result["DispatchedJobID"] if result.is_a?(Hash)
    eval_id = result["EvalID"] if result.is_a?(Hash)
    prefix = "#{parent}/dispatch-"
    unless dispatched_id.is_a?(String) && dispatched_id.start_with?(prefix) && NAME.match?(dispatched_id.delete_prefix(prefix))
      raise ProvisionerClient::Unconfirmed
    end
    verify_evaluation!(eval_id, job_id: dispatched_id, remaining: remaining) if eval_id.is_a?(String) && NAME.match?(eval_id)
  ensure
    reply&.close
    session&.close
  end

  def dispatch_sandbox_job(lease, placement)
    template = fetch_sandbox_template(lease)
    job = build_sandbox_job(template, lease, placement)

    remaining = lease.expires_at - Time.now.to_f
    raise ProvisionerClient::Unconfirmed unless remaining.positive?

    endpoint = "#{@address}/v1/jobs?namespace=#{@namespace}"
    session = NomadHttp.session(MAX_REPLY_BYTES, timeout: [remaining, 20].min, ssl: @ssl)
    request = session.build_request(:post, endpoint, headers: {"X-Nomad-Token" => @token}, json: {Job: job})
    request.on(:headers) { raise ProvisionerClient::Unconfirmed if Time.now.to_i >= lease.expires_at }
    reply = session.request(request)
    ensure_ok_reply!(reply, step: "submit_sandbox_job")

    result = NomadHttp.json(reply)
    eval_id = result["EvalID"] if result.is_a?(Hash)
    raise ProvisionerClient::Unconfirmed unless eval_id.is_a?(String) && NAME.match?(eval_id)
    verify_evaluation!(eval_id, job_id: job.fetch("ID"), remaining: remaining)
  ensure
    reply&.close
    session&.close
  end

  def verify_evaluation!(eval_id, job_id:, remaining:)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + [EVAL_POLL_WINDOW_SECONDS, remaining].min
    endpoint = "#{@address}/v1/evaluation/#{CGI.escape(eval_id)}?namespace=#{@namespace}"

    loop do
      time_left = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      return if time_left <= 0

      session = NomadHttp.session(MAX_JOB_BYTES, timeout: [time_left, 2].min, ssl: @ssl)
      reply = session.request(:get, endpoint, headers: {"X-Nomad-Token" => @token})
      if reply.is_a?(HTTPX::Response) && reply.status == 200
        evaluation = NomadHttp.json(reply, max_nesting: 12)
        if evaluation.is_a?(Hash)
          failed = evaluation["FailedTGAllocs"]
          if failed.is_a?(Hash) && !failed.empty?
            Rails.logger.warn("nomad placement capacity exhausted job_id=#{job_id} eval_id=#{eval_id} groups=#{failed.keys.join(",")}")
            purge_job!(job_id)
            raise CapacityExhausted, "Nomad failed to place #{job_id}: #{failed.keys.join(", ")}"
          end
          return unless evaluation["Status"] == "pending"
        else
          return
        end
      else
        return
      end

      sleep_for = [EVAL_POLL_INTERVAL_SECONDS, deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)].min
      return if sleep_for <= 0

      sleep(sleep_for)
    ensure
      reply&.close
      session&.close
    end
  rescue HTTPX::Error, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError, JSON::ParserError, ProvisionerClient::Unconfirmed
    nil
  end

  def purge_job!(job_id)
    endpoint = "#{@address}/v1/job/#{CGI.escape(job_id)}?purge=true&namespace=#{@namespace}"
    session = NomadHttp.session(MAX_REPLY_BYTES, timeout: 2, ssl: @ssl)
    reply = session.request(:delete, endpoint, headers: {"X-Nomad-Token" => @token})
    nil
  rescue StandardError
    nil
  ensure
    reply&.close
    session&.close
  end

  def fetch_sandbox_template(lease)
    remaining = lease.expires_at - Time.now.to_f
    raise ProvisionerClient::Unconfirmed unless remaining.positive?

    endpoint = "#{@address}/v1/job/#{@sandbox_job}?namespace=#{@namespace}"
    session = NomadHttp.session(MAX_JOB_BYTES, timeout: [remaining, 20].min, ssl: @ssl)
    request = session.build_request(:get, endpoint, headers: {"X-Nomad-Token" => @token})
    request.on(:headers) { raise ProvisionerClient::Unconfirmed if Time.now.to_i >= lease.expires_at }
    reply = session.request(request)
    ensure_ok_reply!(reply, step: "fetch_sandbox_template")

    template = NomadHttp.json(reply, max_nesting: 16)
    raise ProvisionerClient::Unconfirmed unless template.is_a?(Hash)
    template
  ensure
    reply&.close
    session&.close
  end

  def ensure_ok_reply!(reply, step:)
    return if reply.is_a?(HTTPX::Response) && reply.status == 200

    if reply.is_a?(HTTPX::Response)
      Rails.logger.warn("nomad request failed step=#{step} status=#{reply.status}")
    elsif reply.is_a?(HTTPX::ErrorResponse)
      Rails.logger.warn("nomad request failed step=#{step} error=#{reply.error.class}")
    else
      Rails.logger.warn("nomad request failed step=#{step} reply=#{reply.class}")
    end
    raise ProvisionerClient::Unconfirmed
  end

  def build_sandbox_job(template, lease, placement)
    job_id = "#{@sandbox_job}-#{placement}"
    job = Marshal.load(Marshal.dump(template))
    STRIPPED_JOB_FIELDS.each { |field| job.delete(field) }
    job["ID"] = job_id
    job["Name"] = job_id
    job["Namespace"] = @namespace
    job["Type"] = "batch"
    meta = job["Meta"].is_a?(Hash) ? job["Meta"].dup : {}
    job["Meta"] = meta.merge("placement" => placement)

    # Template cpu/memory are enforced as upper limits (passed to smolvm and
    # Nomad MemoryMaxMB); Nomad scheduling reservations use aggressive minimums
    # to bin-pack and allow overcommit across I/O-bound agent workloads.
    cpu_mhz = SANDBOX_MIN_CPU_MHZ
    memory_min_mib = [lease.memory_mib, SANDBOX_MIN_MEMORY_MIB].min
    memory_max_mib = lease.memory_mib + SANDBOX_VMM_OVERHEAD_MIB
    task_groups = job["TaskGroups"]
    raise ProvisionerClient::Unconfirmed unless task_groups.is_a?(Array) && !task_groups.empty?
    task_groups.each do |group|
      tasks = group["Tasks"] if group.is_a?(Hash)
      raise ProvisionerClient::Unconfirmed unless tasks.is_a?(Array) && !tasks.empty?
      tasks.each do |task|
        raise ProvisionerClient::Unconfirmed unless task.is_a?(Hash)
        resources = task["Resources"].is_a?(Hash) ? task["Resources"] : {}
        task["Resources"] = resources.merge(
          "CPU" => cpu_mhz,
          "MemoryMB" => memory_min_mib,
          "MemoryMaxMB" => memory_max_mib
        )
      end
    end
    job
  end

  def origin(address)
    uri = URI.parse(address)
    unless uri.is_a?(URI::HTTPS) && uri.origin == address && uri.path.empty? && !uri.userinfo && !uri.query && !uri.fragment &&
        canonical_host?(uri.hostname) && (1..65535).cover?(uri.port)
      raise ArgumentError
    end
    address.freeze
  end

  def canonical_host?(host)
    return false unless host && host.bytesize.between?(1, 253)
    return IPAddr.new(host).to_s == host if host.include?(":") || /\A[0-9.]+\z/.match?(host)

    host.split(".", -1).all? { |label| DNS_LABEL.match?(label) }
  end

  def read_file(path, limit, secret: false)
    raise ArgumentError unless path.start_with?("/") && !path.match?(/[[:cntrl:]]/)

    flags = File::RDONLY | File::NONBLOCK
    flags |= File::NOFOLLOW if secret
    File.open(path, flags) do |file|
      stat = file.stat
      raise ArgumentError unless stat.file? && stat.size.between?(1, limit)
      raise ArgumentError if secret && (stat.nlink != 1 || (stat.mode & 0o077) != 0)

      data = file.read(limit + 1)
      raise ArgumentError unless data && data.bytesize.between?(1, limit)
      data
    end
  end
end
