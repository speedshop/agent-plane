require "ipaddr"
require "openssl"
require "uri"

class NomadDispatch
  CONFIG_KEYS = %w[address ca_file cert_file harness_job key_file namespace sandbox_job token_file].freeze
  NAME = /\A[A-Za-z0-9][A-Za-z0-9_-]{0,127}\z/
  DNS_LABEL = /\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/
  SANDBOX_PROFILE = [1, 512].freeze
  MAX_REPLY_BYTES = 4096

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
      parent = @sandbox_job
      placement = lease.sandbox_id
      profile = SANDBOX_PROFILE
      kind = "sandbox"
      raise ProvisionerClient::Unconfirmed unless lease.placed_on?(settings)
    elsif lease.is_a?(HarnessLease)
      parent = @harness_job
      placement = lease.harness_id
      profile = [HarnessLaunch::CPU, HarnessLaunch::MEMORY]
      kind = "harness"
    else
      raise ProvisionerClient::Unconfirmed
    end
    profile_ok = if lease.is_a?(SandboxLease) && settings.catalog
      lease.cpus.between?(1, settings.max_cpus) && lease.memory_mib.between?(256, settings.max_memory_mib)
    else
      [lease.cpus, lease.memory_mib] == profile
    end
    unless LaunchAuthorization::OPERATION_ID.match?(placement) && profile_ok &&
        lease.class.authorized(settings).exists?(lease.id) && lease.status == "reserved" &&
        lease.signed_lease.present? && lease.expires_at > Time.now.to_i
      raise ProvisionerClient::Unconfirmed
    end

    endpoint = "#{@address}/v1/job/#{parent}/dispatch?namespace=#{@namespace}&idempotency_token=#{placement}"
    remaining = lease.expires_at - Time.now.to_f
    raise ProvisionerClient::Unconfirmed unless remaining.positive?

    session = NomadHttp.session(MAX_REPLY_BYTES, timeout: [remaining, 20].min, ssl: @ssl)
    request = session.build_request(:post, endpoint, headers: {"X-Nomad-Token" => @token}, json: {Meta: {placement: placement}})
    request.on(:headers) { raise ProvisionerClient::Unconfirmed if Time.now.to_i >= lease.expires_at }
    reply = session.request(request)
    raise ProvisionerClient::Unconfirmed unless reply.is_a?(HTTPX::Response) && reply.status == 200

    result = NomadHttp.json(reply)
    dispatched_id = result["DispatchedJobID"] if result.is_a?(Hash)
    prefix = "#{parent}/dispatch-"
    unless dispatched_id.is_a?(String) && dispatched_id.start_with?(prefix) && NAME.match?(dispatched_id.delete_prefix(prefix))
      raise ProvisionerClient::Unconfirmed
    end

    Rails.logger.info("nomad dispatch confirmed kind=#{kind} placement_id=#{placement}")
  rescue HTTPX::Error, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError, JSON::ParserError
    raise ProvisionerClient::Unconfirmed, cause: nil
  ensure
    reply&.close
    session&.close
  end

  private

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
