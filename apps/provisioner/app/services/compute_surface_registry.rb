# frozen_string_literal: true

require "json"

class ComputeSurfaceRegistry
  MUTEX = Mutex.new

  def self.default
    MUTEX.synchronize do
      @default ||= from_env_and_db(ENV)
    end
  end

  def self.configure!(surfaces)
    MUTEX.synchronize do
      @default = new(surfaces, persist: false)
    end
  end

  def self.reset!
    MUTEX.synchronize do
      @default = nil
    end
  end

  def self.from_env_and_db(env = ENV)
    registry = from_env(env, persist: true)
    load_persisted_surfaces(registry)
    registry
  end

  def self.load_persisted_surfaces(registry)
    return unless db_available?

    ComputeSurfaceRecord.order(:id).each do |record|
      registry.upsert(record.to_compute_surface, persist: false)
    end
  rescue ActiveRecord::StatementInvalid, ActiveRecord::NoDatabaseError
    nil
  end

  def self.db_available?
    return false unless defined?(ComputeSurfaceRecord)

    ActiveRecord::Base.connection_pool.with_connection do |conn|
      conn.data_source_exists?("compute_surfaces")
    end
  rescue ActiveRecord::StatementInvalid, ActiveRecord::NoDatabaseError, ActiveRecord::ConnectionNotEstablished
    false
  end

  def self.from_env(env = ENV, persist: false)
    raw = env["PROVISIONER_COMPUTE_SURFACES"]
    if raw && !raw.strip.empty?
      parsed = JSON.parse(raw)
      raise ArgumentError, "PROVISIONER_COMPUTE_SURFACES must be a JSON array" unless parsed.is_a?(Array)

      return new(parsed.map { |entry| ComputeSurface.from_h(entry) }, persist: persist)
    end

    surface_mode = env.fetch("PROVISIONER_SURFACE", "direct")
    default_surface = if surface_mode == "nomad"
      ComputeSurface.new(
        id: "nomad-sandboxes",
        kind: "nomad",
        runtimes: %w[smolvm docker],
        os: "linux",
        arch: ComputeSurface.host_arch,
        features: [],
        tier: "owned",
        workloads: %w[sandbox harness],
        metadata: {"namespace" => "sandboxes"}
      )
    else
      ComputeSurface.new(
        id: "local-smolvm",
        kind: "local",
        runtimes: %w[smolvm],
        os: ComputeSurface.host_os,
        arch: ComputeSurface.host_arch,
        features: [],
        tier: "owned",
        workloads: %w[sandbox harness]
      )
    end

    new([default_surface], persist: persist)
  end

  def initialize(surfaces = [], persist: false)
    @persist = persist
    @surfaces = []
    @by_id = {}
    Array(surfaces).each { |surface| register(surface) }
  end

  def register(surface)
    entry = surface.is_a?(ComputeSurface) ? surface : ComputeSurface.from_h(surface)
    raise ArgumentError, "Duplicate compute surface id: #{entry.id}" if @by_id.key?(entry.id)

    @surfaces << entry
    @by_id[entry.id] = entry
    entry
  end

  def upsert(surface, persist: @persist)
    entry = surface.is_a?(ComputeSurface) ? surface : ComputeSurface.from_h(surface)
    if @by_id.key?(entry.id)
      idx = @surfaces.index { |s| s.id == entry.id }
      @surfaces[idx] = entry if idx
    else
      @surfaces << entry
    end
    @by_id[entry.id] = entry
    persist_record!(entry) if persist
    entry
  end

  def persist_record!(entry)
    return unless self.class.db_available?

    record = ComputeSurfaceRecord.find_or_initialize_by(surface_id: entry.id)
    record.descriptor_json = JSON.generate(entry.to_h)
    record.save!
  rescue ActiveRecord::StatementInvalid, ActiveRecord::NoDatabaseError
    nil
  end

  def all
    @surfaces.dup
  end

  def find(id)
    @by_id[id.to_s]
  end

  def ids
    @surfaces.map(&:id)
  end
end
