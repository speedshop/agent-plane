# frozen_string_literal: true

module PlacementMetadata
  HEADER = "X-AP-Placement"
  FIELDS = %w[compute_surface sandbox_runtime surface_lifecycle].freeze
  LIFECYCLE_KEYS = %w[sandbox_idle_suspend_seconds harness_idle_suspend_seconds archive_after_seconds disk_high_water_percent].freeze

  def self.read(reply)
    raw = reply.headers[HEADER.downcase].to_s
    return {} if raw.empty? || raw.bytesize > 2048

    metadata = JSON.parse(raw, max_nesting: 3)
    return {} unless metadata.is_a?(Hash)
    metadata = metadata.slice(*FIELDS)
    metadata.slice("compute_surface", "sandbox_runtime").each_value do |value|
      return {} unless value.is_a?(String) && /\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\z/.match?(value)
    end
    if metadata.key?("surface_lifecycle")
      lifecycle = metadata["surface_lifecycle"]
      return {} unless lifecycle.is_a?(Hash) && (lifecycle.keys - LIFECYCLE_KEYS).empty? &&
        lifecycle.values.all? { |n| n.is_a?(Integer) && n.positive? }
    end
    metadata
  rescue JSON::ParserError
    {}
  end

  def self.for_record(record)
    metadata = JSON.parse(record.placement_metadata_json.presence || "{}")
    metadata.slice(*FIELDS)
  end

  def self.forward(response, lease)
    response.headers[HEADER] = lease.placement_metadata_json if lease.placement_metadata_json.present?
  end
end
