class SessionUsage < ActiveRecord::Base
  COUNTERS = %w[input_tokens output_tokens cache_read_tokens cost_usd_micros request_count].freeze

  validates :owner, :broker_id, :session_id, presence: true
  validates :input_tokens, :output_tokens, :cache_read_tokens, :cost_usd_micros, :request_count,
    numericality: {only_integer: true, greater_than_or_equal_to: 0}

  def self.record_delta!(owner:, broker_id:, session_id:, deltas:)
    transaction do
      record = find_by(owner: owner, broker_id: broker_id, session_id: session_id) ||
        create_empty!(owner: owner, broker_id: broker_id, session_id: session_id)

      record.with_lock do
        COUNTERS.each do |field|
          delta = deltas.fetch(field, 0)
          record[field] += delta
        end
        record.save!
      end
      record
    end
  end

  def self.empty_json(session_id)
    {
      "session_id" => session_id,
      "input_tokens" => 0,
      "output_tokens" => 0,
      "cache_read_tokens" => 0,
      "total_tokens" => 0,
      "request_count" => 0,
      "cost_usd_micros" => 0,
      "cost_usd" => 0.0
    }
  end

  def self.create_empty!(owner:, broker_id:, session_id:)
    create!(owner: owner, broker_id: broker_id, session_id: session_id)
  rescue ActiveRecord::RecordNotUnique
    find_by!(owner: owner, broker_id: broker_id, session_id: session_id)
  end
  private_class_method :create_empty!

  def total_tokens
    input_tokens + output_tokens
  end

  def cost_usd
    (cost_usd_micros / 1_000_000.0).round(6)
  end

  def as_api_json
    {
      "session_id" => session_id,
      "input_tokens" => input_tokens,
      "output_tokens" => output_tokens,
      "cache_read_tokens" => cache_read_tokens,
      "total_tokens" => total_tokens,
      "request_count" => request_count,
      "cost_usd_micros" => cost_usd_micros,
      "cost_usd" => cost_usd
    }
  end
end
