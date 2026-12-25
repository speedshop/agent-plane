class SessionUsage < ActiveRecord::Base
  validates :session_id, presence: true, uniqueness: true
  validates :request_count, :input_tokens, :output_tokens, :cache_read_tokens, :cache_creation_tokens, :total_tokens, :cost_usd_micros,
    numericality: {only_integer: true, greater_than_or_equal_to: 0}

  def self.for_session(session_id)
    find_by(session_id: session_id) || new(
      session_id: session_id,
      request_count: 0,
      input_tokens: 0,
      output_tokens: 0,
      cache_read_tokens: 0,
      cache_creation_tokens: 0,
      total_tokens: 0,
      cost_usd_micros: 0
    )
  end

  def self.record_call!(session_id:, input_tokens:, output_tokens:, cache_read_tokens: 0, cache_creation_tokens: 0, cost_usd_micros: 0, request_count: 1)
    in_tok = [input_tokens.to_i, 0].max
    out_tok = [output_tokens.to_i, 0].max
    cache_tok = [cache_read_tokens.to_i, 0].max
    cache_write_tok = [cache_creation_tokens.to_i, 0].max
    cost = [cost_usd_micros.to_i, 0].max
    req = [request_count.to_i, 0].max

    transaction do
      record = find_by(session_id: session_id) || create_empty!(session_id)
      record.with_lock do
        record.request_count += req
        record.input_tokens += in_tok
        record.output_tokens += out_tok
        record.cache_read_tokens += cache_tok
        record.cache_creation_tokens += cache_write_tok
        record.total_tokens += (in_tok + out_tok)
        record.cost_usd_micros += cost
        record.save!
      end
      record
    end
  end

  def self.create_empty!(session_id)
    create!(session_id: session_id)
  rescue ActiveRecord::RecordNotUnique
    find_by!(session_id: session_id)
  end
  private_class_method :create_empty!

  def cost_usd
    (cost_usd_micros / 1_000_000.0).round(6)
  end

  def as_api_json(limits: nil)
    hash = {
      "session_id" => session_id,
      "request_count" => request_count,
      "input_tokens" => input_tokens,
      "output_tokens" => output_tokens,
      "cache_read_tokens" => cache_read_tokens,
      "cache_creation_tokens" => cache_creation_tokens,
      "total_tokens" => total_tokens,
      "cost_usd_micros" => cost_usd_micros,
      "cost_usd" => cost_usd
    }
    hash["limits"] = limits if limits
    hash
  end
end
