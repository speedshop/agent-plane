require "httpx"
require "json"

class DispatcherUsageReporter
  def self.report!(settings:, session_id:, input_tokens:, output_tokens:, cache_read_tokens: 0, cost_usd_micros: 0, request_count: 1, session_usage: nil)
    return false unless settings&.dispatcher_uri && settings.dispatcher_usage_token

    uri = settings.dispatcher_uri.merge("/v1/sessions/#{session_id}/usage")
    payload = {
      input_tokens: [input_tokens.to_i, 0].max,
      output_tokens: [output_tokens.to_i, 0].max,
      cache_read_tokens: [cache_read_tokens.to_i, 0].max,
      cost_usd_micros: [cost_usd_micros.to_i, 0].max,
      request_count: [request_count.to_i, 0].max
    }

    transport = settings.dispatcher_socket ? {transport: "unix", addresses: [settings.dispatcher_socket]} : {}
    session = HTTPX.with(
      **transport,
      http1_class: BoundedHttp1,
      ssl: {alpn_protocols: ["http/1.1"]},
      timeout: {connect_timeout: 2, write_timeout: 2, read_timeout: 5, total_request_timeout: 5},
      headers: {
        "Authorization" => "Bearer #{settings.dispatcher_usage_token}",
        "Content-Type" => "application/json",
        "Accept" => "application/json",
        "Connection" => "close"
      }
    )
    response = session.post(uri, json: payload)
    if response.is_a?(HTTPX::Response) && response.status == 200
      session_usage&.update_columns(last_reported_at: Time.current)
      true
    else
      status = response.is_a?(HTTPX::Response) ? response.status : response.class.name
      Rails.logger.warn("dispatcher usage report failed session_id=#{session_id} status=#{status}")
      false
    end
  rescue HTTPX::Error, SocketError, SystemCallError, IOError, OpenSSL::SSL::SSLError => error
    Rails.logger.warn("dispatcher usage report error session_id=#{session_id} error=#{error.class}: #{error.message}")
    false
  ensure
    session&.close
  end
end
