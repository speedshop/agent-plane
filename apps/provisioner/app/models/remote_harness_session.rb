# frozen_string_literal: true

require "base64"
require "digest"

class RemoteHarnessSession < ActiveRecord::Base
  STATUSES = %w[starting running suspended exited].freeze
  MAX_BUFFER_BYTES = 2 * 1024 * 1024

  validates :harness_id, presence: true, uniqueness: true
  validates :surface_id, :session_id, :guest_token_sha256, presence: true
  validates :status, inclusion: {in: STATUSES}

  def authenticate_guest?(bearer_header)
    raw = bearer_header.to_s
    return false unless raw.start_with?("Bearer ")

    token = raw.delete_prefix("Bearer ")
    return false if token.empty?

    ActiveSupport::SecurityUtils.secure_compare(Digest::SHA256.hexdigest(token), guest_token_sha256)
  end

  def pane_exchange!(offset:, input_b64:, eof:)
    with_lock do
      reload
      if input_b64.present?
        current_in = decode_b64(inbound_bytes_b64)
        incoming = decode_b64(input_b64)
        combined = (current_in + incoming).byteslice(-MAX_BUFFER_BYTES, MAX_BUFFER_BYTES) || (current_in + incoming)
        self.inbound_bytes_b64 = encode_b64(combined)
      end
      self.inbound_eof = true if eof
      save!

      out_bytes = decode_b64(outbound_bytes_b64)
      start = offset ? [offset.to_i, 0].max : 0
      slice = (start < out_bytes.bytesize) ? out_bytes.byteslice(start..) : ""
      {
        "offset" => out_bytes.bytesize,
        "output" => encode_b64(slice),
        "eof" => outbound_eof || status == "exited"
      }
    end
  end

  def guest_exchange!(output_b64:, eof:)
    with_lock do
      reload
      if output_b64.present?
        current_out = decode_b64(outbound_bytes_b64)
        incoming = decode_b64(output_b64)
        combined = current_out + incoming
        if combined.bytesize > MAX_BUFFER_BYTES
          combined = combined.byteslice(-MAX_BUFFER_BYTES, MAX_BUFFER_BYTES)
        end
        self.outbound_bytes_b64 = encode_b64(combined)
      end
      self.outbound_eof = true if eof
      self.status = "running" if status == "starting"

      in_b64 = inbound_bytes_b64
      in_eof = inbound_eof
      self.inbound_bytes_b64 = ""
      save!

      {
        "input" => in_b64,
        "eof" => in_eof,
        "stop" => stop_requested || expired?
      }
    end
  end

  def expired?
    expires_at.present? && Time.current >= expires_at
  end

  private

  def decode_b64(str)
    return "".b if str.nil? || str.empty?

    Base64.urlsafe_decode64(str)
  rescue ArgumentError
    "".b
  end

  def encode_b64(bytes)
    Base64.urlsafe_encode64(bytes.to_s, padding: false)
  end
end
