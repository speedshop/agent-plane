class PaneTranscript
  MAX_RECORD_BYTES = 1.megabyte
  DISCARD_UNTIL_NEWLINE = "discard".freeze

  def self.record!(placement, frame)
    return unless placement.harness == "pi" && placement.interface == "rpc"
    return if frame.fetch("data").empty?

    offset = frame.fetch("offset")
    bytes = Base64.urlsafe_decode64(frame.fetch("data"))
    start = offset - bytes.bytesize
    placement.with_lock do
      seen = placement.pane_output_offset.to_i
      next if offset <= seen

      pending = if start > seen || placement.pane_output_fragment == DISCARD_UNTIL_NEWLINE
        nil
      elsif placement.pane_output_fragment
        TranscriptCipher.decrypt(placement.pane_output_fragment).b
      else
        +"".b
      end
      bytes.byteslice([seen - start, 0].max..).each_line do |part|
        pending = nil if pending && pending.bytesize + part.bytesize > MAX_RECORD_BYTES
        pending << part if pending
        next unless part.end_with?("\n")

        append_message!(placement, pending) if pending
        pending = +"".b
      end
      fragment = if pending.nil?
        DISCARD_UNTIL_NEWLINE
      elsif !pending.empty?
        TranscriptCipher.encrypt(pending)
      end
      placement.update!(pane_output_offset: offset, pane_output_fragment: fragment)
    end
  end

  def self.append_message!(placement, line)
    event = JSON.parse(line)
    return unless event.is_a?(Hash) && !event["ap_invocation_id"]

    entry = HarnessEventNormalizer.direct_message(placement.harness, event)
    return unless entry

    TranscriptEntry.append!(
      owner: placement.owner, broker_id: placement.broker_id, session_id: placement.session_id,
      kind: entry.fetch(:kind), payload: entry.fetch(:payload)
    )
  rescue JSON::ParserError
    nil
  end
  private_class_method :append_message!
end
