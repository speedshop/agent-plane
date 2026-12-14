require "json"

class SessionAttachmentsController < OperatorController
  ALLOWED_KEYS = %w[data_uri filename].freeze

  def create
    return render_error("unknown_session", 404) unless session_exists?
    return render_error("invalid_request", 400) unless request.media_type == "application/json" && request.query_string.empty?

    bytes = request.body.read(ImageAttachment::MAX_BODY_BYTES + 1)
    return render_error("invalid_request", 400) if bytes.nil?
    return render_error("payload_too_large", 413) if bytes.bytesize > ImageAttachment::MAX_BODY_BYTES

    body = parse_body(bytes)
    return render_error("invalid_request", 400) unless body

    attachment = ImageAttachment.new(data_uri: body["data_uri"], filename: body["filename"])
    render json: attachment.as_api_json(session_id: session_id), status: :created
  rescue ImageAttachment::TooLarge
    render_error("payload_too_large", 413)
  rescue ImageAttachment::Invalid
    render_error("invalid_attachment", 422)
  end

  private

  def session_id
    request.path_parameters.fetch(:session_id)
  end

  def session_exists?
    confirmed_placements.exists?(session_id: session_id)
  end

  def bindings
    configuration.launch_bindings.except("aud").merge("broker_id" => configuration.broker_id, "owner" => @owner)
  end

  def parse_body(bytes)
    parsed = JSON.parse(bytes, allow_comments: false, allow_duplicate_key: false, max_nesting: 4)
    return nil unless parsed.is_a?(Hash)
    return nil unless (parsed.keys - ALLOWED_KEYS).empty?
    return nil unless parsed.key?("data_uri")

    parsed
  rescue JSON::ParserError
    nil
  end
end
