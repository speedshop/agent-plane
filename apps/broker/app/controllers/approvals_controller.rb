# frozen_string_literal: true

require "cgi"
require "json"

class ApprovalsController < ActionController::API
  MAX_BODY_BYTES = 65_536
  DECIDE_KEYS = AccessRequestsController::DECIDE_KEYS

  before_action :set_security_headers

  def show
    AccessRequestService.expire_pending!

    req = AccessRequest.find_by(request_id: request.path_parameters.fetch(:request_id))
    unless req
      return render plain: "Unknown access request", status: :not_found
    end

    allowed_credentials = HardwareAuthenticator.active.order(:id).pluck(:credential_id)
    pretty_args = JSON.pretty_generate(req.arguments)
    html = build_operator_html(req, pretty_args, allowed_credentials)
    render html: html.html_safe, content_type: "text/html; charset=utf-8", status: :ok
  end

  def decide
    unless request.media_type == "application/json" && request.query_string.empty?
      return render json: {error: "invalid_request"}, status: :bad_request
    end

    body = request.body.read(MAX_BODY_BYTES + 1)
    if body.nil? || body.bytesize > MAX_BODY_BYTES || body.strip.empty?
      return render json: {error: "invalid_request"}, status: :bad_request
    end

    payload = JSON.parse(body, allow_duplicate_key: false, max_nesting: 16)
    unless payload.is_a?(Hash) && (payload.keys - DECIDE_KEYS).empty?
      return render json: {error: "invalid_request"}, status: :bad_request
    end

    result = AccessRequestService.decide!(
      request_id: request.path_parameters.fetch(:request_id),
      payload: payload
    )

    out = {access_request: result[:access_request].to_api_hash}
    out[:grant] = result[:grant].to_api_hash if result[:grant]
    render json: out, status: :ok
  rescue JSON::ParserError
    render json: {error: "invalid_request"}, status: :bad_request
  rescue AccessRequestService::Error, ApprovalProviders::Base::Error, CapabilityGrantService::Error => e
    render json: {error: e.code, detail: e.message}, status: e.http_status
  end

  private

  def set_security_headers
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] =
      "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
  end

  def escape(value)
    CGI.escapeHTML(value.to_s)
  end

  def build_operator_html(req, pretty_args, allowed_credentials)
    config_json = JSON.generate(
      request_id: req.request_id,
      challenge: req.expected_challenge_b64url,
      arguments_sha256: req.arguments_sha256,
      allow_credentials: allowed_credentials,
      decide_url: "/approvals/#{req.request_id}/decide"
    )
    safe_config_json = config_json.gsub("</", "<\\/")

    <<~HTML
      <!DOCTYPE html>
      <html lang="en">
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Access Broker Approval — #{escape(req.request_id)}</title>
        <style>
          body { font-family: ui-sans-serif, system-ui, sans-serif; max-width: 760px; margin: 2rem auto; padding: 0 1rem; color: #111827; background: #f9fafb; }
          .card { background: #fff; border: 1px solid #d1d5db; border-radius: 8px; padding: 1.5rem; }
          dl { display: grid; grid-template-columns: 180px 1fr; gap: 0.5rem 1rem; }
          dt { font-weight: 600; color: #374151; }
          dd { margin: 0; font-family: ui-monospace, SFMono-Regular, monospace; word-break: break-all; }
          pre { background: #111827; color: #f3f4f6; padding: 1rem; border-radius: 6px; overflow-x: auto; font-size: 0.875rem; }
          .actions { margin-top: 1.25rem; display: flex; gap: 0.75rem; }
          button { padding: 0.6rem 1.2rem; border-radius: 6px; border: 0; font-weight: 600; cursor: pointer; }
          .approve { background: #059669; color: #fff; }
          .deny { background: #dc2626; color: #fff; }
          .notice { font-size: 0.875rem; color: #4b5563; margin-top: 0.75rem; }
        </style>
      </head>
      <body>
        <main class="card">
          <h1>Access Broker Approval</h1>
          <p class="notice">Broker-verified request details. Hardware authenticator assertion required to approve.</p>
          <dl>
            <dt>Request ID</dt><dd data-field="request_id">#{escape(req.request_id)}</dd>
            <dt>Status</dt><dd data-field="status">#{escape(req.status)}</dd>
            <dt>Session</dt><dd data-field="session_id">#{escape(req.session_id)}</dd>
            <dt>Project</dt><dd data-field="project">#{escape(req.project)}</dd>
            <dt>Compartment</dt><dd data-field="compartment">#{escape(req.compartment)}</dd>
            <dt>Capability</dt><dd data-field="capability">#{escape(req.capability)}</dd>
            <dt>Tool</dt><dd data-field="tool_name">#{escape(req.tool_name || "(none)")}</dd>
            <dt>Grant Mode</dt><dd data-field="grant_mode">#{escape(req.grant_mode)}#{req.ttl_seconds ? " (#{escape(req.ttl_seconds)}s)" : ""}</dd>
            <dt>Arguments SHA-256</dt><dd data-field="arguments_sha256">#{escape(req.arguments_sha256)}</dd>
            <dt>Expires At</dt><dd data-field="expires_at">#{escape(req.expires_at.utc.iso8601)}</dd>
          </dl>
          <h2>Exact Arguments (Broker Canonical)</h2>
          <pre data-field="arguments_json">#{escape(pretty_args)}</pre>
          <div class="actions">
            <button id="approve-btn" class="approve" type="button" #{req.pending? ? "" : "disabled"}>Approve with Hardware Key</button>
            <button id="deny-btn" class="deny" type="button" #{req.pending? ? "" : "disabled"}>Deny</button>
          </div>
          <p id="status-msg" class="notice"></p>
        </main>
        <script>
          const CONFIG = #{safe_config_json};
          function b64urlToBytes(str) {
            const pad = "=".repeat((4 - (str.length % 4)) % 4);
            const bin = atob((str + pad).replace(/-/g, "+").replace(/_/g, "/"));
            return Uint8Array.from(bin, c => c.charCodeAt(0));
          }
          function bytesToB64url(buf) {
            const bytes = new Uint8Array(buf);
            let bin = "";
            bytes.forEach(b => bin += String.fromCharCode(b));
            return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
          }
          async function submitDecision(decision) {
            const msg = document.getElementById("status-msg");
            try {
              let body = { decision };
              if (decision === "approve") {
                const publicKey = {
                  challenge: b64urlToBytes(CONFIG.challenge),
                  userVerification: "required",
                  allowCredentials: CONFIG.allow_credentials.map(id => ({ type: "public-key", id: b64urlToBytes(id) }))
                };
                const cred = await navigator.credentials.get({ publicKey });
                body.assertion = {
                  credential_id: cred.id,
                  client_data_json: bytesToB64url(cred.response.clientDataJSON),
                  authenticator_data: bytesToB64url(cred.response.authenticatorData),
                  signature: bytesToB64url(cred.response.signature)
                };
              }
              const res = await fetch(CONFIG.decide_url, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(body)
              });
              const data = await res.json();
              msg.textContent = res.ok ? ("Decision recorded: " + data.access_request.status) : ("Error: " + (data.detail || data.error));
            } catch (err) {
              msg.textContent = "Hardware authentication failed: " + err.message;
            }
          }
          document.getElementById("approve-btn")?.addEventListener("click", () => submitDecision("approve"));
          document.getElementById("deny-btn")?.addEventListener("click", () => submitDecision("deny"));
        </script>
      </body>
      </html>
    HTML
  end
end
