# frozen_string_literal: true

require "cgi"
require "json"

class ApprovalsController < ApplicationController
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

  def enroll_page
    challenge = Base64.urlsafe_encode64(SecureRandom.random_bytes(32), padding: false)
    user_id = Base64.urlsafe_encode64(SecureRandom.random_bytes(16), padding: false)
    html = build_enroll_html(challenge: challenge, user_id: user_id)
    render html: html.html_safe, content_type: "text/html; charset=utf-8", status: :ok
  end

  def enroll_submit
    @settings = BrokerSettings.current
    candidate = bearer_token
    unless candidate && valid_operator_token?(candidate)
      response.headers["WWW-Authenticate"] = "Bearer"
      return render json: {error: "unauthorized", detail: "Valid operator token required to enroll a hardware passkey"}, status: :unauthorized
    end

    unless request.media_type == "application/json" && request.query_string.empty?
      return render json: {error: "invalid_request"}, status: :bad_request
    end

    body = request.body.read(MAX_BODY_BYTES + 1)
    if body.nil? || body.bytesize > MAX_BODY_BYTES || body.strip.empty?
      return render json: {error: "invalid_request"}, status: :bad_request
    end

    payload = JSON.parse(body, allow_duplicate_key: false, max_nesting: 16)
    unless payload.is_a?(Hash) && (payload.keys - AuthenticatorsController::CREATE_KEYS).empty?
      return render json: {error: "invalid_request"}, status: :bad_request
    end

    auth = HardwareAuthenticator.create!(
      credential_id: payload["credential_id"],
      operator_id: payload["operator_id"].presence || "operator",
      label: payload["label"].presence || "Passkey",
      public_key_pem: payload["public_key_pem"],
      aaguid: payload["aaguid"],
      sign_count: payload.key?("sign_count") ? payload["sign_count"] : 0
    )

    AuditLog.record!(
      event_type: "request",
      actor: auth.operator_id,
      capability: "authenticator",
      action: "enroll",
      outcome: "allowed",
      details: {
        credential_id: auth.credential_id,
        label: auth.label,
        algorithm: auth.key_algorithm,
        aaguid: auth.aaguid
      }.compact
    )

    render json: auth.to_api_hash, status: :created
  rescue JSON::ParserError
    render json: {error: "invalid_request"}, status: :bad_request
  rescue ActiveRecord::RecordInvalid => e
    render json: {error: "invalid_authenticator", detail: e.message}, status: :unprocessable_entity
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
          .actions { margin-top: 1.25rem; display: flex; gap: 0.75rem; flex-wrap: wrap; }
          button { padding: 0.85rem 1.4rem; border-radius: 8px; border: 0; font-size: 1rem; font-weight: 600; cursor: pointer; flex: 1 1 160px; }
          .approve { background: #059669; color: #fff; }
          .deny { background: #dc2626; color: #fff; }
          .notice { font-size: 0.875rem; color: #4b5563; margin-top: 0.75rem; }
          .enroll-banner { background: #fef3c7; border: 1px solid #f59e0b; border-radius: 6px; padding: 0.75rem 1rem; margin: 1rem 0; font-size: 0.9rem; }
          .enroll-banner a { color: #92400e; font-weight: 600; }
        </style>
      </head>
      <body>
        <main class="card">
          <h1>Access Broker Approval</h1>
          <p class="notice">Broker-verified request details. Hardware authenticator assertion required to approve.</p>
          #{allowed_credentials.empty? ? '<div class="enroll-banner">No hardware passkey enrolled yet. <a href="/authenticators/enroll">Enroll Touch ID / Face ID / YubiKey</a> first.</div>' : ""}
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

  def build_enroll_html(challenge:, user_id:)
    config_json = JSON.generate(
      challenge: challenge,
      user_id: user_id,
      enroll_url: "/authenticators/enroll"
    ).gsub("</", "<\\/")

    <<~HTML
      <!DOCTYPE html>
      <html lang="en">
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Enroll Hardware Passkey — Access Broker</title>
        <style>
          body { font-family: ui-sans-serif, system-ui, sans-serif; max-width: 560px; margin: 2rem auto; padding: 0 1rem; color: #111827; background: #f9fafb; }
          .card { background: #fff; border: 1px solid #d1d5db; border-radius: 8px; padding: 1.5rem; }
          label { display: block; font-weight: 600; margin-top: 0.9rem; font-size: 0.9rem; }
          input { width: 100%; box-sizing: border-box; padding: 0.65rem; margin-top: 0.25rem; border: 1px solid #d1d5db; border-radius: 6px; font-size: 0.95rem; }
          button { margin-top: 1.25rem; width: 100%; padding: 0.85rem; border-radius: 8px; border: 0; background: #059669; color: #fff; font-size: 1rem; font-weight: 600; cursor: pointer; }
          .notice { font-size: 0.875rem; color: #4b5563; margin-top: 0.75rem; }
        </style>
      </head>
      <body>
        <main class="card">
          <h1>Enroll Hardware Passkey</h1>
          <p class="notice">Register Face ID, Touch ID, or a FIDO2 security key for 1-tap Access Broker approvals.</p>
          <label for="label">Device Label</label>
          <input id="label" type="text" value="Operator Passkey" placeholder="e.g. iPhone Face ID">
          <label for="token">Operator Token (required once for enrollment)</label>
          <input id="token" type="password" placeholder="Paste operator.token">
          <button id="enroll-btn" type="button">Enroll Passkey</button>
          <p id="status-msg" class="notice"></p>
        </main>
        <script>
          const CONFIG = #{config_json};
          function b64urlToBytes(str) {
            const pad = "=".repeat((4 - (str.length % 4)) % 4);
            const bin = atob((str + pad).replace(/-/g, "+").replace(/_/g, "/"));
            return Uint8Array.from(bin, c => c.charCodeAt(0));
          }
          function spkiToPem(buf) {
            const bytes = new Uint8Array(buf);
            let bin = "";
            bytes.forEach(b => bin += String.fromCharCode(b));
            const b64 = btoa(bin).match(/.{1,64}/g).join("\\n");
            return "-----BEGIN PUBLIC KEY-----\\n" + b64 + "\\n-----END PUBLIC KEY-----\\n";
          }
          document.getElementById("enroll-btn").addEventListener("click", async () => {
            const msg = document.getElementById("status-msg");
            const token = document.getElementById("token").value.trim();
            const label = document.getElementById("label").value.trim() || "Operator Passkey";
            if (!token) { msg.textContent = "Please paste your operator token."; return; }
            try {
              const cred = await navigator.credentials.create({
                publicKey: {
                  challenge: b64urlToBytes(CONFIG.challenge),
                  rp: { name: "Agent Plane Access Broker" },
                  user: { id: b64urlToBytes(CONFIG.user_id), name: "operator", displayName: "Agent Plane Operator" },
                  pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -8 }],
                  authenticatorSelection: { userVerification: "required" },
                  timeout: 60000
                }
              });
              const spki = cred.response.getPublicKey();
              if (!spki) { throw new Error("Browser did not expose SPKI public key"); }
              const res = await fetch(CONFIG.enroll_url, {
                method: "POST",
                headers: { "Content-Type": "application/json", "Authorization": "Bearer " + token },
                body: JSON.stringify({
                  credential_id: cred.id,
                  operator_id: "operator",
                  label: label,
                  public_key_pem: spkiToPem(spki)
                })
              });
              const data = await res.json();
              msg.textContent = res.ok
                ? ("Passkey enrolled (" + data.label + ", " + data.credential_id + "). You can now approve requests with 1 tap.")
                : ("Error: " + (data.detail || data.error));
            } catch (err) {
              msg.textContent = "Enrollment failed: " + err.message;
            }
          });
        </script>
      </body>
      </html>
    HTML
  end
end
