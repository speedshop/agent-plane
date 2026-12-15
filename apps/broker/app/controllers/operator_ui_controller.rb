# frozen_string_literal: true

require "cgi"

class OperatorUiController < ActionController::API
  before_action :set_security_headers

  def show_proposal
    proposal = CatalogProposal.find_by(proposal_id: request.path_parameters.fetch(:proposal_id))
    unless proposal
      return render plain: "Unknown catalog proposal", status: :not_found
    end

    html = build_proposal_html(proposal)
    render html: html.html_safe, content_type: "text/html; charset=utf-8", status: :ok
  end

  def add_github_connection
    params_hash = Rack::Utils.parse_nested_query(request.query_string)
    compartment = params_hash["compartment"].to_s.strip
    repo = params_hash["repo"].to_s.strip
    app_install_url = begin
      BrokerSettings.current&.github_app_install_url
    rescue StandardError
      nil
    end || ENV["BROKER_GITHUB_APP_INSTALL_URL"].to_s.strip

    html = build_github_connect_html(
      compartment: compartment,
      repo: repo,
      app_install_url: app_install_url
    )
    render html: html.html_safe, content_type: "text/html; charset=utf-8", status: :ok
  end

  private

  def set_security_headers
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] =
      "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
  end

  def escape(value)
    CGI.escapeHTML(value.to_s)
  end

  def build_proposal_html(proposal)
    <<~HTML
      <!DOCTYPE html>
      <html lang="en">
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Catalog Proposal — #{escape(proposal.proposal_id)}</title>
        <style>
          body { font-family: ui-sans-serif, system-ui, sans-serif; max-width: 820px; margin: 2rem auto; padding: 0 1rem; color: #111827; background: #f9fafb; }
          .card { background: #fff; border: 1px solid #d1d5db; border-radius: 8px; padding: 1.5rem; }
          dl { display: grid; grid-template-columns: 160px 1fr; gap: 0.5rem 1rem; }
          dt { font-weight: 600; color: #374151; }
          dd { margin: 0; font-family: ui-monospace, SFMono-Regular, monospace; word-break: break-word; }
          pre { background: #111827; color: #f3f4f6; padding: 1rem; border-radius: 6px; overflow-x: auto; font-size: 0.85rem; }
          .cmd { background: #f3f4f6; color: #111827; padding: 0.75rem 1rem; border-radius: 6px; font-family: ui-monospace, SFMono-Regular, monospace; }
        </style>
      </head>
      <body>
        <div class="card">
          <h1>Catalog Proposal</h1>
          <dl>
            <dt>Proposal ID</dt><dd>#{escape(proposal.proposal_id)}</dd>
            <dt>Status</dt><dd>#{escape(proposal.status)}</dd>
            <dt>Target</dt><dd>#{escape(proposal.target_kind)} (#{escape(proposal.target_path)})</dd>
            <dt>Compartment</dt><dd>#{escape(proposal.compartment)}</dd>
            <dt>Project</dt><dd>#{escape(proposal.project)}</dd>
            <dt>Template</dt><dd>#{escape(proposal.template)}</dd>
            <dt>Reason</dt><dd>#{escape(proposal.reason)}</dd>
          </dl>
          <h2>Diff Preview</h2>
          <pre>#{escape(proposal.diff_preview)}</pre>
          <h2>Approve or Reject</h2>
          <div class="cmd">ap proposals approve #{escape(proposal.proposal_id)}</div>
          <p style="margin-top:0.5rem;color:#4b5563;font-size:0.9rem;">Or reject with: <code>ap proposals reject #{escape(proposal.proposal_id)}</code></p>
        </div>
      </body>
      </html>
    HTML
  end

  def build_github_connect_html(compartment:, repo:, app_install_url:)
    slug = repo.empty? ? "github-repo" : "github-#{repo.downcase.gsub(/[^a-z0-9]+/, "-").gsub(/\A-+|-+\z/, "")}"
    app_section = if app_install_url.empty?
      ""
    else
      <<~SECTION
        <h2>Option 1: Grant via GitHub App (Recommended)</h2>
        <p>Add <code>#{escape(repo.empty? ? "your repository" : repo)}</code> to your Agent Plane GitHub App installation:</p>
        <p><a class="btn" href="#{escape(app_install_url)}" rel="noopener noreferrer">Configure GitHub App Installation</a></p>
      SECTION
    end

    <<~HTML
      <!DOCTYPE html>
      <html lang="en">
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Connect GitHub Repository — Access Broker</title>
        <style>
          body { font-family: ui-sans-serif, system-ui, sans-serif; max-width: 760px; margin: 2rem auto; padding: 0 1rem; color: #111827; background: #f9fafb; }
          .card { background: #fff; border: 1px solid #d1d5db; border-radius: 8px; padding: 1.5rem; }
          dl { display: grid; grid-template-columns: 160px 1fr; gap: 0.5rem 1rem; }
          dt { font-weight: 600; color: #374151; }
          dd { margin: 0; font-family: ui-monospace, SFMono-Regular, monospace; }
          .cmd { background: #111827; color: #f3f4f6; padding: 0.75rem 1rem; border-radius: 6px; font-family: ui-monospace, SFMono-Regular, monospace; overflow-x: auto; }
          .btn { display: inline-block; background: #059669; color: #fff; padding: 0.6rem 1.2rem; border-radius: 6px; text-decoration: none; font-weight: 600; }
        </style>
      </head>
      <body>
        <div class="card">
          <h1>Connect GitHub Repository</h1>
          <dl>
            <dt>Repository</dt><dd>#{escape(repo.empty? ? "(not specified)" : repo)}</dd>
            <dt>Compartment</dt><dd>#{escape(compartment.empty? ? "(default)" : compartment)}</dd>
          </dl>
          #{app_section}
          <h2>#{app_install_url.empty? ? "Register a Scoped GitHub Token" : "Option 2: Register a Fine-Grained PAT"}</h2>
          <p>Pipe a fine-grained GitHub PAT scoped to this repository into the Access Broker:</p>
          <div class="cmd">ap credential add #{escape(slug)} --capability github#{repo.empty? ? "" : " --repo #{escape(repo)}"} --stdin</div>
        </div>
      </body>
      </html>
    HTML
  end
end
