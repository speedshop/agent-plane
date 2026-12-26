Rails.application.routes.draw do
  get "/health", to: "health#show", format: false

  scope "/v1", format: false do
    post "admin/catalog/reload", to: "admin_catalog#reload"
    get "catalog/proposals", to: "catalog_proposals#index"
    post "catalog/proposals", to: "catalog_proposals#create"
    post "catalog/proposals/:proposal_id/approve", to: "catalog_proposals#approve",
      constraints: {proposal_id: /[a-zA-Z0-9._-]{1,128}/}
    post "catalog/proposals/:proposal_id/reject", to: "catalog_proposals#reject",
      constraints: {proposal_id: /[a-zA-Z0-9._-]{1,128}/}
    resources :previews, only: :create, constraints: {id: /[a-f0-9]{32}/} do
      post :revoke, on: :member
      post :pulse, on: :collection, controller: :preview_pulses
    end
    post "inference/exchange", to: "inference#exchange"
    post "inference/resolve", to: "inference#resolve"
    post "inference/egress", to: "inference#egress"
    post "inference/chat/completions", to: "inference#chat"
    post "inference/messages", to: "inference#messages"
    post "inference/responses", to: "inference#responses"
    resources :harnesses, only: %i[create show], constraints: {id: /[a-f0-9]{32}/} do
      post :suspend, on: :member
      post :workspace, on: :member
      post :model, on: :member
    end
    resources :connections, param: :name, only: %i[index create] do
      post :revoke, on: :member
      post "oauth/start", action: :oauth_start, on: :member
      post "oauth/callback", action: :oauth_callback, on: :member
    end
    resources :routes, controller: :model_routes, param: :name, only: %i[index create] do
      post :revoke, on: :member
    end
    resources :surfaces, param: :name, only: %i[index create], constraints: {name: /[a-z0-9][a-z0-9._-]{0,63}/} do
      post :revoke, on: :member
      post :seal_operation, on: :member
    end
    get "models/discover", to: "models#discover"
    get "usage/limits", to: "usage_limits#show"
    post "policies/validate_scope", to: "policies#validate_scope"
    get "credentials", to: "credentials#index"
    post "credentials", to: "credentials#create"
    post "credentials/introspect", to: "credentials#introspect"
    get "credentials/plan", to: "credentials#plan"
    post "credentials/plan", to: "credentials#plan"
    post "credentials/:name/disclose", to: "credentials#disclose", constraints: {name: /[a-z0-9]+(?:-[a-z0-9]+)*/ }
    post "dynamic_secrets", to: "credentials#create_dynamic_secret"
    post "dynamic_secrets/:id/revoke", to: "credentials#revoke_dynamic_secret", constraints: {id: /[a-zA-Z0-9._-]{1,128}/}
    post "stand_ins", to: "stand_ins#create"
    post "stand_ins/egress", to: "stand_ins#egress"
    post "stand_ins/proxy", to: "stand_ins#proxy"
    post "stand_ins/:sandbox_id/revoke", to: "stand_ins#revoke", constraints: {sandbox_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}
    post "mcp/tokens", to: "mcp#create_token"
    post "mcp/operator_tokens", to: "mcp#create_operator_token"
    post "mcp/tokens/:session_id/revoke", to: "mcp#revoke_session", constraints: {session_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}
    post "mcp/authorize", to: "mcp#authorize"
    post "mcp/proxy", to: "mcp#proxy"
    post "transcripts/gist", to: "transcript_shares#create"
    post "tokens", to: "tokens#create"
    post "tokens/verify", to: "tokens#verify"
    post "tokens/renew", to: "tokens#renew"
    post "tokens/exchange", to: "tokens#exchange"
    post "identities/:identity_type/:identity_id/close", to: "tokens#close_identity",
      constraints: {identity_type: /session|sandbox|gateway|service/, identity_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}
    get "grants", to: "grants#index"
    post "grants", to: "grants#create"
    post "grants/sandbox", to: "grants#issue_sandbox"
    post "grants/authorize", to: "grants#authorize"
    post "grants/transfer", to: "grants#transfer"
    post "sandboxes/:sandbox_id/replace", to: "grants#replace_sandbox",
      constraints: {sandbox_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}
    post "services", to: "tokens#create_service"
    post "services/:service_id/revoke", to: "tokens#revoke_service",
      constraints: {service_id: /[a-z0-9][a-z0-9._-]{0,127}/}
    get "audit", to: "audit#index"
    get "audit/verify", to: "audit#verify"
    match "audit", to: "audit#method_not_allowed", via: %i[post put patch delete]
    match "audit/*path", to: "audit#method_not_allowed", via: %i[post put patch delete]
    get "authenticators", to: "authenticators#index"
    post "authenticators", to: "authenticators#create"
    post "authenticators/:credential_id/revoke", to: "authenticators#revoke",
      constraints: {credential_id: /[A-Za-z0-9._-]{4,256}/}
    get "access_requests", to: "access_requests#index"
    post "access_requests", to: "access_requests#create"
    post "access_requests/expire", to: "access_requests#expire"
    get "access_requests/:request_id", to: "access_requests#show",
      constraints: {request_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}
    post "access_requests/:request_id/decide", to: "access_requests#decide",
      constraints: {request_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}
    get "sessions/:session_id/usage", to: "sessions#usage", constraints: {session_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}
    get "sessions/:session_id/inference_calls", to: "sessions#inference_calls", constraints: {session_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}
    get "sessions/:session_id/policy", to: "sessions#policy", constraints: {session_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}
    post "sessions/:session_id/wake", to: "sessions#wake", constraints: {session_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}
    post "sessions/:session_id/replace", to: "sessions#replace", constraints: {session_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}
    post "sessions/:session_id/approvals/spend", to: "sessions#spend_approval", constraints: {session_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}
    post "sessions/:session_id/reservations", to: "sessions#update_reservations", constraints: {session_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}
    post "sessions/evict", to: "sessions#evict"
    post "sessions/:session_id/harnesses/:harness_id/renew", to: "sessions#renew",
      constraints: {session_id: /[0-9a-f]{32}/, harness_id: /[0-9a-f]{32}/}
    post "sessions/:session_id/revoke", to: "sessions#revoke", constraints: {session_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}
    post "sessions/:session_id/scratch_snapshot", to: "sessions#scratch_snapshot", constraints: {session_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}
  end
  post "/v1/sandboxes", to: "sandboxes#create"
  post "/v1/sandboxes/child", to: "sandboxes#create_child", format: false
  post "/v1/sandboxes/:id/:operation", to: "sandboxes#lifecycle",
    constraints: {id: /[a-f0-9]{32}/, operation: /suspend|archive/}, format: false
  post "/v1/sandboxes/:id/cancel", to: "sandboxes#cancel", constraints: {id: /[a-f0-9]{32}/}, format: false
  get "/v1/sandboxes/:id", to: "sandboxes#show", constraints: {id: /[a-f0-9]{32}/}, format: false
  post "/mcp/catalog", to: "catalog_mcp#handle", format: false
  get "/proposals/:proposal_id", to: "operator_ui#show_proposal",
    constraints: {proposal_id: /[a-zA-Z0-9._-]{1,128}/}, format: false
  get "/connections/github/add", to: "operator_ui#add_github_connection", format: false
  get "/approvals/:request_id", to: "approvals#show",
    constraints: {request_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}, format: false
  post "/approvals/:request_id/decide", to: "approvals#decide",
    constraints: {request_id: /[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}/}, format: false
  get "/authenticators/enroll", to: "approvals#enroll_page", format: false
  post "/authenticators/enroll", to: "approvals#enroll_submit", format: false
end
