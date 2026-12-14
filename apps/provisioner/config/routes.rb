Rails.application.routes.draw do
  get "/health", to: "health#show", format: false
  post "/mcp/sandbox", to: "sandbox_mcp#handle", format: false

  scope "/v1", format: false do
    post "nomad/sandboxes", to: "sandboxes#create", defaults: {surface: "nomad"}
    post "nomad/harnesses", to: "harnesses#create", defaults: {surface: "nomad"}
    post "sandboxes/:id/:operation", to: "sandboxes#lifecycle", constraints: {id: /[0-9a-f]{32}/, operation: /suspend|archive/}
    post "sandboxes/:id/cancel", to: "sandboxes#cancel", constraints: {id: /[0-9a-f]{32}/}
    resources :sandboxes, only: %i[create show], constraints: {id: /[0-9a-f]{32}/}
    post "harnesses/:id/suspend", to: "harnesses#suspend", constraints: {id: /[0-9a-f]{32}/}
    post "harnesses/:id/pane", to: "harnesses#pane", constraints: {id: /[0-9a-f]{32}/}
    resources :harnesses, only: %i[create show], constraints: {id: /[0-9a-f]{32}/}
    post "previews", to: "previews#create"
    post "sessions/:session_id/revoke", to: "sessions#revoke", constraints: {session_id: /[^\/]+/}
  end
end
