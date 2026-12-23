Rails.application.routes.draw do
  get "/health", to: "health#show", format: false
  post "/mcp/sandbox", to: "sandbox_mcp#handle", format: false

  scope "/v1", format: false do
    get "surfaces", to: "surfaces#index"
    post "surfaces", to: "surfaces#create"
    post "surfaces/place", to: "surfaces#place"
    post "surfaces/reconcile", to: "surfaces#reconcile"
    post "surfaces/:surface_id/operations/:operation", to: "surfaces#operate",
      constraints: {surface_id: /[a-z0-9][a-z0-9._-]{0,63}/, operation: /[a-z_]+/}
    post "nomad/sandboxes", to: "sandboxes#create", defaults: {surface: "nomad"}
    post "nomad/harnesses", to: "harnesses#create", defaults: {surface: "nomad"}
    post "sandboxes/:id/:operation", to: "sandboxes#lifecycle", constraints: {id: /[0-9a-f]{32}/, operation: /suspend|archive/}
    post "sandboxes/:id/cancel", to: "sandboxes#cancel", constraints: {id: /[0-9a-f]{32}/}
    resources :sandboxes, only: %i[create show], constraints: {id: /[0-9a-f]{32}/}
    post "harnesses/:id/renew", to: "harnesses#renew", constraints: {id: /[0-9a-f]{32}/}
    post "sandboxes/:id/renew", to: "sandboxes#renew", constraints: {id: /[0-9a-f]{32}/}
    post "harnesses/:id/suspend", to: "harnesses#suspend", constraints: {id: /[0-9a-f]{32}/}
    post "harnesses/:id/pane", to: "harnesses#pane", constraints: {id: /[0-9a-f]{32}/}
    post "harnesses/:id/guest/ready", to: "harnesses#guest_ready", constraints: {id: /[0-9a-f]{32}/}
    post "harnesses/:id/guest/exchange", to: "harnesses#guest_exchange", constraints: {id: /[0-9a-f]{32}/}
    post "harnesses/:id/guest/exit", to: "harnesses#guest_exit", constraints: {id: /[0-9a-f]{32}/}
    resources :harnesses, only: %i[create show], constraints: {id: /[0-9a-f]{32}/}
    post "previews", to: "previews#create"
    post "sessions/:session_id/revoke", to: "sessions#revoke", constraints: {session_id: /[^\/]+/}
    post "sessions/:session_id/scratch_snapshot", to: "sessions#scratch_snapshot", constraints: {session_id: /[^\/]+/}
    get "sessions/:session_id/scratch_git/:snapshot_id", to: "sessions#scratch_bundle",
      constraints: {session_id: /[^\/]+/, snapshot_id: /[A-Za-z0-9._-]+/}
    post "managed_sandboxes/reap_idle", to: "managed_sandboxes#reap_idle"
    post "managed_sandboxes/reap_archive", to: "managed_sandboxes#reap_archive"
    post "managed_sandboxes/evict_disk_pressure", to: "managed_sandboxes#evict_disk_pressure"
    post "managed_sandboxes/:sandbox_id/suspend", to: "managed_sandboxes#suspend", constraints: {sandbox_id: /[^\/]+/}
    post "managed_sandboxes/:sandbox_id/wake", to: "managed_sandboxes#wake", constraints: {sandbox_id: /[^\/]+/}
    post "managed_sandboxes/:sandbox_id/archive", to: "managed_sandboxes#archive", constraints: {sandbox_id: /[^\/]+/}
    get "host/disk", to: "host_upgrades#disk"
    get "host/release", to: "host_upgrades#show"
    post "host/upgrade", to: "host_upgrades#create"
    post "host/gc", to: "host_upgrades#gc"
  end
end
