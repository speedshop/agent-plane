Rails.application.routes.draw do
  get "/health", to: "health#show", format: false
  post "/mcp/dispatcher", to: "dispatcher_mcp#handle", format: false
  post "/mcp/client", to: "client_mcp#handle", format: false
  post "/mcp/t3", to: "t3_mcp#handle", format: false

  scope "/v1", format: false do
    post "admin/catalog/reload", to: "admin_catalog#reload"
    get "catalog/proposals", to: "catalog_proposals#index"
    get "catalog/proposals/:proposal_id", to: "catalog_proposals#show", constraints: {proposal_id: /prop_[0-9a-f]{24}/}
    post "catalog/proposals/:proposal_id/approve", to: "catalog_proposals#approve", constraints: {proposal_id: /prop_[0-9a-f]{24}/}
    post "catalog/proposals/:proposal_id/reject", to: "catalog_proposals#reject", constraints: {proposal_id: /prop_[0-9a-f]{24}/}
    post "harnesses/:id/workspace", to: "workspace_demands#create", constraints: {id: /[0-9a-f]{32}/}

    get "workspaces", to: "sandboxes#workspaces"
    get "workspaces/:session_id/:sandbox_id/previews", to: "previews#index",
      constraints: {session_id: /[0-9a-f]{32}/, sandbox_id: /[0-9a-f]{32}/}

    resources :previews, only: :create, constraints: {id: /[0-9a-f]{32}/} do
      post :revoke, on: :member
    end

    post "sessions/lifecycle/sweep", to: "sessions#sweep_lifecycle"

    resources :sessions, only: %i[create show index destroy], constraints: {id: /[0-9a-f]{32}/} do
      post :scratch_snapshot, on: :member
      post :suspend, on: :member
      post :archive, on: :member
      post :pane, on: :member
      post :handoff, on: :member
      post :fork, on: :member
      post :recover, on: :member
      post :end, on: :member, action: :end_session
      post "sandbox/recover", on: :member, action: :sandbox_recover
      post "sandbox/suspend", on: :member, action: :sandbox_suspend
      post "sandbox/wake", on: :member, action: :sandbox_wake
      post "sandbox/activity", on: :member, action: :sandbox_activity
      post "sandbox/inspect", on: :member, action: :sandbox_inspect
      post "harness/suspend", on: :member, action: :harness_suspend
      post "clients/attach", on: :member, action: :attach_client
      post "clients/detach", on: :member, action: :detach_client
      post "client_tools/:call_id", on: :member, to: "client_tools#create", constraints: {call_id: /[A-Za-z0-9._-]{1,128}/}
      post :state_hooks, on: :member, to: "session_state_hooks#create"
      resources :access_requests, only: %i[index create], controller: "session_access_requests"
      resource :transcript, only: %i[show create], controller: "session_transcripts" do
        get :export
      end
      resource :state, only: %i[show create], controller: "session_states"
      resource :usage, only: %i[show create], controller: "session_usages"
      resources :attachments, only: :create, controller: "session_attachments"
      resources :sandboxes, controller: "session_sandboxes", only: %i[index create], param: :sandbox_id,
        constraints: {session_id: /[0-9a-f]{32}/, sandbox_id: /[0-9a-f]{32}/} do
        post :suspend, on: :member
        post :end, on: :member, action: :end_sandbox
        post :wake, on: :member
      end
      resources :invocations, controller: "session_invocations", only: %i[index create], param: :invocation_id,
        constraints: {session_id: /[0-9a-f]{32}/, invocation_id: /[0-9a-f]{32}/} do
        post :cancel, on: :member
      end
      resources :events, controller: "session_events", only: %i[index create],
        constraints: {session_id: /[0-9a-f]{32}/}
    end

    resources :projects, only: :index, constraints: {id: /[A-Za-z0-9][A-Za-z0-9._-]{0,63}/} do
      post :resolve, on: :collection
      post :snapshots, on: :member, to: "project_snapshots#create"
    end
    post "snapshots", to: "project_snapshots#create"

    get "models", to: "models#index"
    get "models/preview", to: "models#preview"
    post "models/validate", to: "models#validate"

    resources :sandboxes, only: %i[create show index], constraints: {id: /[0-9a-f]{32}/} do
      post :suspend, on: :member
      post :archive, on: :member
      post :cancel, on: :member
    end
  end
end
