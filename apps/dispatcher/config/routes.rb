Rails.application.routes.draw do
  get "/health", to: "health#show", format: false

  scope "/v1", format: false do
    post "admin/catalog/reload", to: "admin_catalog#reload"
    post "harnesses/:id/workspace", to: "workspace_demands#create", constraints: {id: /[0-9a-f]{32}/}

    get "workspaces", to: "sandboxes#workspaces"
    get "workspaces/:session_id/:sandbox_id/previews", to: "previews#index",
      constraints: {session_id: /[0-9a-f]{32}/, sandbox_id: /[0-9a-f]{32}/}

    resources :previews, only: :create, constraints: {id: /[0-9a-f]{32}/} do
      post :revoke, on: :member
    end

    resources :sessions, only: %i[create show index], constraints: {id: /[0-9a-f]{32}/} do
      post :suspend, on: :member
      post :archive, on: :member
      post :pane, on: :member
      post :handoff, on: :member
      post :fork, on: :member
      resource :transcript, only: %i[show create], controller: "session_transcripts"
      resource :state, only: %i[show create], controller: "session_states"
      resource :usage, only: %i[show create], controller: "session_usages"
      resources :attachments, only: :create, controller: "session_attachments"
      resources :invocations, controller: "session_invocations", only: %i[index create], param: :invocation_id,
        constraints: {session_id: /[0-9a-f]{32}/, invocation_id: /[0-9a-f]{32}/} do
        post :cancel, on: :member
      end
      resources :events, controller: "session_events", only: %i[index create],
        constraints: {session_id: /[0-9a-f]{32}/}
    end

    resources :projects, only: :index do
      post :resolve, on: :collection
    end

    get "models", to: "models#index"
    post "models/validate", to: "models#validate"

    resources :sandboxes, only: %i[create show index], constraints: {id: /[0-9a-f]{32}/} do
      post :suspend, on: :member
      post :archive, on: :member
      post :cancel, on: :member
    end
  end
end
