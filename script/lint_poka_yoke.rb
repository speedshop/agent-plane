#!/usr/bin/env ruby
# frozen_string_literal: true

# Architectural poka-yoke linter: enforces structural invariants across the codebase
# so whole classes of spec contradictions cannot be reintroduced.
errors = []

# 1. Ban hardcoded fallback secrets in production app code (apps/*/app/).
Dir.glob("apps/*/app/**/*.rb").sort.each do |file|
  File.readlines(file, chomp: true).each_with_index do |line, idx|
    lineno = idx + 1
    next if line.lstrip.start_with?("#")

    if line.match?(/\bDEFAULT_SECRET\s*=\s*["']/)
      errors << "#{file}:#{lineno}: hardcoded DEFAULT_SECRET constant is forbidden (fail closed when secret env var is unset)"
    end
    if line.match?(/["']dev-[a-z0-9_-]*secret[a-z0-9_-]*["']/i)
      errors << "#{file}:#{lineno}: hardcoded dev secret fallback string is forbidden"
    end
    if line.match?(/ENV\.fetch\(\s*["'][A-Z0-9_]+(?:SECRET|TOKEN|KEY)["']\s*,\s*["'][^"']+["']\s*\)/)
      errors << "#{file}:#{lineno}: ENV.fetch fallback string for secret/token/key is forbidden (fail closed)"
    end
  end
end

# 2. Ban fail-open empty-allowlist checks (`return if allowed.empty?`).
Dir.glob("apps/*/app/**/*.rb").sort.each do |file|
  File.readlines(file, chomp: true).each_with_index do |line, idx|
    lineno = idx + 1
    next if line.lstrip.start_with?("#")

    if line.match?(/\breturn\s+if\s+allowed\.empty\?/)
      errors << "#{file}:#{lineno}: fail-open `return if allowed.empty?` is forbidden (empty allowlist must deny)"
    end
  end
end

# 3. Ban stateless capability/identity token default TTLs exceeding the 60s revocation SLA.
Dir.glob("apps/*/app/**/*{capability_token,identity_token}*.rb").sort.each do |file|
  File.readlines(file, chomp: true).each_with_index do |line, idx|
    lineno = idx + 1
    next if line.lstrip.start_with?("#")

    if line =~ /\b(?:DEFAULT_TTL_SECONDS|MAX_TTL_SECONDS)\s*=\s*(\d+)/
      ttl = Regexp.last_match(1).to_i
      if ttl > 60
        errors << "#{file}:#{lineno}: token TTL #{ttl}s exceeds 60s identity revocation SLA"
      end
    end
  end
end

# 4. Ban arbitrary shell execution (`/bin/sh -c`, `sh -c`, `bash -c`) in Broker, Dispatcher, and Provisioner
# (Provisioner must route all untrusted sandbox execution through SandboxIsolationRunner).
Dir.glob("apps/{broker,dispatcher,provisioner}/app/**/*.rb").sort.each do |file|
  next if file == "apps/provisioner/app/services/sandbox_isolation_runner.rb"

  File.readlines(file, chomp: true).each_with_index do |line, idx|
    lineno = idx + 1
    next if line.lstrip.start_with?("#")

    if line.match?(%r{["'](?:/bin/)?(?:sh|bash)["']\s*,\s*["']-}) ||
        line.match?(%r{(?:spawn|system|exec|popen2e?|popen3|capture[23]|capture2e)\s*\([^#\n]*["'](?:/bin/)?(?:sh|bash)["']})
      errors << "#{file}:#{lineno}: direct shell execution via sh/bash is forbidden in control-plane services (route untrusted sandbox commands through SandboxIsolationRunner)"
    end
  end
end

# 4b. Verify Provisioner sandbox isolation runner enforces clean env and fail-closed isolation.
isolation_runner_file = "apps/provisioner/app/services/sandbox_isolation_runner.rb"
if File.file?(isolation_runner_file)
  iso_src = File.read(isolation_runner_file)
  unless iso_src.include?("--clearenv") && iso_src.include?("unsetenv_others: true")
    errors << "#{isolation_runner_file}: must strip host environment via --clearenv and unsetenv_others: true"
  end
  unless iso_src.include?("raise IsolationUnavailableError")
    errors << "#{isolation_runner_file}: must fail closed with IsolationUnavailableError when no isolation backend is available"
  end
end
%w[
  apps/provisioner/app/services/sandbox_mcp_service.rb
  apps/provisioner/app/services/sandbox_service_manager.rb
  apps/provisioner/app/services/sandbox_lifecycle_service.rb
].each do |file|
  if File.file?(file) && !File.read(file).include?("SandboxIsolationRunner.")
    errors << "#{file}: must delegate untrusted sandbox execution to SandboxIsolationRunner"
  end
end

# 5. Ban direct Dispatcher -> Provisioner HTTP bypasses in session lifecycle code.
%w[
  apps/dispatcher/app/services/session_lifecycle_service.rb
  apps/dispatcher/app/controllers/sessions_controller.rb
].each do |file|
  next unless File.file?(file)

  File.readlines(file, chomp: true).each_with_index do |line, idx|
    lineno = idx + 1
    next if line.lstrip.start_with?("#")

    if line.include?("DISPATCHER_PROVISIONER_URL")
      errors << "#{file}:#{lineno}: direct Dispatcher -> Provisioner HTTP calls via DISPATCHER_PROVISIONER_URL are forbidden (mediate through Broker)"
    end
  end
end

# 6. Ban unpinned default HTTP clients and raw net.Dial in Go gateways.
Dir.glob("gateways/{model,mcp,egress}/**/*.go").sort.each do |file|
  next if file.end_with?("_test.go")

  File.readlines(file, chomp: true).each_with_index do |line, idx|
    lineno = idx + 1
    next if line.lstrip.start_with?("//")

    if line.match?(/\bhttp\.(?:DefaultClient|DefaultTransport|Get|Post|PostForm|Head)\b/)
      errors << "#{file}:#{lineno}: default Go http client/helpers are forbidden in gateways (use configured broker/gateway client)"
    end
    if line.match?(/\bnet\.Dial(?:Timeout)?\s*\(/)
      errors << "#{file}:#{lineno}: raw net.Dial is forbidden in gateways (use configured transport)"
    end
  end
end

# 7. Ban fabricated SecureRandom harness IDs in Dispatcher resume paths.
Dir.glob("apps/dispatcher/app/**/*.rb").sort.each do |file|
  in_resume_method = false
  resume_indent = 0
  File.readlines(file, chomp: true).each_with_index do |line, idx|
    lineno = idx + 1
    next if line.lstrip.start_with?("#")

    if line =~ /^(\s*)def\s+resume_for_invocation\b/
      in_resume_method = true
      resume_indent = Regexp.last_match(1).length
      next
    end

    if in_resume_method
      if line =~ /^(\s*)end\b/ && Regexp.last_match(1).length == resume_indent
        in_resume_method = false
        next
      end
      if line.match?(/["']harness_id["']\s*=>\s*SecureRandom\.|harness_id:\s*SecureRandom\./)
        errors << "#{file}:#{lineno}: fabricating a random harness_id via SecureRandom in resume_for_invocation is forbidden (require a signed resume_launch)"
      end
    end
  end
end

# 8. Keep vendored apps/dispatcher/lib/adapter/* in sync with harnesses/adapter/*.
%w[index.mjs config_layout.mjs bin/ap-adapter.mjs].each do |rel|
  canonical = File.join("harnesses/adapter", rel)
  vendored = File.join("apps/dispatcher/lib/adapter", rel)
  if File.file?(canonical) && File.file?(vendored) && File.read(canonical) != File.read(vendored)
    errors << "#{vendored}: drifted out of sync with #{canonical} (copy canonical adapter)"
  end
end

# 9. Ban loading catalog-root AGENTS.md (catalog repo contributor docs) into runtime harness context.
resolver_file = "apps/broker/app/services/harness_context_resolver.rb"
if File.file?(resolver_file)
  File.readlines(resolver_file, chomp: true).each_with_index do |line, idx|
    lineno = idx + 1
    next if line.lstrip.start_with?("#")

    if line.match?(/File\.join\(\s*catalog_root\s*,\s*["']AGENTS\.md["']\s*\)/)
      errors << "#{resolver_file}:#{lineno}: loading catalog-root AGENTS.md leaks catalog contributor docs into unrelated projects"
    end
  end
end

# 10. Catalog-aware authorization services/controllers must branch on catalog mode rather than static launch_bindings/SCOPE only.
{
  "apps/dispatcher/app/controllers/previews_controller.rb" => /configuration\.catalog/,
  "apps/dispatcher/app/services/sandbox_launch.rb" => /configuration\.catalog/,
  "apps/dispatcher/app/services/sandbox_lifecycle.rb" => /configuration\.catalog/,
  "apps/dispatcher/app/services/hosted_launch.rb" => /configuration\.catalog/,
  "apps/broker/app/services/preview_launch.rb" => /settings\.catalog/,
  "apps/broker/app/services/harness_launch.rb" => /@settings\.catalog/,
  "apps/broker/app/services/workspace_operation.rb" => /@settings\.catalog/,
  "apps/broker/app/services/sandbox_cancellation.rb" => /@settings\.catalog/,
  "apps/broker/app/services/sandbox_launch.rb" => /@settings\.catalog/,
  "apps/broker/app/controllers/sessions_controller.rb" => /@settings\.catalog/
}.each do |path, required_pattern|
  if File.file?(path) && !File.read(path).match?(required_pattern)
    errors << "#{path}: missing catalog-mode branch (#{required_pattern.inspect}); static launch_bindings/SCOPE breaks multi-project catalog mode"
  end
end

# 11. InferenceStream must handle HTTPX::HTTPError around stream.each and log both upstream_rejected and upstream_error_detail.
inference_stream_file = "apps/broker/app/services/inference_stream.rb"
if File.file?(inference_stream_file)
  content = File.read(inference_stream_file)
  unless content.include?("rescue HTTPX::HTTPError")
    errors << "#{inference_stream_file}: must rescue HTTPX::HTTPError around stream.each so non-200 error bodies are logged instead of silently swallowed"
  end
  unless content.include?("inference upstream_rejected") && content.include?("inference upstream_error_detail")
    errors << "#{inference_stream_file}: must log both `inference upstream_rejected` and `inference upstream_error_detail` so upstream_error outcomes are never opaque"
  end
  unless content.include?("ip_families:")
    errors << "#{inference_stream_file}: must configure `ip_families:` on HTTPX Transport so dual-stack upstreams do not fail with ENETUNREACH on IPv4-only Docker hosts"
  end
  idle_timeout = content[/\bIDLE_TIMEOUT\s*=\s*(\d+)/, 1]&.to_i
  if idle_timeout.nil? || idle_timeout <= 0 || idle_timeout > 120
    errors << "#{inference_stream_file}: IDLE_TIMEOUT (#{idle_timeout.inspect}) must be between 1 and 120s so stalled upstream inference streams fail fast and retry"
  end
end

# 12. Ban constructing bare https://github.com/{}.git URLs in runtime/src/ outside lease.rs (use Lease::git_clone_urls).
Dir.glob("runtime/src/**/*.rs").sort.each do |file|
  next if file == "runtime/src/lease.rs"

  File.readlines(file, chomp: true).each_with_index do |line, idx|
    lineno = idx + 1
    next if line.lstrip.start_with?("//")

    if line.match?(%r{https://github\.com/\{})
      errors << "#{file}:#{lineno}: bare https://github.com/ URL construction is forbidden outside runtime/src/lease.rs (use Lease::git_clone_urls so egress proxy auth is never bypassed)"
    end
  end
end

# 13. Ban hardcoded preview.sock UnixStream::connect in runtime/src/preview.rs (must resolve via tunnel_endpoint).
preview_file = "runtime/src/preview.rs"
if File.file?(preview_file)
  File.readlines(preview_file, chomp: true).each_with_index do |line, idx|
    lineno = idx + 1
    next if line.lstrip.start_with?("//")

    if line.match?(/UnixStream::connect\(\s*"preview\.sock"\s*\)/)
      errors << "#{preview_file}:#{lineno}: hardcoded UnixStream::connect(\"preview.sock\") is forbidden (resolve via tunnel_endpoint so AP_PREVIEW_TUNNEL_ADDR TCP mTLS works)"
    end
  end
end

# 14. Dispatcher BrokerClient#discover_models total_request_timeout must strictly exceed Broker ModelDiscovery upstream timeout budget.
broker_client_file = "apps/dispatcher/app/services/broker_client.rb"
model_discovery_file = "apps/broker/app/services/model_discovery.rb"
if File.file?(broker_client_file) && File.file?(model_discovery_file)
  bc = File.read(broker_client_file)
  md = File.read(model_discovery_file)
  md_connect = md[/\bCONNECT_TIMEOUT_SECONDS\s*=\s*(\d+)/, 1]&.to_i
  md_read = md[/\bREAD_TIMEOUT_SECONDS\s*=\s*(\d+)/, 1]&.to_i
  bc_total = bc[/\bDISCOVER_TOTAL_TIMEOUT_SECONDS\s*=\s*(\d+)/, 1]&.to_i ||
    bc[/def discover_models\b.*?total_request_timeout:\s*(\d+)/m, 1]&.to_i

  if md_connect && md_read && bc_total && bc_total <= (md_connect + md_read)
    errors << "#{broker_client_file}: discover_models total_request_timeout (#{bc_total}s) must strictly exceed ModelDiscovery CONNECT_TIMEOUT_SECONDS + READ_TIMEOUT_SECONDS (#{md_connect}+#{md_read}=#{md_connect + md_read}s) so cold/expired discovery never times out and falls back to static catalog"
  end
end

# 15. NomadDispatch sandbox MemoryMaxMB must include VMM overhead headroom on top of lease.memory_mib so libkrun VMs are not cgroup OOM-killed.
nomad_dispatch_file = "apps/broker/app/services/nomad_dispatch.rb"
if File.file?(nomad_dispatch_file)
  nomad_dispatch_src = File.read(nomad_dispatch_file)
  overhead = nomad_dispatch_src[/\bSANDBOX_VMM_OVERHEAD_MIB\s*=\s*(\d+)/, 1]&.to_i
  if overhead.nil? || overhead < 256 || !nomad_dispatch_src.include?("lease.memory_mib + SANDBOX_VMM_OVERHEAD_MIB")
    errors << "#{nomad_dispatch_file}: sandbox MemoryMaxMB must include SANDBOX_VMM_OVERHEAD_MIB (>= 256 MiB) on top of lease.memory_mib so libkrun VMs are not OOM-killed inside Nomad cgroups"
  end
end

# 16. SandboxLease#confirm! must revoke sandbox credentials on non-active status, and StandInsController must fail closed on closed owning leases.
sandbox_lease_file = "apps/broker/app/models/sandbox_lease.rb"
if File.file?(sandbox_lease_file)
  sandbox_lease_src = File.read(sandbox_lease_file)
  unless sandbox_lease_src.include?("revoke_credentials! unless ACTIVE.include?(status)")
    errors << "#{sandbox_lease_file}: SandboxLease#confirm! must call `revoke_credentials! unless ACTIVE.include?(status)` so stand-ins and dynamic secrets end when the sandbox ends"
  end
end
stand_ins_controller_file = "apps/broker/app/controllers/stand_ins_controller.rb"
if File.file?(stand_ins_controller_file)
  stand_ins_src = File.read(stand_ins_controller_file)
  unless stand_ins_src.include?("owning_sandbox_lease(stand_in)") && stand_ins_src.include?("SandboxLease::ACTIVE.include?(lease.status)")
    errors << "#{stand_ins_controller_file}: authenticate_stand_in_token must verify owning_sandbox_lease(stand_in) is in SandboxLease::ACTIVE and not expired"
  end
  # 17. Stand-in egress proxy requests must enforce broker-signed sandbox attestation matching @stand_in.sandbox_id (SEC-002).
  unless stand_ins_src.include?("verify_sandbox_attestation") && stand_ins_src.include?("ap-egress+jwt")
    errors << "#{stand_ins_controller_file}: egress proxy requests must verify ap-egress+jwt sandbox attestation matching @stand_in.sandbox_id"
  end
end

egress_gateway_file = "gateways/egress/egress.go"
if File.file?(egress_gateway_file)
  egress_src = File.read(egress_gateway_file)
  unless egress_src.include?("X-Agent-Plane-Sandbox-Attestation") && egress_src.include?("upstreamReq.Header.Del(sandboxAttestationHeader)")
    errors << "#{egress_gateway_file}: egress gateway must require X-Agent-Plane-Sandbox-Attestation and strip it before forwarding upstream"
  end
end

# 17. Broker CredentialsController#introspect must introspect both RegisteredCredential and Connection records.
credentials_controller_file = "apps/broker/app/controllers/credentials_controller.rb"
if File.file?(credentials_controller_file)
  cred_src = File.read(credentials_controller_file)
  unless cred_src.include?("RegisteredCredential.active") && cred_src.include?("Connection.active")
    errors << "#{credentials_controller_file}: introspect must cover both RegisteredCredential.active and Connection.active so ap doctor never reports 0 credentials when active connections exist"
  end
end

# 18. Dispatcher session listing and idle sweep must reconcile transitional (starting/stopping) placements with Broker.
%w[
  apps/dispatcher/app/controllers/sessions_controller.rb
  apps/dispatcher/app/services/session_lifecycle_service.rb
].each do |file|
  if File.file?(file) && !File.read(file).include?("HostedPlacement.reconcile_transitional!")
    errors << "#{file}: must call HostedPlacement.reconcile_transitional! so starting/stopping sessions do not stay permanently stale relative to inspect"
  end
end

# 19. Broker HarnessesController#show must rescue ProvisionerClient::Absent so purged Nomad harnesses transition to suspended/exited instead of 502.
harnesses_controller_file = "apps/broker/app/controllers/harnesses_controller.rb"
if File.file?(harnesses_controller_file)
  hc_src = File.read(harnesses_controller_file)
  unless hc_src.include?("rescue ProvisionerClient::Absent")
    errors << "#{harnesses_controller_file}: show must rescue ProvisionerClient::Absent so purged harnesses transition cleanly to suspended/exited instead of returning 502 forever"
  end
end

# 20. Broker McpController#authorize must honor McpToken.env_upstream_url so Nomad service discovery overrides stale ephemeral MCP ports.
mcp_controller_file = "apps/broker/app/controllers/mcp_controller.rb"
if File.file?(mcp_controller_file)
  mc_src = File.read(mcp_controller_file)
  unless mc_src.include?("McpToken.env_upstream_url")
    errors << "#{mcp_controller_file}: authorize must call McpToken.env_upstream_url so dynamic Nomad MCP service addresses override stale ephemeral ports"
  end
end

# 21. Transcript viewer must derive titles and Jump-to-prompt labels via summarizePrompt (stripping T3 boilerplate & markdown), verified by its integration test.
viewer_file = "apps/transcript-viewer/index.html"
viewer_test = "apps/transcript-viewer/test/integration/viewer.test.mjs"
if File.file?(viewer_file)
  viewer_src = File.read(viewer_file)
  unless viewer_src.include?("function summarizePrompt(") && viewer_src.include?("summarizePrompt(entry.prompt")
    errors << "#{viewer_file}: must derive transcript title and Jump-to-prompt labels through summarizePrompt so T3 boilerplate and markdown headings never leak"
  end
  if File.file?(viewer_test) && system("command -v node >/dev/null 2>&1")
    unless system("node", "--test", viewer_test, out: File::NULL, err: $stderr)
      errors << "#{viewer_test}: transcript viewer integration test failed"
    end
  end
end

# 22. `ap workspace start --github` must resolve catalog repositories via resolve_repository_claims rather than requiring exact client.json match.
ap_workspace_file = "ap/src/client/workspace.rs"
if File.file?(ap_workspace_file)
  ws_src = File.read(ap_workspace_file)
  unless ws_src.include?("resolve_repository_claims(")
    errors << "#{ap_workspace_file}: workspace start must call resolve_repository_claims so --github works across catalog-authorized repositories"
  end
end

# 23. Both workspace and standalone command sandboxes must inject GitHub stand-in env vars via Lease::git_stand_in_env.
%w[runtime/src/workspace.rs runtime/src/machine.rs].each do |file|
  if File.file?(file) && !File.read(file).include?("git_stand_in_env(")
    errors << "#{file}: must call lease.git_stand_in_env(...) so GH_TOKEN/GITHUB_API_URL/GH_REPO stay consistent between workspaces and ap run"
  end
end

# 24. Rails apps must never have duplicate ActiveRecord migration version prefixes.
Dir.glob("apps/*/db/migrate").sort.each do |migrate_dir|
  by_version = Hash.new { |h, k| h[k] = [] }
  Dir.glob(File.join(migrate_dir, "*.rb")).sort.each do |file|
    if File.basename(file) =~ /\A(\d+)_/
      by_version[Regexp.last_match(1)] << File.basename(file)
    end
  end
  by_version.each do |version, files|
    next if files.size <= 1

    errors << "#{migrate_dir}: duplicate ActiveRecord migration version #{version}: #{files.join(', ')}"
  end
end

# 25. Broker must never return raw upstream credentials (`auth_header` / `authorization`) to gateways in HTTP JSON responses.
{
  "apps/broker/app/services/model_route_resolver.rb" => /"auth_header"\s*=>/,
  "apps/broker/app/services/mcp_gateway_authorization_service.rb" => /result\["authorization"\]\s*=/,
  "apps/broker/app/controllers/mcp_controller.rb" => /\bauthorization:\s*(?:authorization|"Bearer )/,
  "apps/broker/app/controllers/stand_ins_controller.rb" => /response_payload\[:authorization\]\s*=/
}.each do |file, forbidden_pattern|
  next unless File.file?(file)

  File.readlines(file, chomp: true).each_with_index do |line, idx|
    lineno = idx + 1
    next if line.lstrip.start_with?("#")

    if line.match?(forbidden_pattern)
      errors << "#{file}:#{lineno}: Broker must never return raw upstream credentials to gateways (inject credentials inside Broker egress via SealedSecret)"
    end
  end
end

# 26. Go gateways must proxy through Broker egress endpoints and never receive raw upstream auth headers.
{
  "gateways/model/routing/routing.go" => /json:"auth_header/,
  "gateways/mcp/mcp.go" => /json:"authorization/,
  "gateways/egress/egress.go" => /json:"authorization/
}.each do |file, forbidden_pattern|
  next unless File.file?(file)

  File.readlines(file, chomp: true).each_with_index do |line, idx|
    lineno = idx + 1
    next if line.lstrip.start_with?("//")

    if line.match?(forbidden_pattern)
      errors << "#{file}:#{lineno}: gateway must not deserialize raw upstream credentials from Broker (proxy through Broker egress instead)"
    end
  end
end

unless errors.empty?
  errors.each { |e| warn "poka-yoke error: #{e}" }
  exit 1
end
