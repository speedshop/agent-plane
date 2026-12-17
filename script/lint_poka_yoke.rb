#!/usr/bin/env ruby
# frozen_string_literal: true

require "prism"

# Structural poka-yoke linter: enforces repo-wide and service-boundary invariants
# using Ruby's built-in Prism AST parser.
#
# Rules here must ban a class of dangerous API/dependency across a whole scope
# (directory or service boundary) or check cross-file structural invariants.
# Single-file behavioral assertions belong in integration/contract tests, not here.
errors = []

class ControlPlaneAstVisitor < Prism::Visitor
  EXEC_METHODS = %i[spawn system exec popen2 popen2e popen3 capture2 capture2e capture3].freeze
  SECRET_ENV_KEY = /\A[A-Z0-9_]+(?:SECRET|TOKEN|KEY)\z/
  SHELL_EXECUTABLES = %w[sh bash /bin/sh /bin/bash].freeze

  def initialize(file, errors, check_shell:, check_dispatcher_boundary:)
    @file = file
    @errors = errors
    @check_shell = check_shell
    @check_dispatcher_boundary = check_dispatcher_boundary
  end

  def visit_constant_write_node(node)
    if node.name == :DEFAULT_SECRET && string_node?(node.value)
      @errors << "#{@file}:#{node.location.start_line}: hardcoded DEFAULT_SECRET constant is forbidden (fail closed when secret env var is unset)"
    end
    super
  end

  def visit_call_node(node)
    check_env_fetch_secret_fallback(node)
    check_shell_exec_call(node) if @check_shell
    super
  end

  def visit_x_string_node(node)
    if @check_shell
      @errors << "#{@file}:#{node.location.start_line}: backtick/%x shell execution is forbidden in control-plane services (route untrusted sandbox commands through SandboxIsolationRunner)"
    end
    super
  end

  def visit_interpolated_x_string_node(node)
    if @check_shell
      @errors << "#{@file}:#{node.location.start_line}: backtick/%x shell execution is forbidden in control-plane services (route untrusted sandbox commands through SandboxIsolationRunner)"
    end
    super
  end

  def visit_string_node(node)
    if @check_dispatcher_boundary && node.unescaped == "DISPATCHER_PROVISIONER_URL"
      @errors << "#{@file}:#{node.location.start_line}: direct Dispatcher -> Provisioner HTTP calls via DISPATCHER_PROVISIONER_URL are forbidden (mediate through Broker)"
    end
    super
  end

  private

  def string_node?(node)
    node.is_a?(Prism::StringNode) || node.is_a?(Prism::InterpolatedStringNode)
  end

  def check_env_fetch_secret_fallback(node)
    return unless node.name == :fetch
    return unless node.receiver.is_a?(Prism::ConstantReadNode) && node.receiver.name == :ENV

    args = node.arguments&.arguments
    return unless args && args.length >= 2

    key_node, fallback_node = args[0], args[1]
    return unless key_node.is_a?(Prism::StringNode) && key_node.unescaped.match?(SECRET_ENV_KEY)
    return unless fallback_node.is_a?(Prism::StringNode) && !fallback_node.unescaped.empty?

    @errors << "#{@file}:#{node.location.start_line}: ENV.fetch fallback string for #{key_node.unescaped} is forbidden (fail closed)"
  end

  def check_shell_exec_call(node)
    return unless EXEC_METHODS.include?(node.name)

    args = node.arguments&.arguments
    return unless args && !args.empty?

    if args.any? { |arg| arg.is_a?(Prism::StringNode) && SHELL_EXECUTABLES.include?(arg.unescaped) }
      @errors << "#{@file}:#{node.location.start_line}: direct shell execution via sh/bash is forbidden in control-plane services (route untrusted sandbox commands through SandboxIsolationRunner)"
    end
  end
end

# 1-3. AST checks across production Rails app code:
#   - Ban hardcoded secret fallbacks (DEFAULT_SECRET, ENV.fetch secret fallbacks)
#   - Ban direct shell execution (sh/bash/backticks) in Broker, Dispatcher, and Provisioner
#     (outside SandboxIsolationRunner)
#   - Ban Dispatcher -> Provisioner bypasses via DISPATCHER_PROVISIONER_URL
Dir.glob("apps/*/app/**/*.rb").sort.each do |file|
  result = Prism.parse_file(file)
  if result.failure?
    errors << "#{file}: Ruby syntax error: #{result.errors.map(&:message).join('; ')}"
    next
  end

  check_shell = file.match?(%r{\Aapps/(?:broker|dispatcher|provisioner)/app/}) &&
    file != "apps/provisioner/app/services/sandbox_isolation_runner.rb"
  check_dispatcher_boundary = file.start_with?("apps/dispatcher/app/") &&
    file != "apps/dispatcher/app/controllers/project_snapshots_controller.rb"

  visitor = ControlPlaneAstVisitor.new(
    file,
    errors,
    check_shell: check_shell,
    check_dispatcher_boundary: check_dispatcher_boundary
  )
  result.value.accept(visitor)
end

# 4. Keep vendored apps/dispatcher/lib/adapter/* in sync with harnesses/adapter/*.
%w[index.mjs config_layout.mjs bin/ap-adapter.mjs].each do |rel|
  canonical = File.join("harnesses/adapter", rel)
  vendored = File.join("apps/dispatcher/lib/adapter", rel)
  if File.file?(canonical) && File.file?(vendored) && File.read(canonical) != File.read(vendored)
    errors << "#{vendored}: drifted out of sync with #{canonical} (copy canonical adapter)"
  end
end

# 5. Rails apps must never have duplicate ActiveRecord migration version prefixes.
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
