#!/usr/bin/env ruby
# frozen_string_literal: true

require "json"
require "open3"

repo_root = File.expand_path("..", __dir__)

def run_cop(repo_root, virtual_path, source)
  out, err, _status = Open3.capture3(
    "bundle", "exec", "rubocop",
    "--only", "AgentPlane/NoRawNetHttpInClients",
    "--format", "json",
    "--stdin", virtual_path,
    stdin_data: source,
    chdir: repo_root
  )
  abort("rubocop produced no JSON output (stderr: #{err})") if out.empty?
  JSON.parse(out).fetch("files").flat_map { |f| f.fetch("offenses") }
end

bad_source = <<~RUBY
  require "net/http"
  require "httpx"

  class BadClient
    def fetch(uri)
      req = Net::HTTP::Post.new(uri)
      Net::HTTP.start(uri.host, uri.port) { |http| http.request(req) }
      Net::HTTP.new(uri.host, uri.port)
      HTTPX.with(timeout: {connect_timeout: 2}).get(uri)
    end
  end
RUBY

good_source = <<~RUBY
  class GoodClient
    def initialize(url, token)
      @http = AgentPlaneShared::HttpClient.new(base_url: url, auth_header: "Bearer \#{token}")
    end

    def fetch
      @http.json_request(:get, "/v1/health", idempotent: true)
    end
  end
RUBY

bad_offenses = run_cop(repo_root, "apps/broker/app/services/example_client.rb", bad_source)
unless bad_offenses.size == 4 && bad_offenses.all? { |o| o.fetch("cop_name") == "AgentPlane/NoRawNetHttpInClients" }
  abort("Expected 4 AgentPlane/NoRawNetHttpInClients offenses, got: #{bad_offenses.inspect}")
end

good_offenses = run_cop(repo_root, "apps/broker/app/services/example_client.rb", good_source)
unless good_offenses.empty?
  abort("Expected 0 offenses for AgentPlaneShared::HttpClient, got: #{good_offenses.inspect}")
end

puts "RuboCop cop checks passed."
