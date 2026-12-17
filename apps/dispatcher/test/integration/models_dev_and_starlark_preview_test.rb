require "test_helper"
require "open3"
require "socket"

class ModelsDevAndStarlarkPreviewTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  self.use_transactional_tests = false

  AUTH = {"Authorization" => "Bearer #{OPERATOR_TOKEN}", "Content-Type" => "application/json"}.freeze

  setup do
    [HostedPlacement, SandboxOperation, Project].each(&:delete_all)
    ModelsDevCatalog.reset!
    @catalog_dir = Dir.mktmpdir("ap-disp-models-dev-preview-")
    @rev = init_preview_catalog(@catalog_dir)
  end

  teardown do
    ModelsDevCatalog.reset!
    [HostedPlacement, SandboxOperation, Project].each(&:delete_all)
    FileUtils.rm_rf(@catalog_dir) if @catalog_dir
  end

  test "enriches live models with models.dev, preserves day-0 models, applies Starlark filter_models, and previews with explain=true" do
    models_dev_payload = {
      "anthropic" => {
        "models" => {
          "claude-sonnet-4-0" => {
            "id" => "claude-sonnet-4-0",
            "family" => "claude-sonnet",
            "release_date" => "2025-05-22",
            "reasoning" => true,
            "reasoning_options" => %w[low medium high],
            "tool_call" => true,
            "modalities" => {"input" => %w[text image], "output" => %w[text]},
            "limit" => {"context" => 200_000, "output" => 64_000},
            "cost" => {"input" => 3.0, "output" => 15.0}
          },
          "claude-sonnet-4-5" => {
            "id" => "claude-sonnet-4-5",
            "family" => "claude-sonnet",
            "release_date" => "2025-09-29",
            "reasoning" => true,
            "reasoning_options" => %w[low medium high xhigh],
            "tool_call" => true,
            "modalities" => {"input" => %w[text image], "output" => %w[text]},
            "limit" => {"context" => 200_000, "output" => 64_000},
            "cost" => {"input" => 3.0, "output" => 15.0}
          }
        }
      },
      "baseten" => {
        "models" => {
          "claude-sonnet-4-5" => {
            "id" => "claude-sonnet-4-5",
            "family" => "claude-sonnet",
            "release_date" => "2025-09-29",
            "reasoning" => true,
            "reasoning_options" => %w[low medium high xhigh],
            "tool_call" => true,
            "limit" => {"context" => 200_000, "output" => 64_000},
            "cost" => {"input" => 2.5, "output" => 12.0}
          }
        }
      }
    }

    discovery_payload = {
      "routes" => {
        "claude-code" => {
          "name" => "claude-code",
          "provider" => "claude-code",
          "billing" => "subscription",
          "priority" => 50,
          "inference_policies" => %w[unrestricted],
          "allowed_harnesses" => %w[claude pi],
          "status" => "active"
        },
        "baseten" => {
          "name" => "baseten",
          "provider" => "baseten",
          "billing" => "api_key",
          "priority" => 5,
          "inference_policies" => %w[unrestricted],
          "allowed_harnesses" => %w[claude pi],
          "status" => "active"
        },
        "other-route" => {
          "name" => "other-route",
          "provider" => "openai",
          "billing" => "api_key",
          "priority" => 1,
          "inference_policies" => %w[unrestricted],
          "allowed_harnesses" => %w[pi],
          "status" => "active"
        }
      },
      "models" => [
        {"id" => "claude-sonnet-4-0", "route" => "claude-code", "source" => "live"},
        {"id" => "claude-sonnet-4-5", "route" => "claude-code", "source" => "live"},
        {"id" => "claude-sonnet-4-5", "route" => "baseten", "source" => "live"},
        {"id" => "day0-brand-new-model", "route" => "baseten", "source" => "live"},
        {"id" => "unlisted-other-model", "route" => "other-route", "source" => "live"}
      ]
    }

    with_models_dev_server(models_dev_payload) do |models_dev_url|
      with_env("MODELS_DEV_API_URL" => models_dev_url, "MODELS_DEV_CACHE_PATH" => nil) do
        ModelsDevCatalog.reset!

        with_broker(unix: true) do
          socket = Rails.application.config.x.dispatcher.broker_socket
          configure("unix://#{socket}",
            "DISPATCHER_CATALOG_PATH" => @catalog_dir,
            "DISPATCHER_POLICY_REVISION" => @rev)

          # 1. Preview prefer-claude with explain=true
          reply 200, discovery_payload
          get "/v1/models/preview?template=prefer-claude&explain=true", headers: AUTH
          assert_response :ok
          body = response.parsed_body

          assert_equal "prefer-claude", body["template"]
          assert_equal %w[claude-code baseten], body["ordered_routes"]

          models_by_id = body["models"].index_by { |m| m["id"] }
          # claude-sonnet-4-5 kept, older claude-sonnet-4-0 dropped by Starlark latest_per_family rule
          assert models_by_id.key?("claude-sonnet-4-5"), "latest model in family must be kept"
          refute models_by_id.key?("claude-sonnet-4-0"), "older model in same family should be filtered by Starlark"

          # Winning route follows template order [claude-code, baseten], NOT global priority (5 vs 50)
          sonnet = models_by_id["claude-sonnet-4-5"]
          assert_equal "claude-code", sonnet["route"]
          assert_equal "claude-sonnet", sonnet["family"]
          assert_equal "2025-09-29", sonnet["release_date"]
          assert_equal true, sonnet["reasoning"]
          assert_equal %w[low medium high xhigh], sonnet["thinking_levels"]
          assert_equal({"context" => 200_000, "output" => 64_000}, sonnet["limit"])
          assert_equal({"input" => 3.0, "output" => 15.0}, sonnet["cost"])

          # Day-0 model absent from models.dev is NEVER hidden!
          assert models_by_id.key?("day0-brand-new-model"), "day-0 model absent from models.dev must not be hidden"
          day0 = models_by_id["day0-brand-new-model"]
          assert_equal "baseten", day0["route"]
          assert_nil day0["release_date"]

          # Excluded list explains both Starlark filter and route exclusion
          excluded_by_id = body["excluded"].index_by { |e| e["id"] }
          assert_equal "filtered_by_rule:latest_per_family", excluded_by_id.dig("claude-sonnet-4-0", "reason")
          assert_equal "route_not_in_template", excluded_by_id.dig("unlisted-other-model", "reason")
          @broker_requests.pop

          # 2. Preview prefer-baseten -> opposite route order [baseten, claude-code] picks baseten for claude-sonnet-4-5
          reply 200, discovery_payload
          get "/v1/models/preview?template=prefer-baseten", headers: AUTH
          assert_response :ok
          body_b = response.parsed_body
          assert_equal %w[baseten claude-code], body_b["ordered_routes"]
          sonnet_b = body_b["models"].find { |m| m["id"] == "claude-sonnet-4-5" }
          assert_equal "baseten", sonnet_b["route"]
          assert_equal({"input" => 2.5, "output" => 12.0}, sonnet_b["cost"])
          assert_nil body_b["excluded"]
          @broker_requests.pop

          # 3. GET /v1/models also enriches with models.dev and applies Starlark filter_models
          reply 200, discovery_payload
          get "/v1/models?project=scratch&template=prefer-claude", headers: AUTH
          assert_response :ok
          idx_models = response.parsed_body["models"].index_by { |m| m["id"] }
          assert idx_models.key?("claude-sonnet-4-5")
          assert idx_models.key?("day0-brand-new-model")
          refute idx_models.key?("claude-sonnet-4-0")
          assert_equal "claude-code", idx_models["claude-sonnet-4-5"]["route"]
          @broker_requests.pop
        end
      end
    end
  end

  test "degrades gracefully when models.dev is unreachable without failing or hiding models" do
    discovery_payload = {
      "routes" => {
        "baseten" => {
          "name" => "baseten",
          "provider" => "baseten",
          "billing" => "api_key",
          "priority" => 10,
          "inference_policies" => %w[unrestricted],
          "allowed_harnesses" => %w[pi],
          "status" => "active"
        }
      },
      "models" => [
        {"id" => "day0-brand-new-model", "route" => "baseten", "source" => "live"}
      ]
    }

    with_env("MODELS_DEV_API_URL" => "http://127.0.0.1:1/unreachable.json", "MODELS_DEV_CACHE_PATH" => nil) do
      ModelsDevCatalog.reset!

      with_broker(unix: true) do
        socket = Rails.application.config.x.dispatcher.broker_socket
        configure("unix://#{socket}",
          "DISPATCHER_CATALOG_PATH" => @catalog_dir,
          "DISPATCHER_POLICY_REVISION" => @rev)

        reply 200, discovery_payload
        get "/v1/models/preview?template=prefer-baseten", headers: AUTH
        assert_response :ok
        ids = response.parsed_body["models"].map { |m| m["id"] }
        assert_includes ids, "day0-brand-new-model"
        @broker_requests.pop
      end
    end
  end

  test "parses structured models.dev reasoning_options and validates/launches discovered thinking_levels like persistent and max" do
    models_dev_payload = {
      "anthropic" => {
        "models" => {
          "claude-sonnet-4-5" => {
            "id" => "claude-sonnet-4-5",
            "family" => "claude-sonnet",
            "release_date" => "2026-09-29",
            "reasoning" => true,
            "reasoning_options" => [
              {"type" => "toggle"},
              {"type" => "effort", "values" => %w[low medium high xhigh max]}
            ]
          }
        }
      },
      "openai" => {
        "models" => {
          "gpt-6.3-astra" => {
            "id" => "gpt-6.3-astra",
            "family" => "gpt-astra",
            "release_date" => "2026-12-11",
            "reasoning" => true,
            "reasoning_options" => [
              {"type" => "effort", "values" => %w[low medium high xhigh max]}
            ]
          }
        }
      }
    }

    discovery_payload = {
      "routes" => {
        "claude-code" => {
          "name" => "claude-code",
          "provider" => "claude-code",
          "billing" => "subscription",
          "priority" => 10,
          "inference_policies" => %w[unrestricted],
          "allowed_harnesses" => %w[claude pi],
          "status" => "active"
        },
        "baseten" => {
          "name" => "baseten",
          "provider" => "openai",
          "billing" => "subscription",
          "priority" => 10,
          "inference_policies" => %w[unrestricted],
          "allowed_harnesses" => %w[pi],
          "status" => "active"
        }
      },
      "models" => [
        {"id" => "claude-sonnet-4-5", "route" => "claude-code", "source" => "live"},
        {
          "id" => "gpt-6.3-astra",
          "route" => "baseten",
          "source" => "live",
          "thinking_levels" => %w[low medium high xhigh max ultra persistent]
        }
      ]
    }

    with_models_dev_server(models_dev_payload) do |models_dev_url|
      with_env("MODELS_DEV_API_URL" => models_dev_url, "MODELS_DEV_CACHE_PATH" => nil) do
        ModelsDevCatalog.reset!

        with_broker(unix: true) do
          socket = Rails.application.config.x.dispatcher.broker_socket
          configure("unix://#{socket}",
            "DISPATCHER_CATALOG_PATH" => @catalog_dir,
            "DISPATCHER_POLICY_REVISION" => @rev)

          # 1. GET /v1/models exposes both models.dev structured effort values and broker-discovered thinking_levels
          reply 200, discovery_payload
          get "/v1/models?project=scratch&harness=pi", headers: AUTH
          assert_response :ok
          models = response.parsed_body["models"].index_by { |m| m["id"] }
          assert_equal %w[low medium high xhigh max], models.dig("claude-sonnet-4-5", "thinking_levels")
          assert_equal %w[low medium high xhigh max ultra persistent], models.dig("gpt-6.3-astra", "thinking_levels")
          @broker_requests.pop

          # 2. POST /v1/models/validate accepts persistent for gpt-6.3-astra and max for claude-sonnet-4-5
          reply 200, discovery_payload
          post "/v1/models/validate",
            params: JSON.generate(project: "scratch", harness: "pi", model: "gpt-6.3-astra", thinking_level: "persistent"),
            headers: AUTH
          assert_response :ok
          assert_equal "persistent", response.parsed_body["thinking_level"]
          @broker_requests.pop

          reply 200, discovery_payload
          post "/v1/models/validate",
            params: JSON.generate(project: "scratch", harness: "pi", model: "claude-sonnet-4-5", thinking_level: "max"),
            headers: AUTH
          assert_response :ok
          assert_equal "max", response.parsed_body["thinking_level"]
          @broker_requests.pop

          # 3. HostedLaunch rescues invalid_thinking_level and validates against live broker discovery
          reply 200, discovery_payload
          now = Time.now.to_i
          claims = {
            "aud" => "test-broker",
            "jti" => SecureRandom.hex(16),
            "iat" => now,
            "exp" => now + 60,
            "session_id" => SecureRandom.hex(16),
            "project" => "scratch",
            "compartment" => "personal",
            "repository" => nil,
            "policy_revision" => @rev,
            "harness" => "pi",
            "interface" => "rpc",
            "model_id" => "gpt-6.3-astra",
            "thinking_level" => "persistent",
            "lease_seconds" => 60,
            "sandbox_id" => nil,
            "resume_from" => nil
          }
          token = sign(claims, header: {alg: "EdDSA", typ: "ap-host+jwt"}, key: SIGNING_KEY)
          launch = HostedLaunch.new(token, Rails.application.config.x.dispatcher)
          assert_equal "persistent", launch.model_resolution["thinking_level"]
          @broker_requests.pop
        end
      end
    end
  end

  private

  def init_preview_catalog(dir)
    FileUtils.mkdir_p(File.join(dir, "templates"))
    FileUtils.mkdir_p(File.join(dir, "rules"))

    File.write(File.join(dir, "rules", "latest_per_family.star"), <<~STAR)
      def filter_models(models, template, routes):
          best_date = {}
          for m in models:
              fam = m.get("family")
              dt = m.get("release_date")
              if fam and dt:
                  if fam not in best_date or dt > best_date[fam]:
                      best_date[fam] = dt
          out = []
          for m in models:
              fam = m.get("family")
              dt = m.get("release_date")
              if fam and dt and dt < best_date.get(fam, ""):
                  continue
              out.append(m)
          return out
    STAR

    File.write(File.join(dir, "templates", "prefer-claude.yml"), <<~YAML)
      name: prefer-claude
      scope: reusable
      harnesses: [claude, pi]
      grants:
        inference:
          default:
            model: claude-sonnet-4-5
            thinking: high
          models: ["*"]
          routes: [claude-code, baseten]
          policy: unrestricted
    YAML

    File.write(File.join(dir, "templates", "prefer-baseten.yml"), <<~YAML)
      name: prefer-baseten
      scope: reusable
      harnesses: [claude, pi]
      grants:
        inference:
          default:
            model: claude-sonnet-4-5
            thinking: high
          models: ["*"]
          routes: [baseten, claude-code]
          policy: unrestricted
    YAML

    File.write(File.join(dir, "projects.yml"), <<~YAML)
      default_template: prefer-claude
      project_rules: []
      projects:
        - name: scratch
          compartment: personal
          inference_policy: unrestricted
          default_template: prefer-claude
          repositories: []
    YAML

    run_git(dir, "init")
    run_git(dir, "config", "user.email", "test@example.com")
    run_git(dir, "config", "user.name", "Test")
    run_git(dir, "add", ".")
    run_git(dir, "commit", "-m", "Init preview catalog")
    run_git(dir, "rev-parse", "HEAD").strip
  end

  def run_git(dir, *args)
    out, err, status = Open3.capture3("git", "-C", dir, *args)
    raise "git #{args.join(" ")} failed: #{err}" unless status.success?
    out
  end

  def with_env(vars)
    previous = {}
    vars.each do |k, v|
      previous[k] = ENV.key?(k) ? ENV[k] : :__missing__
      v.nil? ? ENV.delete(k) : ENV[k] = v
    end
    yield
  ensure
    previous.each do |k, v|
      v == :__missing__ ? ENV.delete(k) : ENV[k] = v
    end
  end

  def with_models_dev_server(payload)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    body = JSON.generate(payload)
    stop = false

    thread = Thread.new do
      until stop
        ready = begin
          IO.select([server], nil, nil, 0.05)
        rescue IOError, Errno::EBADF
          break
        end
        next unless ready

        client = begin
          server.accept
        rescue IOError, Errno::EBADF
          break
        end
        begin
          while (line = client.gets) && line != "\r\n" && line != "\n"
          end
          client.write(
            "HTTP/1.1 200 OK\r\n" \
            "Content-Type: application/json\r\n" \
            "Content-Length: #{body.bytesize}\r\n" \
            "Connection: close\r\n\r\n#{body}"
          )
          client.flush
        rescue IOError, Errno::EPIPE, Errno::ECONNRESET
          nil
        ensure
          client.close unless client.closed?
        end
      end
    end

    yield "http://127.0.0.1:#{port}/api.json"
  ensure
    stop = true
    thread&.join(2)
    server&.close unless server&.closed?
  end
end
