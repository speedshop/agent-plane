require_relative "../test_helper"

class CatalogProposalsTest < ActionDispatch::IntegrationTest
  include SandboxFixtures

  setup do
    @requests = []
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.addr[1]
    @thread = Thread.new do
      loop do
        client = @server.accept
        begin
          req_line = client.gets
          next unless req_line
          method, path = req_line.split(" ", 3)
          headers = {}
          while (line = client.gets) && line != "\r\n"
            k, v = line.split(":", 2)
            headers[k.downcase] = v.to_s.strip if k
          end
          @requests << {method: method, path: path, auth: headers["authorization"]}
          status, body = case [method, path]
          when ["GET", "/v1/catalog/proposals?status=pending"]
            [200, {proposals: [{proposal_id: "prop_#{"a" * 24}", status: "pending", target_path: "templates/puma.yml"}]}]
          when ["GET", "/v1/catalog/proposals/prop_#{"a" * 24}"]
            [200, {proposal_id: "prop_#{"a" * 24}", status: "pending", target_path: "templates/puma.yml"}]
          when ["POST", "/v1/catalog/proposals/prop_#{"a" * 24}/approve"]
            [200, {proposal_id: "prop_#{"a" * 24}", status: "applied", commit_sha: "b" * 40}]
          when ["POST", "/v1/catalog/proposals/prop_#{"a" * 24}/reject"]
            [200, {proposal_id: "prop_#{"a" * 24}", status: "rejected"}]
          else
            [404, {error: "not_found"}]
          end
          json = JSON.generate(body)
          client.write("HTTP/1.1 #{status} OK\r\nContent-Type: application/json\r\nContent-Length: #{json.bytesize}\r\nConnection: close\r\n\r\n#{json}")
        ensure
          client.close
        end
      end
    rescue IOError
      # server closed
    end

    configure("http://127.0.0.1:#{@port}")
  end

  teardown do
    @server&.close
    @thread&.join(1)
  end

  test "operator can list, show, approve, and reject catalog proposals via Dispatcher proxy" do
    pid = "prop_#{"a" * 24}"
    auth = {"Authorization" => "Bearer #{OPERATOR_TOKEN}"}

    get "/v1/catalog/proposals"
    assert_response :unauthorized

    get "/v1/catalog/proposals?status=pending", headers: auth
    assert_response :ok
    assert_equal [pid], response.parsed_body.fetch("proposals").map { |p| p["proposal_id"] }

    get "/v1/catalog/proposals/#{pid}", headers: auth
    assert_response :ok
    assert_equal "pending", response.parsed_body["status"]

    post "/v1/catalog/proposals/#{pid}/approve", headers: auth
    assert_response :ok
    assert_equal "applied", response.parsed_body["status"]
    assert_equal "b" * 40, response.parsed_body["commit_sha"]

    post "/v1/catalog/proposals/#{pid}/reject", headers: auth
    assert_response :ok
    assert_equal "rejected", response.parsed_body["status"]

    assert_equal 4, @requests.length
    assert @requests.all? { |r| r[:auth] == "Bearer #{BROKER_TOKEN}" }
  end
end
