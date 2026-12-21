require "json"
require "open3"

class ApCatalogClient
  @mutex = Mutex.new
  @pid = nil
  @stdin = nil
  @stdout = nil
  @wait_thread = nil

  class << self
    def call(op, params = {})
      payload = JSON.generate({"op" => op, "params" => params})
      @mutex.synchronize do
        attempt = 0
        begin
          attempt += 1
          ensure_worker!
          @stdin.puts(payload)
          @stdin.flush
          line = @stdout.gets
          raise IOError, "ap-catalog worker closed stdout" if line.nil?

          JSON.parse(line)
        rescue IOError, Errno::EPIPE
          reset_worker!
          retry if attempt == 1
          raise
        end
      end
    end

    def harnesses
      @harnesses ||= begin
        resp = call("harnesses")
        unless resp["ok"] && resp["result"].is_a?(Array)
          raise "ap-catalog failed to load harness descriptors: #{resp.dig("error", "message")}"
        end

        resp["result"].map do |entry|
          entry.transform_values { |v| v.is_a?(Array) ? v.map(&:freeze).freeze : v.freeze }.freeze
        end.freeze
      end
    end

    def binary_path
      env_bin = ENV["AP_CATALOG_BIN"].to_s.strip
      return env_bin if !env_bin.empty? && File.executable?(env_bin)

      repo_root = File.expand_path("../..", __dir__)
      target_dir = ENV.fetch("CARGO_TARGET_DIR", File.join(repo_root, "target"))
      candidates = [
        File.join(target_dir, "release", "ap-catalog"),
        File.join(target_dir, "debug", "ap-catalog"),
        File.join(repo_root, "crates", "ap-catalog", "target", "release", "ap-catalog"),
        File.join(repo_root, "crates", "ap-catalog", "target", "debug", "ap-catalog"),
        "/usr/local/bin/ap-catalog"
      ]
      candidates.find { |p| File.executable?(p) } || "ap-catalog"
    end

    private

    def ensure_worker!
      if @pid == Process.pid && @stdin && !@stdin.closed? && @stdout && !@stdout.closed? && @wait_thread&.alive?
        return
      end

      reset_worker!
      @stdin, @stdout, @wait_thread = Open3.popen2(binary_path, "serve-stdio")
      @stdin.set_encoding(Encoding::UTF_8)
      @stdout.set_encoding(Encoding::UTF_8)
      @pid = Process.pid
    end

    def reset_worker!
      @stdin&.close unless @stdin&.closed?
      @stdout&.close unless @stdout&.closed?
      if @wait_thread&.alive?
        Process.kill("TERM", @wait_thread.pid) rescue nil
        @wait_thread.join(1) rescue nil
      end
      @stdin = nil
      @stdout = nil
      @wait_thread = nil
      @pid = nil
    end
  end
end
