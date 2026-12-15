# frozen_string_literal: true

# Shared registry for wiring verbatim sentences in SECURITY.md and spec/*.md
# to their implementation status (:implemented, :todo, :someday), tags
# (:every_harness), and notes.
#
# Today most rules are declarative status overlays verified for verbatim match
# against the spec via Varar. As automated checks are wired up, replace or
# augment `verify!` with real executable assertions per rule ID.
require "json"
require "set"

module SpecRules
  VALID_STATUSES = %i[implemented todo someday].freeze
  VALID_TAGS = %i[every_harness].freeze

  Rule = Data.define(:id, :spec, :sentences, :status, :tags, :files, :note) do
    def initialize(id:, spec:, sentences:, status:, tags: [], files: [], note: nil)
      raise ArgumentError, "invalid status #{status.inspect} for #{id}" unless VALID_STATUSES.include?(status)
      invalid_tags = Array(tags) - VALID_TAGS
      raise ArgumentError, "invalid tags #{invalid_tags.inspect} for #{id}" unless invalid_tags.empty?
      super(id: id, spec: spec, sentences: Array(sentences), status: status, tags: Array(tags), files: Array(files), note: note)
    end
  end

  Alias = Data.define(:rule_id, :spec, :sentences) do
    def initialize(rule_id:, spec:, sentences:)
      super(rule_id: rule_id, spec: spec, sentences: Array(sentences))
    end
  end

  module_function

  def escape_cucumber(sentence)
    sentence.gsub(/([\\(){}\/])/, '\\\\\1')
  end

  def all_rules
    @all_rules ||= {}
  end

  def all_aliases
    @all_aliases ||= []
  end

  def register(rules)
    rules.each do |rule|
      raise ArgumentError, "duplicate rule id #{rule.id}" if all_rules.key?(rule.id)
      all_rules[rule.id] = rule
    end
    rules.each_with_object({}) { |rule, map| map[rule.id] = rule }.freeze
  end

  def alias_rule(rule_id, spec:, sentences:)
    entry = Alias.new(rule_id: rule_id, spec: spec, sentences: sentences)
    all_aliases << entry
    entry
  end

  def blackbox_results
    return @blackbox_results if defined?(@blackbox_results)

    path = ENV["VARAR_BLACKBOX_RESULTS"].to_s.strip
    if path.empty?
      @blackbox_results = nil
    else
      raise ArgumentError, "VARAR_BLACKBOX_RESULTS file not found: #{path}" unless File.file?(path)

      parsed = JSON.parse(File.read(path))
      @blackbox_results = parsed.fetch("oaths", {})
      @blackbox_results_path = path
      @verified_blackbox_oaths = Set.new
      at_exit do
        unless @verified_blackbox_oaths.empty?
          puts "[varar] live black-box E2E verified #{@verified_blackbox_oaths.size} oaths from #{@blackbox_results_path}"
        end
      end
    end
    @blackbox_results
  end

  def verified_blackbox_oaths
    @verified_blackbox_oaths ||= Set.new
  end

  def verify!(id)
    rule = all_rules.fetch(id)
    if (results = blackbox_results) && results.key?(id)
      entry = results.fetch(id)
      unless entry["passed"] == true
        raise "Black-box E2E oath #{id} failed: #{entry["last_detail"] || "unknown failure"}"
      end
      verified_blackbox_oaths.add(id)
    end
    rule.status
  end
end
