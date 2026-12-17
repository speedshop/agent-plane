# frozen_string_literal: true

require "minitest/autorun"
require "varar/minitest"
require_relative "varar/spec_rules"

Varar::Minitest.generate_tests(Object, root: File.expand_path("..", __dir__))

class SpecRulesIntegrityTest < Minitest::Test
  ROOT = File.expand_path("..", __dir__)

  def test_every_rule_references_an_existing_spec_and_verbatim_sentences
    refute_empty SpecRules.all_rules, "expected SpecRules to register rules"

    SpecRules.all_rules.each_value do |rule|
      rel_path = rule.spec.split("#", 2).first
      full_path = File.join(ROOT, rel_path)
      assert File.exist?(full_path), "Rule #{rule.id} references missing file #{rel_path}"

      content = File.read(full_path)
      rule.sentences.each do |sentence|
        assert_includes content, sentence,
          "Rule #{rule.id} sentence not found verbatim in #{rel_path}:\n  #{sentence}"
      end

      if rule.status == :failing
        assert rule.files.any? { |entry| entry.include?("test") },
          "Failing rule #{rule.id} must link at least one regression test file in files:"
      end

      rule.files.each do |entry|
        impl_path, range = entry.split("#", 2)
        full_impl = File.join(ROOT, impl_path)
        assert File.exist?(full_impl),
          "Rule #{rule.id} links to missing implementation file #{impl_path}"

        if range && range =~ /\AL(\d+)(?:-L(\d+))?\z/
          start_line = Regexp.last_match(1).to_i
          end_line = (Regexp.last_match(2) || start_line).to_i
          line_count = File.foreach(full_impl).count
          assert start_line >= 1 && end_line >= start_line && end_line <= line_count,
            "Rule #{rule.id} line range #{entry} out of bounds (file has #{line_count} lines)"
        end
      end
    end

    SpecRules.all_aliases.each do |al|
      assert SpecRules.all_rules.key?(al.rule_id),
        "Alias in #{al.spec} references unknown rule #{al.rule_id}"
      rel_path = al.spec.split("#", 2).first
      full_path = File.join(ROOT, rel_path)
      assert File.exist?(full_path), "Alias references missing file #{rel_path}"
      content = File.read(full_path)
      al.sentences.each do |sentence|
        assert_includes content, sentence,
          "Alias for #{al.rule_id} sentence not found verbatim in #{rel_path}:\n  #{sentence}"
      end
    end
  end

  def test_blackbox_oath_results_all_exist_and_passed_when_provided
    results = SpecRules.blackbox_results
    return unless results

    refute_empty results, "expected VARAR_BLACKBOX_RESULTS to contain at least one verified oath"
    results.each do |oath_id, entry|
      assert SpecRules.all_rules.key?(oath_id),
        "Black-box oath #{oath_id} is not registered in SpecRules"
      assert_equal true, entry["passed"],
        "Black-box oath #{oath_id} did not pass: #{entry["last_detail"]}"
    end
  end
end
