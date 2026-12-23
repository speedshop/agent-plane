require "fileutils"
require "minitest/autorun"
require "tmpdir"
require_relative "../../../lib/agent_plane_shared/template_catalog"

class RepositoryVisibilityTest < Minitest::Test
  def test_resolution_and_launch_apply_the_same_visibility_rule
    previous = ENV["AP_REPOSITORY_VISIBILITIES_JSON"]
    fixtures = File.expand_path("../../../contracts/template_catalog/fixtures/conformance.json", __dir__)
    scenario = JSON.parse(File.read(fixtures)).fetch("cases").find do |entry|
      entry["name"] == "load_and_resolve_project_with_rule_and_extends"
    end
    Dir.mktmpdir do |dir|
      scenario.fetch("files").each do |path, content|
        dest = File.join(dir, path)
        FileUtils.mkdir_p(File.dirname(dest))
        File.write(dest, content)
      end
      catalog = TemplateCatalog.load(dir, revision: "local")
      repository = scenario.dig("resolve_params", "repository")
      args = {project: repository, repository: repository, compartment: "acme"}
      ENV["AP_REPOSITORY_VISIBILITIES_JSON"] = JSON.generate(repository => "private")
      resolved = catalog.resolve_project(repository: "https://github.com/#{repository}.git")
      assert_equal "rule", resolved.source
      assert_equal resolved, catalog.verify_binding!(**args)

      %w[public unknown].each do |visibility|
        ENV["AP_REPOSITORY_VISIBILITIES_JSON"] = JSON.generate(repository => visibility)
        assert_raises(TemplateCatalog::UnmatchedRepository) { catalog.resolve_project(repository:) }
        assert_raises(TemplateCatalog::InvalidBinding) { catalog.verify_binding!(**args) }
      end
      assert_equal "declared", catalog.resolve_project(repository: "acme/web-app").source
    end
  ensure
    ENV["AP_REPOSITORY_VISIBILITIES_JSON"] = previous
  end
end
