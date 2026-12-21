require "test_helper"
require "support/placements_test_case"

class CatalogFolderLayoutTest < PlacementsTest
  test "loads projects/<slug>/project.yml with inline template, setup file, AGENTS.md, skills, extra templates, and repo_rules.yml without projects.yml or models.yml" do
    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p(File.join(dir, "shared"))
      FileUtils.mkdir_p(File.join(dir, "templates"))
      FileUtils.mkdir_p(File.join(dir, "projects/cookpad/templates"))
      FileUtils.mkdir_p(File.join(dir, "projects/cookpad/skills/cookpad-debug"))
      FileUtils.mkdir_p(File.join(dir, "projects/cookpad/files/extensions"))
      FileUtils.mkdir_p(File.join(dir, "projects/scratch"))

      File.write(File.join(dir, "routes.yml"), <<~YAML)
        openai:
          provider: openai
          inference_provider: openai
          auth_mode: api_key
          tags: [openai, usa-no-train, unrestricted]
          allowed_harnesses: [pi, codex]
          inference_policies: [usa-no-train, unrestricted]
      YAML

      File.write(File.join(dir, "shared/inference-usa.yml"), <<~YAML)
        routes: [openai]
        default:
          model: gpt-6.3-astra
          thinking: medium
        models: ["*"]
        policy: usa-no-train
      YAML

      File.write(File.join(dir, "templates/github.yml"), <<~YAML)
        name: github
        scope: reusable
        harnesses: [pi, codex]
        grants:
          inference:
            routes: [openai]
            default:
              model: gpt-6.3-astra
            models: ["*"]
            policy: unrestricted
          sandbox:
            granted:
              network: public
              cpu: 1
              memory: 2GiB
      YAML

      File.write(File.join(dir, "repo_rules.yml"), <<~YAML)
        default_template: github
        rules:
          - owner: "*"
            visibility: public
            compartment: oss
            inference_policy: unrestricted
            default_template: github
      YAML

      File.write(File.join(dir, "projects/scratch/project.yml"), <<~YAML)
        title: Scratch
        compartment: personal
        inference_policy: unrestricted
        default_template: github
        pinned: true
      YAML

      File.write(File.join(dir, "projects/cookpad/project.yml"), <<~YAML)
        name: cookpad/global-web
        title: Cookpad
        compartment: cookpad
        pinned: true
        git_author: Nate Berkopec <nate@example.com>
        repositories:
          - url: https://github.com/cookpad/global-web.git
            path: /work/global-web
        template:
          harnesses: [pi, codex]
          grants:
            inference:
              "$include": "../../shared/inference-usa.yml"
            sandbox:
              granted:
                network: public
                cpu: 2
                memory: 4GiB
            catalog:
              granted:
                - propose_catalog_change
                - propose_new_project
      YAML

      File.write(File.join(dir, "projects/cookpad/setup"), "#!/usr/bin/env bash\necho setup cookpad\n")
      File.write(File.join(dir, "projects/cookpad/AGENTS.md"), "# Cookpad rules\nAlways run bundle exec rspec.\n")
      File.write(File.join(dir, "projects/cookpad/skills/cookpad-debug/SKILL.md"), "---\nname: cookpad-debug\n---\nDebug instructions.\n")
      File.write(File.join(dir, "projects/cookpad/files/extensions/cookpad.mjs"), "export default function cookpadExt() {}\n")

      File.write(File.join(dir, "projects/cookpad/templates/cookpad-readonly.yml"), <<~YAML)
        name: cookpad-readonly
        harnesses: [pi]
        grants:
          inference:
            "$include": "../../../shared/inference-usa.yml"
          sandbox:
            granted:
              network: none
      YAML

      catalog = TemplateCatalog.load(dir, revision: "local")

      assert_equal %w[cookpad/global-web scratch], catalog.projects.keys.sort
      assert_equal "cookpad", catalog.project_slugs["cookpad/global-web"]
      assert_equal({path: "projects/cookpad/project.yml", inline: true}, catalog.template_sources["cookpad"])
      assert_equal({path: "projects/cookpad/templates/cookpad-readonly.yml", inline: false}, catalog.template_sources["cookpad-readonly"])

      resolved = catalog.resolve_project(project: "cookpad/global-web")
      assert_equal "cookpad", resolved.compartment
      assert_equal "usa-no-train", resolved.inference_policy
      assert_equal "cookpad", resolved.template.name
      assert_equal "project-pinned", resolved.template.scope
      assert_includes resolved.setup_script, "echo setup cookpad"

      ro = catalog.resolve_project(project: "cookpad/global-web", template: "cookpad-readonly")
      assert_equal "cookpad-readonly", ro.template.name
      assert_raises(TemplateCatalog::TemplateNotAllowed) do
        catalog.resolve_project(project: "scratch", template: "cookpad-readonly")
      end

      oss = catalog.resolve_project(repository: "rails/rails", visibility: "public")
      assert_equal "oss", oss.compartment
      assert_equal "github", oss.template.name

      settings = BrokerSettings.new(@env.merge(
        "BROKER_CATALOG_PATH" => dir,
        "BROKER_CATALOG_REVISION" => "local"
      ))
      ctx = HarnessContextResolver.resolve(
        settings: settings,
        template: resolved.template,
        compartment: "cookpad",
        repository: "cookpad/global-web"
      )
      assert_includes ctx.dig(:files, "AGENTS.md"), "Always run bundle exec rspec."
      assert_includes ctx.dig(:files, "skills/cookpad-debug/SKILL.md"), "Debug instructions."
      assert_includes ctx.dig(:files, "extensions/cookpad.mjs"), "cookpadExt"

      p1 = CatalogProposalService.propose!(
        session_id: "sess_folder_1",
        compartment: "cookpad",
        project: "cookpad/global-web",
        template: "cookpad",
        target_kind: "template",
        changes: {"sandbox" => {"cpu" => 4}},
        reason: "Need more CPU",
        settings: settings
      )
      assert_equal "projects/cookpad/project.yml", p1.target_path
      CatalogProposalService.approve!(proposal_id: p1.proposal_id, settings: settings)
      assert_equal 4, settings.catalog.templates["cookpad"].sandbox_cpus

      p2 = CatalogProposalService.propose!(
        session_id: "sess_folder_2",
        compartment: "cookpad",
        project: "cookpad/global-web",
        template: "cookpad",
        target_kind: "new_project",
        changes: {
          "name" => "acme/app",
          "compartment" => "acme",
          "default_template" => "github",
          "repositories" => ["https://github.com/acme/app.git"]
        },
        reason: "Onboard acme/app",
        settings: settings
      )
      assert_equal "projects/acme-app/project.yml", p2.target_path
      CatalogProposalService.approve!(proposal_id: p2.proposal_id, settings: settings)
      assert File.file?(File.join(dir, "projects/acme-app/project.yml"))
      assert settings.catalog.projects.key?("acme/app")
    end
  end
end
