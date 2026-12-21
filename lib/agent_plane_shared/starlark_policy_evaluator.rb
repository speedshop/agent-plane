require_relative "ap_catalog_client"

class StarlarkPolicyEvaluator
  def self.check_template(rules:, template:, routes: {})
    resp = ApCatalogClient.call(
      "check_template",
      {
        "rules" => rules,
        "template" => template,
        "routes" => routes
      }
    )
    return resp["result"] if resp["ok"]

    {"ok" => false, "violations" => [{"rule" => "evaluator", "template" => template["name"], "message" => resp.dig("error", "message").to_s}]}
  end

  def self.filter_models(rules:, models:, context: {}, routes: {})
    resp = ApCatalogClient.call(
      "filter_models",
      {
        "rules" => rules,
        "models" => models,
        "context" => context,
        "routes" => routes
      }
    )
    return resp["result"] if resp["ok"]

    {"ok" => false, "error" => resp.dig("error", "message").to_s}
  end

  def self.rank_surfaces(rules:, request: {}, surfaces: [])
    resp = ApCatalogClient.call(
      "rank_surfaces",
      {
        "rules" => rules,
        "request" => request,
        "surfaces" => surfaces
      }
    )
    return resp["result"] if resp["ok"]

    {"ok" => false, "error" => resp.dig("error", "message").to_s}
  end
end
