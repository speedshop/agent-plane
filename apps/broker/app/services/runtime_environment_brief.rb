class RuntimeEnvironmentBrief
  FILE_PATH = "runtime-env.md".freeze

  def self.render(
    sandbox:,
    cpus: nil,
    memory_mib: nil,
    previews: false,
    html_tools: false,
    stand_ins: false,
    egress_restricted: false,
    propose_catalog_change: false
  )
    lines = [
      "<runtime_environment>",
      "Hosted Agent Plane session (not the user's laptop)."
    ]

    if sandbox
      bounds = if cpus && memory_mib
        "#{cpus} CPU, #{memory_mib} MiB RAM, no Docker"
      else
        "no Docker"
      end
      lines << "- Sandbox: Commands and files run in an isolated remote Linux sandbox at `/workspace/repo` (#{bounds}). Use the sandbox tools; the user cannot open `/workspace/...` paths or `http://localhost:<port>` directly."
      if previews
        lines << "- Previews: Never give the user a `localhost` URL; start the server and tell them to run `/preview <PORT>` (T3) or `ap preview start <PORT>` (CLI)."
      end
      if html_tools
        lines << "- HTML: Render self-contained HTML demos or reports with `html_render` or `html_preview`."
      end
      if stand_ins && egress_restricted
        lines << "- Credentials & egress: `ap_si_...` tokens (`GH_TOKEN`, `git remote -v`, etc.) and `127.0.0.1` proxy URLs are worthless, lease-scoped stand-ins swapped for real credentials outside the sandbox by the egress gateway—not real secrets. Outbound network access is allowlisted by grant policy; a proxy `403` is a policy block, not a broken local network."
      elsif stand_ins
        lines << "- Credentials & egress: `ap_si_...` tokens (`GH_TOKEN`, `git remote -v`, etc.) and `127.0.0.1` proxy URLs are worthless, lease-scoped stand-ins swapped for real credentials outside the sandbox by the egress gateway—not real secrets."
      elsif egress_restricted
        lines << "- Egress: Outbound network access is allowlisted by grant policy; a proxy `403` is a policy block, not a broken local network."
      end
    else
      lines << "- Sandbox: Disabled. This session has no shell or filesystem tools."
    end

    if propose_catalog_change
      lines << "- Toolchain gaps: Surface repeatable missing-toolchain gaps or propose a fix via `propose_catalog_change` instead of silently hacking around them each session."
    end

    lines << "</runtime_environment>"
    lines.join("\n")
  end
end
