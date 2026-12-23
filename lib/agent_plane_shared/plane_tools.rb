# frozen_string_literal: true

require "json"

class PlaneTools
  MAX_TRANSCRIPT_LIMIT = 200
  DEFAULT_LIST_SESSIONS_LIMIT = 20
  MAX_LIST_SESSIONS_LIMIT = 100
  SANDBOX = JSON.parse(File.read(File.join(__dir__, "sandbox_tools.json"))).freeze
  TOOL_NAME = "propose_catalog_change".freeze
  READ_TOOL_NAME = "get_catalog_config".freeze
  NEW_PROJECT_TOOL_NAME = "propose_new_project".freeze
  COVERAGE_TOOL_NAME = "check_connection_coverage".freeze

  def self.catalog
    [
      {
        "name" => READ_TOOL_NAME,
        "description" => "Read the current catalog configuration for this session's own project (its projects.yml entry including setup/resume) and its own template file (templates/<template>.yml). Call this before propose_catalog_change so you can inspect the exact current setup script and template YAML.",
        "inputSchema" => {
          "type" => "object",
          "properties" => {}
        }
      },
      {
        "name" => TOOL_NAME,
        "description" => "Submit a structured catalog change proposal scoped strictly to the session's own template (any field in templates/<template>.yml except name) or project setup/resume/git_author in projects.yml for operator approval.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[target_kind changes reason],
          "properties" => {
            "target_kind" => {
              "type" => "string",
              "enum" => %w[project template],
              "description" => "'template' to patch templates/<template>.yml, or 'project' to update setup/resume/git_author in projects.yml."
            },
            "changes" => {
              "type" => "object",
              "description" => "For 'template': top-level YAML fields to merge into templates/<template>.yml (e.g. description, skills, harnesses, grants) or shorthand 'sandbox' for grants.sandbox.granted. Null values delete keys. For 'project': 'setup', 'resume', and/or 'git_author'."
            },
            "reason" => {"type" => "string", "description" => "Short human-readable explanation of why this change is needed."}
          }
        }
      },
      {
        "name" => NEW_PROJECT_TOOL_NAME,
        "description" => "Propose declaring a new project in projects.yml for operator approval. Returns the proposal diff and approval_url when configured.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[project reason],
          "properties" => {
            "project" => {
              "type" => "object",
              "required" => %w[name compartment default_template],
              "properties" => {
                "name" => {"type" => "string", "description" => "Project slug or owner/repo (e.g. puma/puma)."},
                "title" => {"type" => "string", "description" => "Human-friendly display title (e.g. Puma)."},
                "compartment" => {"type" => "string", "description" => "Target compartment name (e.g. personal, speedshop)."},
                "inference_policy" => {"type" => "string", "description" => "Inference policy (e.g. unrestricted, usa-no-train)."},
                "repositories" => {
                  "type" => "array",
                  "description" => "List of repository objects ({url, path}) to check out in the sandbox."
                },
                "default_template" => {"type" => "string", "description" => "Existing template name to use by default."},
                "git_author" => {"type" => "string", "description" => "Git author identity (e.g. 'Jane Doe <jane@example.com>')."},
                "setup" => {"type" => "string", "description" => "Verified shell script to install dependencies and compile the repo for snapshots."},
                "resume" => {"type" => "string", "description" => "Optional shell script run on sandbox resume."},
                "pinned" => {"type" => "boolean", "description" => "Whether to pin this project in GUI clients such as T3 Code."}
              }
            },
            "reason" => {"type" => "string", "description" => "Short human-readable explanation of why this project is being added."}
          }
        }
      },
      {
        "name" => COVERAGE_TOOL_NAME,
        "description" => "Check whether an active GitHub connection in a compartment covers a specific owner/repo and permission set, without exposing secrets or enumerating other repositories.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[repository],
          "properties" => {
            "repository" => {"type" => "string", "description" => "GitHub repository in owner/repo format (e.g. puma/puma)."},
            "compartment" => {"type" => "string", "description" => "Compartment to check (defaults to the session's compartment)."},
            "service" => {"type" => "string", "enum" => %w[github], "description" => "Upstream service (defaults to github)."},
            "permissions" => {
              "type" => "object",
              "description" => "Required permissions map (defaults to {contents: 'write', pull_requests: 'write'})."
            }
          }
        }
      }
    ]
  end

  def self.dispatcher
    [
      {
        "name" => "list_projects",
        "description" => "List declared projects in this compartment.",
        "inputSchema" => {"type" => "object", "properties" => {}}
      },
      {
        "name" => "list_sessions",
        "description" => "List sessions in this compartment (newest first), optionally filtered by project, status, or state.",
        "inputSchema" => {
          "type" => "object",
          "properties" => {
            "project" => {"type" => "string"},
            "status" => {"type" => "string"},
            "state" => {"type" => "string"},
            "limit" => {"type" => "integer", "minimum" => 1, "maximum" => MAX_LIST_SESSIONS_LIMIT, "default" => DEFAULT_LIST_SESSIONS_LIMIT}
          }
        }
      },
      {
        "name" => "get_session",
        "description" => "Get metadata, sandboxes, latest invocation, and usage for a session in this compartment.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[session_id],
          "properties" => {"session_id" => {"type" => "string"}}
        }
      },
      {
        "name" => "read_transcript",
        "description" => "Read recent transcript entries for a session in this compartment.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[session_id],
          "properties" => {
            "session_id" => {"type" => "string"},
            "limit" => {"type" => "integer", "minimum" => 1, "maximum" => MAX_TRANSCRIPT_LIMIT}
          }
        }
      },
      {
        "name" => "share_transcript",
        "description" => "Publish this session's canonical transcript to a GitHub Gist and return a shareable viewer URL.",
        "inputSchema" => {
          "type" => "object",
          "properties" => {
            "session_id" => {"type" => "string", "description" => "Optional session ID (defaults to the current session)."},
            "public" => {"type" => "boolean", "default" => false, "description" => "Whether to create a public GitHub Gist (defaults to secret gist)."},
            "description" => {"type" => "string", "description" => "Optional GitHub Gist description."}
          }
        }
      },
      {
        "name" => "get_usage",
        "description" => "Get aggregated token and cost usage for a session, project, or this compartment.",
        "inputSchema" => {
          "type" => "object",
          "properties" => {
            "session_id" => {"type" => "string"},
            "project" => {"type" => "string"}
          }
        }
      },
      {
        "name" => "start_session",
        "description" => "Start a new isolated session in a project belonging to this compartment (inherits zero grants).",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[project prompt],
          "properties" => {
            "project" => {"type" => "string"},
            "prompt" => {"type" => "string"},
            "template" => {"type" => "string"},
            "harness" => {"type" => "string"},
            "model" => {"type" => "string"}
          }
        }
      },
      {
        "name" => "prompt_session",
        "description" => "Submit a new invocation to an existing session in this compartment.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[session_id prompt],
          "properties" => {
            "session_id" => {"type" => "string"},
            "prompt" => {"type" => "string"}
          }
        }
      },
      {
        "name" => "end_session",
        "description" => "End a session in this compartment.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[session_id],
          "properties" => {
            "session_id" => {"type" => "string"},
            "reason" => {"type" => "string"}
          }
        }
      },
      {
        "name" => "trigger_snapshot",
        "description" => "Queue a fresh snapshot build for a project in this compartment.",
        "inputSchema" => {
          "type" => "object",
          "required" => %w[project],
          "properties" => {"project" => {"type" => "string"}}
        }
      }
    ]
  end

  def initialize(grants)
    @grants = grants || {}
  end

  attr_reader :grants

  def propose_catalog_change_granted?
    return true if grants["propose_catalog_change"] == true

    catalog_granted = grants.dig("catalog", "granted")
    catalog_granted.is_a?(Array) && catalog_granted.include?("propose_catalog_change")
  end

  def propose_new_project_granted?
    catalog_granted = grants.dig("catalog", "granted")
    catalog_granted.is_a?(Array) && catalog_granted.include?("propose_new_project")
  end

  def check_connection_coverage_granted?
    catalog_granted = grants.dig("catalog", "granted")
    catalog_granted.is_a?(Array) && catalog_granted.include?("check_connection_coverage")
  end

  def catalog_mcp_tools
    tools = []
    tools << "propose_catalog_change" if propose_catalog_change_granted?
    tools << "propose_new_project" if propose_new_project_granted?
    tools << "check_connection_coverage" if check_connection_coverage_granted?
    return [] if tools.empty?

    ["get_catalog_config"] + tools
  end

  def dispatcher_mcp_tools
    granted = grants.dig("dispatcher", "granted")
    tools = granted.is_a?(Array) ? granted.grep(String).map(&:strip).reject(&:empty?) : []
    tools << "share_transcript" if grants["share_transcript"] == true
    tools.uniq
  end
end
