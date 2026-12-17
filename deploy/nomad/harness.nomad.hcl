variable "runtime_bin" {
  type        = string
  default     = "/usr/local/bin/ap-runtime"
  description = "Path to the ap-runtime binary installed on the compute host"
}

job "harness" {
  region      = "global"
  datacenters = ["dc1"]
  namespace   = "sandboxes"
  node_pool   = "default"
  type        = "batch"

  constraint {
    attribute = "${meta.smolvm}"
    operator  = "="
    value     = "true"
  }

  parameterized {
    payload       = "optional"
    meta_required = ["placement"]
    meta_optional = ["harness", "session_id", "model_id", "policy_revision"]
  }

  group "harness" {
    count = 1

    restart {
      attempts = 0
      mode     = "fail"
    }

    reschedule {
      attempts  = 0
      unlimited = false
    }

    task "ap-runtime" {
      driver = "raw_exec"

      config {
        command = var.runtime_bin
        args = [
          "harness",
          "run",
          "--placement", "${NOMAD_META_placement}"
        ]
      }

      env {
        AP_PLACEMENT_ID = "${NOMAD_META_placement}"
      }

      template {
        destination = "secrets/harness-services.env"
        env         = true
        data        = <<-EOF
{{- range nomadService "model-gateway" }}
AP_MODEL_GATEWAY_URL=http://{{ .Address }}:{{ .Port }}
{{- end }}
{{- range nomadService "mcp-gateway" }}
AP_MCP_GATEWAY_URL=http://{{ .Address }}:{{ .Port }}
{{- end }}
{{- range nomadService "egress-gateway" }}
AP_EGRESS_GATEWAY_URL=http://{{ .Address }}:{{ .Port }}
{{- end }}
{{- range nomadService "dispatcher" }}
AP_DISPATCHER_URL=http://{{ .Address }}:{{ .Port }}
{{- end }}
EOF
      }

      resources {
        cpu        = 100
        memory     = 128
        memory_max = 1536
      }
    }
  }
}
