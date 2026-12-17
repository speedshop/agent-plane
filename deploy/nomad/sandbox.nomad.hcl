variable "runtime_bin" {
  type        = string
  default     = "/usr/local/bin/ap-runtime"
  description = "Path to the ap-runtime binary installed on the compute host"
}

job "sandbox" {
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
    meta_optional = ["repository", "template", "policy_revision", "cpus", "memory_mib"]
  }

  group "sandbox" {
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
          "sandbox",
          "run",
          "--placement", "${NOMAD_META_placement}"
        ]
      }

      env {
        AP_PLACEMENT_ID = "${NOMAD_META_placement}"
      }

      template {
        destination = "secrets/sandbox-services.env"
        env         = true
        data        = <<-EOF
{{- range nomadService "egress-gateway" }}
AP_EGRESS_GATEWAY_URL=http://{{ .Address }}:{{ .Port }}
{{- end }}
{{- range nomadService "preview-gateway" }}
AP_PREVIEW_GATEWAY_URL=http://{{ .Address }}:{{ .Port }}
{{- end }}
EOF
      }

      resources {
        cpu        = 100
        memory     = 256
        memory_max = 512
      }
    }
  }
}
