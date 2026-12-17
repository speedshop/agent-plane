variable "image" {
  type        = string
  default     = "docker.io/maximhq/bifrost:v2.9.0"
  description = "Pinned Maxim Bifrost container image"
}

job "mcp-gateway" {
  region      = "global"
  datacenters = ["dc1"]
  namespace   = "services"
  node_pool   = "default"
  type        = "service"

  constraint {
    attribute = "${meta.ap_role}"
    value     = "control-plane"
  }

  update {
    max_parallel      = 1
    health_check      = "checks"
    min_healthy_time  = "30s"
    healthy_deadline  = "5m"
    progress_deadline = "10m"
    auto_revert       = true
  }

  group "mcp-gateway" {
    count = 1

    network {
      port "http" {
        static = 8082
        to     = 8082
      }
    }

    service {
      name     = "mcp-gateway"
      port     = "http"
      provider = "nomad"
      tags     = ["gateway", "mcp-gateway"]

      check {
        name     = "mcp-gateway-health"
        type     = "http"
        path     = "/health"
        interval = "10s"
        timeout  = "3s"
      }
    }

    task "mcp-gateway" {
      driver = "docker"

      config {
        image = var.image
        ports = ["http"]

        mount {
          type     = "bind"
          source   = "local/config.json"
          target   = "/app/data/config.json"
          readonly = true
        }
      }

      env {
        APP_HOST  = "0.0.0.0"
        APP_PORT  = "8082"
        LOG_LEVEL = "info"
        LOG_STYLE = "json"
      }

      template {
        destination = "secrets/mcp-gateway.env"
        env         = true
        change_mode = "restart"
        data        = <<-EOF
{{- if nomadVarExists "nomad/jobs/mcp-gateway" }}
{{- with nomadVar "nomad/jobs/mcp-gateway" }}
{{- if .discovery_token }}
BIFROST_DISCOVERY_TOKEN={{ .discovery_token }}
{{- end }}
{{- if .admin_password }}
BIFROST_ADMIN_USERNAME={{ .admin_username }}
BIFROST_ADMIN_PASSWORD={{ .admin_password }}
{{- end }}
{{- end }}
{{- end }}
EOF
      }

      template {
        destination = "local/config.json"
        change_mode = "restart"
        data        = <<-EOF
{
  "source_of_truth": "config.json",
  "client": {
    "allow_direct_keys": true,
    "enable_logging": true,
    "disable_content_logging": true,
    "log_retention_days": 7
  },
  "mcp": {
    "client_configs": []
  }
}
EOF
      }

      resources {
        cpu    = 500
        memory = 512
      }
    }
  }
}
