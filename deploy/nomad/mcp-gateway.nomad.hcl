variable "image" {
  type        = string
  default     = "ghcr.io/example/agent-plane/ap-gateway:latest"
  description = "Unified Agent Plane gateway container image (pin to @sha256 digest in production)"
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
        args  = ["mcp"]
        ports = ["http"]
      }

      env {
        MCP_LISTEN_ADDR = "0.0.0.0:8082"
      }

      template {
        destination = "secrets/mcp-gateway.env"
        env         = true
        change_mode = "restart"
        data        = <<-EOF
{{- range nomadService "broker" }}
MCP_BROKER_URL=http://{{ .Address }}:{{ .Port }}
{{- end }}
{{- with nomadVar "nomad/jobs/mcp-gateway" }}
MCP_BROKER_TOKEN={{ .broker_token }}
{{- end }}
EOF
      }

      resources {
        cpu    = 500
        memory = 512
      }
    }
  }
}
