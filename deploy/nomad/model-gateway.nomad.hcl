variable "image" {
  type        = string
  default     = "ghcr.io/example/agent-plane/ap-gateway:latest"
  description = "Unified Agent Plane gateway container image (pin to @sha256 digest in production)"
}

job "model-gateway" {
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

  group "model-gateway" {
    count = 1

    network {
      port "http" {
        static = 8080
        to     = 8080
      }
    }

    service {
      name     = "model-gateway"
      port     = "http"
      provider = "nomad"
      tags     = ["gateway", "model-gateway"]

      check {
        name     = "model-gateway-health"
        type     = "http"
        path     = "/health"
        interval = "10s"
        timeout  = "3s"
      }
    }

    task "model-gateway" {
      driver = "docker"

      config {
        image = var.image
        args  = ["model"]
        ports = ["http"]

        mount {
          type     = "bind"
          source   = "secrets/gateway.token"
          target   = "/config/gateway.token"
          readonly = true
        }
      }

      template {
        destination = "secrets/gateway.token"
        uid         = 1000
        gid         = 0
        perms       = "0400"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/model-gateway" }}{{ .gateway_token }}{{- end }}
EOF
      }

      template {
        destination = "secrets/model-gateway.env"
        env         = true
        change_mode = "restart"
        data        = <<-EOF
{{- range nomadService "broker" }}
GATEWAY_BROKER_URL=http://{{ .Address }}:{{ .Port }}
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
