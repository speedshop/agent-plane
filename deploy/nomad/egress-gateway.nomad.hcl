variable "image" {
  type        = string
  default     = "ghcr.io/example/agent-plane/ap-gateway:latest"
  description = "Unified Agent Plane gateway container image (pin to @sha256 digest in production)"
}

variable "allowed_hosts" {
  type        = string
  default     = "api.github.com,github.com"
  description = "Comma-separated allowlist of upstream egress hosts"
}

job "egress-gateway" {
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

  group "egress-gateway" {
    count = 1

    network {
      port "http" {
        static = 8081
        to     = 8081
      }
    }

    service {
      name     = "egress-gateway"
      port     = "http"
      provider = "nomad"
      tags     = ["gateway", "egress-gateway"]

      check {
        name     = "egress-gateway-health"
        type     = "http"
        path     = "/health"
        interval = "10s"
        timeout  = "3s"
      }
    }

    task "egress-gateway" {
      driver = "docker"

      config {
        image = var.image
        args  = ["egress"]
        ports = ["http"]
      }

      env {
        EGRESS_LISTEN_ADDR   = "0.0.0.0:8081"
        EGRESS_ALLOWED_HOSTS = var.allowed_hosts
      }

      template {
        destination = "secrets/egress-gateway.env"
        env         = true
        change_mode = "restart"
        data        = <<-EOF
{{- range nomadService "broker" }}
EGRESS_BROKER_URL=http://{{ .Address }}:{{ .Port }}
{{- end }}
{{- with nomadVar "nomad/jobs/egress-gateway" }}
EGRESS_BROKER_TOKEN={{ .broker_token }}
{{- end }}
EOF
      }

      resources {
        cpu    = 250
        memory = 256
      }
    }
  }
}
