variable "image" {
  type        = string
  default     = "ghcr.io/example/agent-plane/ap-gateway:latest"
  description = "Unified Agent Plane gateway container image (pin to @sha256 digest in production)"
}

variable "preview_origin" {
  type        = string
  default     = "https://preview.example.com"
  description = "Public Tailscale origin for authenticated preview browser sessions"
}

variable "host_id" {
  type        = string
  default     = "agent-plane-preview"
  description = "Preview gateway host identifier"
}

job "preview-gateway" {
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

  group "preview-gateway" {
    count = 1

    network {
      port "http" {
        static = 8083
        to     = 8083
      }
    }

    service {
      name     = "preview-gateway"
      port     = "http"
      provider = "nomad"
      tags     = ["gateway", "preview-gateway"]

      check {
        name     = "preview-gateway-health"
        type     = "http"
        path     = "/health"
        interval = "10s"
        timeout  = "3s"
      }
    }

    task "preview-gateway" {
      driver = "docker"

      config {
        image = var.image
        args  = ["preview", "-config", "/config", "-sockets", "/tmp"]
        ports = ["http"]

        mount {
          type     = "bind"
          source   = "secrets/preview-config"
          target   = "/config"
          readonly = true
        }
      }

      template {
        destination = "secrets/preview-config/settings.json"
        uid         = 1000
        gid         = 1000
        perms       = "0400"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/preview-gateway" }}
{
  "origin": "${var.preview_origin}",
  "host_id": "${var.host_id}",
  "token": "{{ .preview_token }}"
}
{{- end }}
EOF
      }

      template {
        destination = "secrets/preview-config/server.pem"
        perms       = "0444"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/preview-gateway" }}{{ .server_cert_pem }}{{- end }}
EOF
      }

      template {
        destination = "secrets/preview-config/server.key"
        uid         = 1000
        gid         = 1000
        perms       = "0400"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/preview-gateway" }}{{ .server_key_pem }}{{- end }}
EOF
      }

      template {
        destination = "secrets/preview-config/client.pem"
        perms       = "0444"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/preview-gateway" }}{{ .runtime_client_cert_pem }}{{- end }}
EOF
      }

      template {
        destination = "secrets/preview-config/broker.pem"
        perms       = "0444"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/preview-gateway" }}{{ .broker_public_key_pem }}{{- end }}
EOF
      }

      template {
        destination = "secrets/preview-config/operator.pem"
        perms       = "0444"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/preview-gateway" }}{{ .operator_public_key_pem }}{{- end }}
EOF
      }

      resources {
        cpu    = 250
        memory = 256
      }
    }
  }
}
