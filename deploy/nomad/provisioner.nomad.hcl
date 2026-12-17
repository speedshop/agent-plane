variable "image" {
  type        = string
  default     = "ghcr.io/example/agent-plane/provisioner:latest"
  description = "Provisioner container image (pin to @sha256 digest in production)"
}

variable "runtime_id" {
  type        = string
  default     = "agent-plane-runtime"
  description = "Runtime identifier matching Broker BROKER_RUNTIME_ID"
}

variable "runtime_socket" {
  type        = string
  default     = "/var/run/agent-plane/runtime.sock"
  description = "Path to runtime control socket"
}

job "provisioner" {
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

  group "provisioner" {
    count = 1

    network {
      port "http" {
        static = 4050
        to     = 4050
      }
    }

    volume "provisioner_data" {
      type      = "host"
      source    = "provisioner-data"
      read_only = false
    }

    service {
      name     = "provisioner"
      port     = "http"
      provider = "nomad"
      tags     = ["control-plane", "provisioner"]

      check {
        name     = "provisioner-health"
        type     = "http"
        path     = "/health"
        interval = "10s"
        timeout  = "3s"
      }
    }

    task "db-prepare" {
      driver = "docker"

      lifecycle {
        hook    = "prestart"
        sidecar = false
      }

      config {
        image   = var.image
        command = "bundle"
        args    = ["exec", "rails", "db:prepare"]
      }

      volume_mount {
        volume      = "provisioner_data"
        destination = "/var/lib/provisioner"
        read_only   = false
      }

      env {
        RAILS_ENV            = "production"
        PROVISIONER_DATA_DIR = "/var/lib/provisioner"
      }

      template {
        destination = "secrets/db-prepare.env"
        env         = true
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/provisioner" }}
SECRET_KEY_BASE={{ .secret_key_base }}
{{- end }}
EOF
      }

      resources {
        cpu    = 250
        memory = 256
      }
    }

    task "provisioner" {
      driver = "docker"

      config {
        image   = var.image
        command = "bundle"
        args    = ["exec", "puma", "-C", "config/puma.rb"]
        ports   = ["http"]
      }

      volume_mount {
        volume      = "provisioner_data"
        destination = "/var/lib/provisioner"
        read_only   = false
      }

      env {
        RAILS_ENV                         = "production"
        BIND_ADDRESS                      = "0.0.0.0"
        PORT                              = "4050"
        PROVISIONER_DATA_DIR              = "/var/lib/provisioner"
        PROVISIONER_SURFACE               = "nomad"
        PROVISIONER_RUNTIME_ID            = var.runtime_id
        PROVISIONER_RUNTIME_SOCKET        = var.runtime_socket
        PROVISIONER_LEASE_PUBLIC_KEY_FILE = "/secrets/lease-public.pem"
      }

      template {
        destination = "secrets/provisioner.env"
        env         = true
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/provisioner" }}
SECRET_KEY_BASE={{ .secret_key_base }}
PROVISIONER_BROKER_TOKEN={{ .broker_token }}
PROVISIONER_RUNTIME_TOKEN={{ .runtime_token }}
{{- end }}
EOF
      }

      template {
        destination = "secrets/lease-public.pem"
        perms       = "0444"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/provisioner" }}{{ .lease_public_key_pem }}{{- end }}
EOF
      }

      resources {
        cpu    = 500
        memory = 512
      }
    }
  }
}
