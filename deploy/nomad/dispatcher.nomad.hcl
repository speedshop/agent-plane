variable "image" {
  type        = string
  default     = "ghcr.io/example/agent-plane/dispatcher:latest"
  description = "Dispatcher container image (pin to @sha256 digest in production)"
}

variable "policy_revision" {
  type        = string
  default     = "HEAD"
  description = "Initial reviewed git revision in agent-plane-catalog"
}

job "dispatcher" {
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

  group "dispatcher" {
    count = 1

    network {
      port "http" {
        static = 4040
        to     = 4040
      }
    }

    volume "dispatcher_data" {
      type      = "host"
      source    = "dispatcher-data"
      read_only = false
    }

    volume "agent_plane_catalog" {
      type      = "host"
      source    = "agent-plane-catalog"
      read_only = true
    }

    service {
      name     = "dispatcher"
      port     = "http"
      provider = "nomad"
      tags     = ["control-plane", "dispatcher"]

      check {
        name     = "dispatcher-health"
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
        volume      = "dispatcher_data"
        destination = "/var/lib/dispatcher"
        read_only   = false
      }

      env {
        RAILS_ENV           = "production"
        DISPATCHER_DATA_DIR = "/var/lib/dispatcher"
      }

      template {
        destination = "secrets/db-prepare.env"
        env         = true
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/dispatcher" }}
SECRET_KEY_BASE={{ .secret_key_base }}
{{- end }}
EOF
      }

      resources {
        cpu    = 250
        memory = 256
      }
    }

    task "dispatcher" {
      driver = "docker"

      config {
        image   = var.image
        command = "bundle"
        args    = ["exec", "puma", "-b", "tcp://0.0.0.0:4040"]
        ports   = ["http"]
      }

      volume_mount {
        volume      = "dispatcher_data"
        destination = "/var/lib/dispatcher"
        read_only   = false
      }

      volume_mount {
        volume      = "agent_plane_catalog"
        destination = "/etc/agent-plane-catalog"
        read_only   = true
      }

      env {
        RAILS_ENV                           = "production"
        PORT                                = "4040"
        DISPATCHER_DATA_DIR                 = "/var/lib/dispatcher"
        DISPATCHER_CATALOG_PATH             = "/etc/agent-plane-catalog"
        DISPATCHER_BROKER_ID                = "agent-plane-broker"
        DISPATCHER_PROJECT                  = "scratch"
        DISPATCHER_COMPARTMENT              = "personal"
        DISPATCHER_REPOSITORY               = "example/app"
        DISPATCHER_POLICY_REVISION          = var.policy_revision
        DISPATCHER_OPERATOR_PUBLIC_KEY_FILE = "/secrets/operator-public.pem"
      }

      template {
        destination = "secrets/dispatcher.env"
        env         = true
        change_mode = "restart"
        data        = <<-EOF
{{- range nomadService "broker" }}
DISPATCHER_BROKER_URL=http://{{ .Address }}:{{ .Port }}
{{- end }}
{{- with nomadVar "nomad/jobs/dispatcher" }}
SECRET_KEY_BASE={{ .secret_key_base }}
DISPATCHER_OPERATOR_TOKEN={{ .operator_token }}
DISPATCHER_BROKER_TOKEN={{ .broker_token }}
{{- end }}
EOF
      }

      template {
        destination = "secrets/operator-public.pem"
        perms       = "0444"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/dispatcher" }}{{ .operator_public_key_pem }}{{- end }}
EOF
      }

      resources {
        cpu    = 500
        memory = 512
      }
    }
  }
}
