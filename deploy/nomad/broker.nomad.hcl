variable "image" {
  type        = string
  default     = "ghcr.io/example/agent-plane/broker:latest"
  description = "Broker container image (pin to @sha256 digest in production)"
}

variable "nomad_addr" {
  type        = string
  default     = "https://nomad.internal:4646"
  description = "Nomad server HTTPS API endpoint over Tailscale IPv4"
}

variable "policy_revision" {
  type        = string
  default     = "HEAD"
  description = "Initial reviewed git revision in agent-plane-catalog"
}

job "broker" {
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

  group "broker" {
    count = 1

    volume "broker_data" {
      type      = "host"
      source    = "broker-data"
      read_only = false
    }

    volume "agent_plane_catalog" {
      type      = "host"
      source    = "agent-plane-catalog"
      read_only = true
    }

    network {
      port "http" {
        static = 4060
        to     = 4060
      }
    }

    service {
      name     = "broker"
      port     = "http"
      provider = "nomad"
      tags     = ["control-plane", "access-broker"]

      check {
        name     = "broker-health"
        type     = "http"
        path     = "/health"
        interval = "10s"
        timeout  = "3s"
      }
    }

    task "db-migrate" {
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
        volume      = "broker_data"
        destination = "/var/lib/broker"
        read_only   = false
      }

      template {
        destination = "secrets/db-migrate.env"
        env         = true
        data        = <<-EOF
RAILS_ENV=production
BROKER_DB_PATH=/var/lib/broker/production.sqlite3
{{- with nomadVar "nomad/jobs/broker" }}
SECRET_KEY_BASE={{ .secret_key_base }}
{{- end }}
EOF
      }

      resources {
        cpu    = 250
        memory = 256
      }
    }

    task "broker" {
      driver = "docker"

      config {
        image   = var.image
        command = "bundle"
        args    = ["exec", "puma", "-C", "config/puma.rb"]
        ports   = ["http"]
      }

      volume_mount {
        volume      = "broker_data"
        destination = "/var/lib/broker"
        read_only   = false
      }

      volume_mount {
        volume      = "agent_plane_catalog"
        destination = "/etc/agent-plane-catalog"
        read_only   = true
      }

      env {
        RAILS_ENV                       = "production"
        PORT                            = "4060"
        BROKER_BIND                     = "0.0.0.0"
        BROKER_DB_PATH                  = "/var/lib/broker/production.sqlite3"
        BROKER_ID                       = "agent-plane-broker"
        BROKER_CATALOG_PATH             = "/etc/agent-plane-catalog"
        BROKER_POLICY_REVISION          = var.policy_revision
        BROKER_PROJECT                  = "scratch"
        BROKER_COMPARTMENT              = "personal"
        BROKER_REPOSITORY               = "example/app"
        BROKER_RUNTIME_ID               = "agent-plane-runtime"
        BROKER_MAX_CPUS                 = "4"
        BROKER_MAX_MEMORY_MIB           = "4096"
        BROKER_MAX_LEASE_SECONDS        = "3600"
        BROKER_SESSION_REQUEST_LIMIT    = "10000"
        BROKER_OPERATOR_PUBLIC_KEY_FILE = "/secrets/operator-public.pem"
        BROKER_LEASE_PRIVATE_KEY_FILE   = "/secrets/lease-private.pem"
        BROKER_HOST_KEY_FILE            = "/secrets/host.key"
        BROKER_NOMAD_FILE               = "/local/nomad-dispatch.json"
      }

      template {
        destination = "secrets/broker.env"
        env         = true
        change_mode = "restart"
        data        = <<-EOF
{{- range nomadService "provisioner" }}
BROKER_PROVISIONER_URL=http://{{ .Address }}:{{ .Port }}
{{- end }}
{{- with nomadVar "nomad/jobs/broker" }}
SECRET_KEY_BASE={{ .secret_key_base }}
BROKER_DISPATCHER_TOKEN={{ .dispatcher_token }}
BROKER_PROVISIONER_TOKEN={{ .provisioner_token }}
BROKER_GATEWAY_TOKEN={{ .gateway_token }}
BROKER_PREVIEW_TOKEN={{ .preview_token }}
BROKER_EGRESS_TOKEN={{ .egress_token }}
{{- end }}
EOF
      }

      template {
        destination = "secrets/operator-public.pem"
        perms       = "0444"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/broker" }}{{ .operator_public_key_pem }}{{- end }}
EOF
      }

      template {
        destination = "secrets/lease-private.pem"
        uid         = 1000
        gid         = 1000
        perms       = "0400"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/broker" }}{{ .lease_private_key_pem }}{{- end }}
EOF
      }

      template {
        destination = "secrets/host.key"
        uid         = 1000
        gid         = 1000
        perms       = "0400"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/broker" }}{{ .host_key_hex }}{{- end }}
EOF
      }

      template {
        destination = "secrets/nomad-ca.pem"
        perms       = "0444"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/broker" }}{{ .nomad_ca_pem }}{{- end }}
EOF
      }

      template {
        destination = "secrets/nomad-client.pem"
        perms       = "0444"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/broker" }}{{ .nomad_client_cert_pem }}{{- end }}
EOF
      }

      template {
        destination = "secrets/nomad-client-key.pem"
        uid         = 1000
        gid         = 1000
        perms       = "0400"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/broker" }}{{ .nomad_client_key_pem }}{{- end }}
EOF
      }

      template {
        destination = "secrets/nomad-token"
        uid         = 1000
        gid         = 1000
        perms       = "0400"
        change_mode = "restart"
        data        = <<-EOF
{{- with nomadVar "nomad/jobs/broker" }}{{ .nomad_dispatch_token }}{{- end }}
EOF
      }

      template {
        destination = "local/nomad-dispatch.json"
        perms       = "0444"
        change_mode = "restart"
        data        = <<-EOF
{
  "address": "${var.nomad_addr}",
  "namespace": "sandboxes",
  "sandbox_job": "sandbox",
  "harness_job": "harness",
  "ca_file": "/secrets/nomad-ca.pem",
  "cert_file": "/secrets/nomad-client.pem",
  "key_file": "/secrets/nomad-client-key.pem",
  "token_file": "/secrets/nomad-token"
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
