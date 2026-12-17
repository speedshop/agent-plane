variable "image" {
  type        = string
  default     = "ghcr.io/example/agent-plane-t3/t3-server:latest"
  description = "T3 Code server image with agent-plane-t3 ACP bridge (pin to @sha256 digest in production)"
}

job "t3-server" {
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

  group "t3" {
    count = 1

    network {
      port "http" {
        static = 3773
        to     = 3773
      }
    }

    volume "t3_state" {
      type      = "host"
      source    = "t3-server-state"
      read_only = false
    }

    service {
      name     = "t3-server"
      port     = "http"
      provider = "nomad"
      tags     = ["ui", "t3-server", "agent-plane-t3"]

      check {
        name     = "t3-server-health"
        type     = "http"
        path     = "/health"
        interval = "15s"
        timeout  = "5s"
      }
    }

    task "t3-server" {
      driver = "docker"

      volume_mount {
        volume      = "t3_state"
        destination = "/var/lib/t3code"
        read_only   = false
      }

      template {
        destination = "local/policy.json"
        change_mode = "restart"
        perms       = "0444"
        data        = <<-EOF
{
  "schemaVersion": 1,
  "organization": "Agent Plane",
  "limits": {
    "clients": ["local-browser", "remote"],
    "connect": false,
    "telemetry": false,
    "previewTunnel": false,
    "worktreeLayoutCommands": false,
    "updates": {
      "mode": "off",
      "allowNightly": false
    }
  }
}
EOF
      }

      template {
        destination = "secrets/ap.env"
        env         = true
        change_mode = "restart"
        data        = <<-EOF
{{- range nomadService "dispatcher" }}
AP_DISPATCHER_URL=http://{{ .Address }}:{{ .Port }}
{{- end }}
{{- with nomadVar "nomad/jobs/t3-server" }}
AP_OPERATOR_TOKEN={{ .operator_token }}
{{- end }}
EOF
      }

      env {
        T3CODE_HOST           = "0.0.0.0"
        T3CODE_PORT           = "3773"
        T3CODE_HOME           = "/var/lib/t3code"
        HOME                  = "/var/lib/t3code"
        T3CODE_MANAGED_POLICY = "/local/policy.json"
        AP_DEFAULT_PROJECT    = "scratch"
        AP_DEFAULT_TEMPLATE   = "scratch"
      }

      config {
        image        = var.image
        hostname     = "agent-plane"
        ports        = ["http"]
        security_opt = ["seccomp=unconfined"]
        args = [
          "serve",
          "--host", "0.0.0.0",
          "--port", "3773",
          "--base-dir", "/var/lib/t3code",
          "--no-browser"
        ]
      }

      resources {
        cpu    = 1000
        memory = 2048
      }
    }
  }
}
