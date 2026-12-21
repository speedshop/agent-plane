variable "CACHE_TO_MODE" {
  default = ""
}

group "default" {
  targets = [
    "provisioner",
    "broker",
    "dispatcher",
    "model-gateway",
    "mcp-gateway",
  ]
}

target "provisioner" {
  context    = "."
  dockerfile = "apps/provisioner/Dockerfile"
  tags       = ["ap-blackbox-provisioner:ci"]
  cache-from = ["type=gha,scope=blackbox-provisioner"]
  cache-to   = CACHE_TO_MODE != "" ? ["type=gha,mode=${CACHE_TO_MODE},scope=blackbox-provisioner"] : []
}

target "broker" {
  context    = "."
  dockerfile = "apps/broker/Dockerfile"
  tags       = ["ap-blackbox-broker:ci"]
  cache-from = ["type=gha,scope=blackbox-broker"]
  cache-to   = CACHE_TO_MODE != "" ? ["type=gha,mode=${CACHE_TO_MODE},scope=blackbox-broker"] : []
}

target "dispatcher" {
  context    = "."
  dockerfile = "apps/dispatcher/Dockerfile"
  tags       = ["ap-blackbox-dispatcher:ci"]
  cache-from = ["type=gha,scope=blackbox-dispatcher"]
  cache-to   = CACHE_TO_MODE != "" ? ["type=gha,mode=${CACHE_TO_MODE},scope=blackbox-dispatcher"] : []
}

target "model-gateway" {
  context    = "gateways"
  dockerfile = "model/Dockerfile"
  tags       = ["ap-blackbox-model-gateway:ci"]
  cache-from = ["type=gha,scope=blackbox-model-gateway"]
  cache-to   = CACHE_TO_MODE != "" ? ["type=gha,mode=${CACHE_TO_MODE},scope=blackbox-model-gateway"] : []
}

target "mcp-gateway" {
  context    = "gateways"
  dockerfile = "mcp/Dockerfile"
  tags       = ["ap-blackbox-mcp-gateway:ci"]
  cache-from = ["type=gha,scope=blackbox-mcp-gateway"]
  cache-to   = CACHE_TO_MODE != "" ? ["type=gha,mode=${CACHE_TO_MODE},scope=blackbox-mcp-gateway"] : []
}
