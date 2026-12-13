# Every published image. Driven by release.sh, which sets the variables.

variable "PREFIX" { default = "ghcr.io/theairblow/frostbite" }
variable "VERSION" { default = "dev" }
variable "REVISION" { default = "" }
variable "SOURCE" { default = "" }
variable "TAGS" { default = "dev" }
# empty builds for the host only
variable "PLATFORMS" { default = "" }

group "default" {
  targets = ["image"]
}

target "image" {
  name = img.name
  matrix = {
    img = [
      { name = "panel", context = ".", dockerfile = "Dockerfile", target = "" },
      { name = "web", context = "frontend", dockerfile = "Dockerfile", target = "" },
      { name = "agent-xray", context = ".", dockerfile = "Dockerfile.agent", target = "xray" },
      { name = "agent-singbox", context = ".", dockerfile = "Dockerfile.agent", target = "singbox" },
      { name = "agent-edge", context = ".", dockerfile = "Dockerfile.agent", target = "edge" },
      { name = "agent-mtproto", context = ".", dockerfile = "Dockerfile.agent", target = "mtproto" },
      { name = "agent-turnable", context = ".", dockerfile = "Dockerfile.agent", target = "turnable" },
      { name = "agent-naive", context = ".", dockerfile = "Dockerfile.agent", target = "naive" },
      { name = "agent-trojan", context = ".", dockerfile = "Dockerfile.agent", target = "trojan" },
      { name = "agent-wireguard", context = ".", dockerfile = "Dockerfile.agent", target = "wireguard" },
    ]
  }
  context    = img.context
  dockerfile = img.dockerfile
  target     = img.target
  platforms  = PLATFORMS == "" ? [] : split(",", PLATFORMS)
  args = {
    VERSION = VERSION
  }
  tags = [for tag in split(",", TAGS) : "${PREFIX}-${img.name}:${tag}"]
  labels = {
    "org.opencontainers.image.source"   = SOURCE
    "org.opencontainers.image.revision" = REVISION
    "org.opencontainers.image.version"  = VERSION
    "org.opencontainers.image.licenses" = "GPL-2.0-only"
  }
}
