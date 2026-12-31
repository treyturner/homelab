terraform {
  required_providers {
    coder = {
      source  = "coder/coder"
      version = "2.20.0"
    }
    docker = {
      source  = "kreuzwerker/docker"
      version = "4.7.0"
    }
  }
}

provider "docker" {
  host = "unix:///workspace-api/docker.sock"
}

variable "workspace_image" {
  type = string
  validation {
    condition     = can(regex("^development-workspace:[a-f0-9]{40}$", var.workspace_image))
    error_message = "Use the local workspace image built by the playbook."
  }
}

data "coder_workspace" "me" {}
resource "coder_agent" "main" {
  os                      = "linux"
  arch                    = "amd64"
  startup_script_behavior = "blocking"
  startup_script          = "set -eu; mkdir -p /home/node/dev"
}

# Persistent while stopped. Export data before deleting a workspace.
resource "docker_volume" "home" {
  name = "development-${data.coder_workspace.me.id}-home"
}

resource "docker_network" "workspace" {
  name = "development-${data.coder_workspace.me.id}"
}

resource "docker_container" "workspace" {
  count      = data.coder_workspace.me.start_count
  name       = "development-${data.coder_workspace.me.id}"
  image      = var.workspace_image
  entrypoint = ["sh", "-c", coder_agent.main.init_script]
  env        = ["CODER_AGENT_TOKEN=${coder_agent.main.token}"]
  restart    = "unless-stopped"
  memory     = 3072
  user       = "node"
  networks_advanced {
    name = docker_network.workspace.name
  }
  volumes {
    container_path = "/home/node"
    volume_name    = docker_volume.home.name
  }
}
