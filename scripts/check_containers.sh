#!/bin/sh
# Checks the running containers of docker-compose.yml: health, user, file system, privileges and limits.
# Usage: scripts/check_containers.sh [compose project]
set -eu
project="${1:-purple-team-platform}"
for service in app db; do
  id=$(docker ps -q --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.service=$service")
  [ -n "$id" ] || { echo "$service is not running"; exit 1; }
  show() { docker inspect -f "$1" "$id"; }
  [ "$(show '{{.State.Health.Status}}')" = healthy ] || { echo "$service is not healthy"; exit 1; }
  [ "$(show '{{.HostConfig.ReadonlyRootfs}}')" = true ] || { echo "$service can write to its image"; exit 1; }
  [ "$(show '{{.HostConfig.Memory}}')" -gt 0 ] || { echo "$service has no memory limit"; exit 1; }
  [ "$(show '{{.HostConfig.PidsLimit}}')" -gt 0 ] || { echo "$service has no process limit"; exit 1; }
  show '{{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}}' | grep -q 'ALL.*no-new-privileges' || { echo "$service has privileges"; exit 1; }
  if show '{{range .NetworkSettings.Ports}}{{range .}}{{.HostIp}} {{end}}{{end}}' | tr ' ' '\n' | grep -vE '^(127\.0\.0\.1)?$'; then
    echo "$service is reachable from other machines"; exit 1
  fi
  user=$(docker exec "$id" sh -c 'cat /proc/1/status' | awk '/^Uid:/ {print $2}')
  [ "$user" != 0 ] || { echo "$service runs as root"; exit 1; }
  echo "$service: healthy, user $user, read-only, no capabilities to gain, limited, local"
done
