#!/usr/bin/env bash
# netops-update.sh — update the NetOps images on the box, but only to images CI built and signed.
#
#   host/netops-update.sh            update web, backend, mktxp and discovery if newer signed images exist
#   host/netops-update.sh --check    only verify and report; change nothing
#   host/netops-update.sh --rollback go back to the images that ran before the last update
#
# How it works:
#   1. Resolves each image tag (docker-compose.yml, or NETOPS_*_IMAGE in .env) to a digest on GHCR.
#   2. Verifies that digest with cosign: signed keylessly by this repo's images workflow, on master or a
#      v* tag (see docs/SUPPLY-CHAIN.md). Anything else stops the update before it touches the stack.
#   3. Tags the images that run now as local/netops-<service>:rollback, writes docker-compose.images.yml
#      pinning the verified digests, pulls and restarts only those services.
#   4. Waits for the backend health check and a steady web container; on failure it pins the rollback
#      tags and restarts again.
#
# docker-compose.images.yml must be part of the stack, so set COMPOSE_FILE in .env, e.g.
#   COMPOSE_FILE=docker-compose.yml:docker-compose.images.yml
# (add docker-compose.override.yml in the middle if you use one). The script checks this.
#
# Weekly, after CI's Monday rebuild: host/systemd/netops-update.{service,timer} (install steps in
# docs/SUPPLY-CHAIN.md). The log is in the journal: journalctl -u netops-update.
set -euo pipefail

COSIGN_IMAGE="ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d"
OIDC_ISSUER="https://token.actions.githubusercontent.com"
REPO="${NETOPS_REPO:-varmox/netops}"
IDENTITY="^https://github\.com/${REPO//./\\.}/\.github/workflows/images\.yml@refs/(heads/master|tags/v.*)\$"
SERVICES=(web backend mktxp discovery ansible)
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-180}"

DIR="${NETOPS_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$DIR"
PINS=docker-compose.images.yml

log() { printf '%s %s\n' "$(date '+%F %T')" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

mode=update
case "${1:-}" in
  "") ;;
  --check) mode=check ;;
  --rollback) mode=rollback ;;
  *) die "unknown option $1 (use --check or --rollback)" ;;
esac

exec 9>"$DIR/.netops-update.lock"
flock -n 9 || die "another update is running"

# The image each service would use without our pins (docker-compose.yml, with .env interpolated).
base_image() {
  docker compose -f docker-compose.yml config --format json 2>/dev/null |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["services"][sys.argv[1]]["image"])' "$1"
}

# Services of ours that are part of the stack: in the effective config, i.e. their compose profile is active
# (COMPOSE_PROFILES). A service whose profile was just enabled counts too, so it starts on a pinned image.
active_services() {
  local stack
  stack=" $(docker compose config --services 2>/dev/null | tr '\n' ' ') "
  for s in "${SERVICES[@]}"; do
    [[ "$stack" == *" $s "* ]] && echo "$s"
  done
  return 0
}

container_of() { docker compose ps -q "$1" 2>/dev/null | head -n1; }

write_pins() {   # write_pins <file> <service=image>...
  local out="$1"; shift
  {
    echo "# Written by host/netops-update.sh — verified image digests. Do not edit; rerun the script."
    echo "services:"
    for kv in "$@"; do
      printf '  %s:\n    image: %s\n' "${kv%%=*}" "${kv#*=}"
    done
  } > "$out.tmp"
  mv "$out.tmp" "$out"
}

pins_loaded() {   # every pinned image must show up in the effective config
  local imgs
  imgs="$(docker compose config --images 2>/dev/null)"
  for kv in "$@"; do
    grep -qxF "${kv#*=}" <<<"$imgs" || return 1
  done
}

healthy() {   # healthy <service>...
  local deadline=$((SECONDS + HEALTH_TIMEOUT)) id state health restarts
  for s in "$@"; do
    while :; do
      id="$(docker compose ps -q "$s")"
      state="$(docker inspect -f '{{.State.Status}}' "$id" 2>/dev/null || echo missing)"
      health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$id" 2>/dev/null || echo none)"
      restarts="$(docker inspect -f '{{.RestartCount}}' "$id" 2>/dev/null || echo 0)"
      if [[ "$state" == running && "$restarts" == 0 && ( "$health" == healthy || "$health" == none ) ]]; then
        if [[ "$health" == none ]]; then   # no health check: must stay up for 20 s
          sleep 20
          [[ "$(docker inspect -f '{{.State.Status}} {{.RestartCount}}' "$id" 2>/dev/null)" == "running 0" ]] || return 1
        fi
        log "$s: $state, health $health"
        break
      fi
      (( SECONDS < deadline )) || { log "$s: $state, health $health, restarts $restarts"; return 1; }
      sleep 5
    done
  done
}

restart_with() {   # restart_with <pinfile-content-as-args>...
  write_pins "$PINS" "$@"
  pins_loaded "$@" || die "$PINS is not part of the stack: add it to COMPOSE_FILE in .env (see the header)"
  local svcs=()
  for kv in "$@"; do svcs+=("${kv%%=*}"); done
  docker compose up -d --no-build --pull missing "${svcs[@]}"
}

mapfile -t active < <(active_services)
(( ${#active[@]} )) || die "none of ${SERVICES[*]} is part of the stack here"

if [[ "$mode" == rollback ]]; then
  pins=()
  for s in "${active[@]}"; do
    docker image inspect "local/netops-$s:rollback" >/dev/null 2>&1 || { log "$s: no rollback image, left as is"; continue; }
    pins+=("$s=local/netops-$s:rollback")
  done
  (( ${#pins[@]} )) || die "no rollback images"
  restart_with "${pins[@]}"
  healthy "${pins[@]%%=*}" || die "rollback images are not healthy either"
  log "rolled back"
  exit 0
fi

# 1 + 2: resolve and verify.
new=() changed=()
for s in "${active[@]}"; do
  ref="$(base_image "$s")"
  [[ "$ref" == ghcr.io/* ]] || { log "$s: $ref is not a GHCR image, skipped"; continue; }
  repo="${ref%@*}"; repo="${repo%:*}"
  digest="$(docker buildx imagetools inspect --format '{{json .Manifest}}' "$ref" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["digest"])')" || die "$s: cannot resolve $ref"
  pinned="$repo@$digest"
  log "$s: $ref -> $digest"
  if ! out="$(docker run --rm "$COSIGN_IMAGE" verify "$pinned" \
      --certificate-oidc-issuer "$OIDC_ISSUER" --certificate-identity-regexp "$IDENTITY" 2>&1 >/dev/null)"; then
    printf '%s\n' "$out" >&2
    die "$s: signature check FAILED for $pinned — nothing was changed"
  fi
  log "$s: signature OK"
  new+=("$s=$pinned")
  cid="$(container_of "$s")"
  current="$([[ -n "$cid" ]] && docker inspect -f '{{.Config.Image}}' "$cid" || true)"
  [[ "$current" == "$pinned" ]] || changed+=("$s")
done

(( ${#new[@]} )) || die "nothing to update"
if (( ${#changed[@]} == 0 )); then log "up to date"; exit 0; fi
log "newer signed images for: ${changed[*]}"
[[ "$mode" == check ]] && exit 0

# 3: remember what runs now, then switch.
rollback=()
for s in "${active[@]}"; do
  cid="$(container_of "$s")"
  [[ -n "$cid" ]] || continue                    # not started yet: nothing to roll back to
  docker tag "$(docker inspect -f '{{.Image}}' "$cid")" "local/netops-$s:rollback"
  rollback+=("$s=local/netops-$s:rollback")
done
for kv in "${new[@]}"; do docker pull -q "${kv#*=}" >/dev/null; done
restart_with "${new[@]}"

# 4: health, else roll back.
if healthy "${active[@]}"; then
  log "update done: ${changed[*]}"
  exit 0
fi
log "new images are not healthy — rolling back"
restart_with "${rollback[@]}"
healthy "${rollback[@]%%=*}" || die "rollback is not healthy either: check 'docker compose logs'"
die "update failed and was rolled back"
