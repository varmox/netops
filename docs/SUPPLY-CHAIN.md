# Supply chain: images, signatures and updates

The three NetOps images are built in GitHub Actions, scanned, signed and published to GitHub Container
Registry (GHCR). The workflow is [`.github/workflows/images.yml`](../.github/workflows/images.yml).

## What CI does

- Builds `backend`, `web` (from `frontend/`) and `mktxp` (from `images/mktxp/`) for `linux/amd64` and `linux/arm64`.
- Scans every platform with Trivy before anything is pushed. The build fails on CRITICAL vulnerabilities that
  have a fix. Trivy itself is pinned by digest.
- Pushes to `ghcr.io/varmox/netops-<name>` with an SBOM and build provenance attached.
- Signs each pushed image with cosign, keyless, using the workflow's GitHub OIDC identity.
- Runs on pushes to `master`, on `v*` tags, on pull requests (build and scan only, nothing is pushed), weekly
  (Monday, to pick up patched base images and OS packages), and on manual dispatch.

## Where images live

| Image | Reference |
|---|---|
| Backend | `ghcr.io/varmox/netops-backend` |
| Web UI | `ghcr.io/varmox/netops-web` |
| mktxp | `ghcr.io/varmox/netops-mktxp` |

## Tags

| Tag | Set when |
|---|---|
| `latest` | push to `master` (and the weekly rebuild, which runs on `master`) |
| `sha-<commit>` | every published build, the full commit SHA |
| `<version>` | a `v*` tag, for example `v1.2.0` gives `1.2.0` |
| `YYYYMMDD` | weekly rebuild |
| `2.1.0` (mktxp only) | `master`, from `images/mktxp/VERSION` |

The compose file uses `latest` by default. The on-box updater pins digests, so a running box does not follow
tags by itself.

## Verify a signature

```bash
cosign verify ghcr.io/varmox/netops-backend:latest \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/varmox/netops/\.github/workflows/images\.yml@refs/(heads/master|tags/v.*)$'
```

A valid result means the image was signed by this repository's `images.yml` workflow on `master` or a release
tag. The same check works for `netops-web` and `netops-mktxp`.

## See the SBOM

```bash
docker buildx imagetools inspect ghcr.io/varmox/netops-backend:latest --format '{{ json .SBOM }}'
```

## Updating the box

Run `host/netops-update.sh` on the host. It verifies the signatures, pins the digests, health-checks the new
containers and rolls back if they are unhealthy. Its header describes each step and how to run it.

Weekly, automatically (Tuesday morning, after the Monday rebuild):

```bash
sudo cp host/systemd/netops-update.{service,timer} /etc/systemd/system/
# different user or path than netops and /opt/netops? sudo systemctl edit netops-update.service
sudo systemctl daemon-reload && sudo systemctl enable --now netops-update.timer
systemctl list-timers netops-update.timer     # next run
journalctl -u netops-update                   # what it did
```

The updater needs `COMPOSE_FILE` in `.env` to include `docker-compose.images.yml`, and `COMPOSE_PROFILES`
for any profiles you run (for example `flows,mktxp`), so plain `docker compose` commands see the same stack.

## Building locally

`docker compose build` still builds all images from source. It tags them with the GHCR names, so the local
build replaces the pulled image on that machine. Local builds are not signed.

## First-time setup

GHCR packages start out private. In GitHub, open each of the three packages (`netops-backend`, `netops-web`,
`netops-mktxp`) under **Packages**, go to **Package settings** and change the visibility to **Public**. The box
can then pull without logging in.
