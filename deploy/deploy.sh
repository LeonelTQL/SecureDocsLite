#!/usr/bin/env bash
# Starts SecureDocs Lite behind Caddy on the host prepared by infra/cloud-init.sh. Safe to re-run.
# Usage: deploy.sh <domain>
# Secrets are generated here and never leave the host. The first administrator's password
# is written to /root/securedocs-admin.txt with mode 0600.
set -euo pipefail

domain="${1:?Usage: deploy.sh <domain>}"
cd /opt/securedocs

if [ ! -f .env ]; then
  (
    umask 077
    {
      for name in SECUREDOCS_DB_PASSWORD KEYCLOAK_DB_PASSWORD SECUREDOCS_OIDC_SECRET SECUREDOCS_PROVISION_SECRET; do
        printf '%s=%s\n' "$name" "$(openssl rand -hex 32)"
      done
      printf 'SECUREDOCS_DOMAIN=%s\n' "$domain"
      printf 'SECUREDOCS_PUBLIC_URL=https://%s\n' "$domain"
      printf 'COMPOSE_PATH_SEPARATOR=,\n'
      printf 'COMPOSE_FILE=compose.yaml,compose.keycloak.yaml,deploy/compose.deploy.yaml\n'
    } > .env
  )
fi
if ! grep -qx "SECUREDOCS_DOMAIN=${domain}" .env; then
  echo "The existing .env targets another domain, and Keycloak already imported the realm with it." >&2
  exit 1
fi

docker compose config --quiet
if ! docker compose build > /var/log/securedocs-build.log 2>&1; then
  tail -n 40 /var/log/securedocs-build.log >&2
  exit 1
fi

# The app creates its self-signed certificate on first start; Caddy needs it to trust the upstream.
docker compose up -d --wait --wait-timeout 600 securedocs
install -d -m 0755 deploy/certs
docker compose cp securedocs:/app/instance/localhost.crt deploy/certs/localhost.crt
docker compose run --rm --no-deps caddy caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
docker compose up -d --wait --wait-timeout 600
# A bind-mounted Caddyfile does not recreate the container when it changes, so reload it explicitly.
docker compose exec -T caddy caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile

credentials=/root/securedocs-admin.txt
if [ ! -f "$credentials" ]; then
  password="$(openssl rand -base64 32 | tr -d '/+=\n' | cut -c1-24)"
  printf '%s' "$password" | docker compose exec -T securedocs node dist/admin.js admin-demo
  (
    umask 077
    printf 'URL: https://%s\nUsuario: admin-demo\nContraseña: %s\nSegundo factor: escanea el QR que Keycloak muestra en el primer acceso.\n' \
      "$domain" "$password" > "$credentials"
  )
  unset password
fi

docker compose ps --format 'table {{.Service}}\t{{.Status}}'
