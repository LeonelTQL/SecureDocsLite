#!/bin/bash
# First-boot bootstrap: installs Docker Engine with the Compose and Buildx plugins and clones the app.
# It holds no secrets; deploy/deploy.sh generates them on the host.
set -euxo pipefail
export DEBIAN_FRONTEND=noninteractive

# Keycloak, PostgreSQL and the app share 2 GiB of memory; swap absorbs startup peaks.
fallocate -l 2G /swapfile
chmod 600 /swapfile
mkswap /swapfile
swapon /swapfile
echo '/swapfile none swap sw 0 0' >> /etc/fstab

apt-get update
apt-get install -y ca-certificates curl git
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
. /etc/os-release
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
  > /etc/apt/sources.list.d/docker.list
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker

git clone --depth 1 https://github.com/LeonelTQL/SecureDocsLite.git /opt/securedocs
