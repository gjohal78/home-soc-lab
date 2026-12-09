#!/usr/bin/env bash
# Deploy the Wazuh single-node stack (manager, indexer, dashboard) with the lab's custom rules.
# Run on the Linux host or Ubuntu VM that will act as the SIEM. Needs Docker Engine + Compose v2,
# 4 CPU cores and 8 GB RAM (Wazuh's stated minimum for single-node Docker).
#
#   ./scripts/deploy-wazuh.sh          # first install, or re-apply rules after editing them
#   ./scripts/deploy-wazuh.sh --down   # stop the stack (data volumes are kept)
set -euo pipefail

WAZUH_VERSION="v4.14.11"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STACK_DIR="$REPO_ROOT/wazuh/wazuh-docker/single-node"

if [[ "${1:-}" == "--down" ]]; then
  (cd "$STACK_DIR" && docker compose down)
  exit 0
fi

# The indexer (OpenSearch) refuses to start with the Linux default of 65530.
current="$(sysctl -n vm.max_map_count)"
if (( current < 262144 )); then
  echo "Setting vm.max_map_count=262144 (needs sudo)"
  sudo sysctl -w vm.max_map_count=262144
  echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-wazuh-max-map-count.conf >/dev/null
fi

if [[ ! -d "$REPO_ROOT/wazuh/wazuh-docker" ]]; then
  git clone --depth 1 -b "$WAZUH_VERSION" https://github.com/wazuh/wazuh-docker.git "$REPO_ROOT/wazuh/wazuh-docker"
fi

cd "$STACK_DIR"

if [[ ! -f config/wazuh_indexer_ssl_certs/root-ca.pem ]]; then
  echo "Generating TLS certificates"
  docker compose -f generate-indexer-certs.yml run --rm generator
fi

mkdir -p config/soc_lab
cp "$REPO_ROOT/detections/wazuh/local_rules.xml" config/soc_lab/local_rules.xml
cp "$REPO_ROOT/wazuh/docker-compose.override.yml" docker-compose.override.yml

docker compose up -d
docker compose restart wazuh.manager >/dev/null 2>&1 || true

cat <<MSG

Wazuh ${WAZUH_VERSION} is starting (the dashboard can take 2-3 minutes).
  Dashboard: https://<this-host-ip>   user: admin   password: SecretPassword (change it!)
  Agents connect to this host on TCP 1514/1515.
Check the custom rules loaded:
  docker compose exec wazuh.manager /var/ossec/bin/wazuh-logtest
MSG
