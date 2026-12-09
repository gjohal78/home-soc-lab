# 1. Wazuh SIEM with Docker Compose

Target: an Ubuntu 24.04 VM (or any Linux Docker host) with 4 CPU, 8 GB RAM, 50 GB disk, on the same host-only
network as the Windows VM. Example address used below: `192.168.56.10`.

## Install Docker

```bash
sudo apt update && sudo apt install -y ca-certificates curl git
curl -fsSL https://get.docker.com | sudo sh        # Docker Engine + Compose v2
sudo usermod -aG docker "$USER" && newgrp docker
docker compose version
```

## Deploy

```bash
git clone https://github.com/gjohal78/home-soc-lab.git && cd home-soc-lab
./scripts/deploy-wazuh.sh
```

The script:

1. Sets `vm.max_map_count=262144` (OpenSearch fails to start with the Linux default of 65530).
2. Clones the official `wazuh/wazuh-docker` repo at tag **v4.14.11** into `wazuh/wazuh-docker/` (git-ignored).
3. Generates the TLS certificates with `generate-indexer-certs.yml`.
4. Copies `detections/wazuh/local_rules.xml` and `wazuh/docker-compose.override.yml` into the stack, so the
   custom rules are mounted at `/var/ossec/etc/rules/local_rules.xml`.
5. Runs `docker compose up -d`.

Open `https://192.168.56.10`, accept the self-signed certificate, and log in with `admin` / `SecretPassword`.

## Change the default passwords

Follow Wazuh's "Changing the default password of Wazuh users" page for Docker; it involves hashing the new
password, editing `config/wazuh_indexer/internal_users.yml` and the compose environment, then re-running the
security admin script. Do this before the lab is used for anything else.

## Check the custom rules

```bash
cd wazuh/wazuh-docker/single-node
docker compose exec wazuh.manager /var/ossec/bin/wazuh-logtest
```

Paste a Sysmon event in JSON form (copy one from the dashboard's *Discover* view, the `full_log` field) and confirm
the expected rule ID (e.g. `100110`) appears in phase 3. After editing rules, re-run `./scripts/deploy-wazuh.sh`.

## Useful commands

| Task | Command |
|---|---|
| Status | `docker compose ps` |
| Manager logs | `docker compose logs -f wazuh.manager` |
| Rule syntax errors | `docker compose exec wazuh.manager grep -i error /var/ossec/logs/ossec.log` |
| List agents | `docker compose exec wazuh.manager /var/ossec/bin/agent_control -l` |
| Stop (keep data) | `./scripts/deploy-wazuh.sh --down` |

## Screenshots to capture

- `docs/screenshots/01-wazuh-dashboard-home.png`: dashboard after first login
- `docs/screenshots/02-docker-compose-ps.png`: the three containers healthy
