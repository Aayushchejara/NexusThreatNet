#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# NexusThreatNet 1-Command Turnkey Enterprise Deployment (Linux / macOS / Cloud VM)
# Usage:
#   ./Deploy_Enterprise.sh                       # Local / Intranet auto-HTTPS
#   ./Deploy_Enterprise.sh soc.bank.com "Bank SOC"
# ==============================================================================

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

DOMAIN="${1:-localhost}"
ORG_NAME="${2:-Primary Enterprise SOC}"

echo "==============================================================="
echo "   NexusThreatNet 1-Command Turnkey Enterprise Deployment"
echo "==============================================================="

if command -v node >/dev/null 2>&1; then
    node scripts/enterprise_setup.js --domain "$DOMAIN" --org "$ORG_NAME"
elif command -v openssl >/dev/null 2>&1; then
    echo "[*] Node.js not found on host; provisioning secrets via OpenSSL..."
    if [ ! -f .env ]; then
        ADMIN_KEY="nexus_admin_$(openssl rand -hex 24)"
        ANALYST_KEY="nexus_analyst_$(openssl rand -hex 24)"
        SENSOR_KEY="nexus_sensor_$(openssl rand -hex 24)"
        AUDITOR_KEY="nexus_auditor_$(openssl rand -hex 24)"
        SESSION_SEC="$(openssl rand -hex 32)"
        STORAGE_KEY="$(openssl rand -hex 32)"
        HSM_KEY="$(openssl rand -hex 32)"

        umask 077
        cat > .env <<EOF
NODE_ENV=production
PORT=4000
P2P_PORT=6001
NODE_NAME=${ORG_NAME// /-}-Node-01
ZK_ORG_ID=101
ZK_ORG_NAME=${ORG_NAME}
ZK_ADMIN_API_KEY=${ADMIN_KEY}
ZK_ANALYST_API_KEY=${ANALYST_KEY}
ZK_SENSOR_API_KEY=${SENSOR_KEY}
ZK_AUDITOR_API_KEY=${AUDITOR_KEY}
ZK_SESSION_SECRET=${SESSION_SEC}
ZK_STORAGE_MASTER_KEY=${STORAGE_KEY}
ZK_HSM_MASTER_KEY=${HSM_KEY}
ZK_DOMAIN=${DOMAIN}
ALLOWED_ORIGINS=https://${DOMAIN},https://localhost
TRUST_PROXY=1
FORCE_SECURE_COOKIE=auto
EOF
        chmod 600 .env
        echo "---------------------------------------------------------------"
        echo " ONE-TIME ENTERPRISE ACCESS CREDENTIALS (Store in Vault/KMS)"
        echo "---------------------------------------------------------------"
        echo "  ADMIN   : ${ADMIN_KEY}"
        echo "  ANALYST : ${ANALYST_KEY}"
        echo "  SENSOR  : ${SENSOR_KEY}"
        echo "  AUDITOR : ${AUDITOR_KEY}"
        echo "---------------------------------------------------------------"
    fi
    TLS_BLOCK=""
    SITE_HEADER="${DOMAIN}"
    if [ "$DOMAIN" = "localhost" ] || [ "$DOMAIN" = "127.0.0.1" ] || [[ "$DOMAIN" == *.local ]] || [[ "$DOMAIN" == *.internal ]] || [[ "$DOMAIN" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        TLS_BLOCK="    tls internal"
        SITE_HEADER="https://${DOMAIN}, https://localhost"
    fi
    cat > docker/Caddyfile <<EOF
${SITE_HEADER} {
${TLS_BLOCK}
    encode zstd gzip
    header {
        Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
        X-Content-Type-Options "nosniff"
        -Server
    }
    reverse_proxy nexusthreat-node-alpha:4000 {
        header_up X-Forwarded-Proto https
    }
}
EOF
else
    echo "[!] Install either Node.js 24+ or OpenSSL before running setup."
    exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
    echo ""
    echo "[!] Docker not found on this host."
    echo "[OK] Enterprise .env & Vault provisioned. Run bare-metal Node with: npm start"
    exit 0
fi

echo ""
echo "[*] Building & starting Auto-HTTPS Enterprise Cluster via Docker Compose..."
docker compose --env-file .env -f docker/docker-compose.yml up -d --build

echo ""
echo "[OK] NexusThreatNet Enterprise Cluster deployed!"
echo "     HTTPS Command Center : https://${DOMAIN}/"
echo "     P2P Mesh Endpoint    : wss://${DOMAIN}:6001"
echo "     Cluster Status       : docker compose --env-file .env -f docker/docker-compose.yml ps"
echo ""
