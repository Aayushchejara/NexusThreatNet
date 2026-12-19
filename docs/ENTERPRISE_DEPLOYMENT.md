# NexusThreatNet Deployment Guide

## 1. Local & Container Deployment Options

- **Linux / macOS / Cloud VM (Docker + Caddy TLS 1.3):**
  ```bash
  chmod +x Deploy_Enterprise.sh
  ./Deploy_Enterprise.sh soc.yourdomain.com "Primary SOC Node"
  ```
- **Windows Server (PowerShell):**
  ```powershell
  .\Deploy_Enterprise.ps1 -Domain soc.yourdomain.com -OrgName "Primary SOC Node" -RunAudit
  ```
- **Windows Local Launcher:** Run `Start_NexusThreatNet.bat` (checks Node 24+, starts the local node on port `4000`, and opens the dashboard after `/readyz` returns HTTP 200).
- **2-Node Local P2P Demo:** Run `Demo_2Banks_Live.bat` or `node scripts/launch_dual_consortium_demo.js --reset --open`.

---

## 2. Deployment Components
1. **TLS 1.3 Reverse Proxy ([`docker/Caddyfile`](../docker/Caddyfile)):**
   - For public domains (`soc.yourdomain.com`), Caddy provisions trusted ACME TLS certificates automatically on ports `80`/`443` and forwards `X-Forwarded-Proto: https` with HSTS (`max-age=63072000`) and `Secure` `HttpOnly` `SameSite=Strict` cookies.
   - For air-gapped intranets or `localhost`, `tls internal` provisions internal HTTPS automatically with zero external dependencies.
2. **CSPRNG Secret & Vault Provisioning ([`scripts/enterprise_setup.js`](../scripts/enterprise_setup.js)):**
   - Generates 256-bit random secrets (`ZK_ADMIN_API_KEY`, `ZK_SESSION_SECRET`, `ZK_STORAGE_MASTER_KEY`, `ZK_HSM_MASTER_KEY`) plus role-scoped service keys (`ZK_ANALYST_API_KEY`, `ZK_SENSOR_API_KEY`, `ZK_AUDITOR_API_KEY`) into `0600` `.env`.
3. **Zero Plaintext Bootstrap Keys Left Behind:**
   - Because `ZK_ADMIN_API_KEY` is synced via KMS/env directly in [`core/security_manager.js`](../core/security_manager.js), `data/bootstrap_admin_key.txt` is never left on disk (any stale file is automatically deleted).
4. **Encrypted Persistent Volumes ([`docker/docker-compose.yml`](../docker/docker-compose.yml)):**
   - Container HTTP ports bind strictly to `127.0.0.1` so external traffic routes only through TLS `:443`, while `/app/data` mounts persistent storage across upgrades (`node_ledger.json`, `node_state.json`, `vault_config.json`, `hsm_enclave.json`, `pqc_keyring.json`, `security_audit.jsonl`).

---

## 3. Manual KMS / Kubernetes Env Overrides (Optional)
If your organization injects secrets directly via HashiCorp Vault, AWS Secrets Manager, GCP Secret Manager, or Kubernetes Secrets instead of `Deploy_Enterprise.sh`, simply run `node:24-bookworm-slim` ([`docker/Dockerfile`](../docker/Dockerfile)) with:

```env
NODE_ENV=production
PORT=4000
NODE_NAME=Enterprise-SOC-Node-01
ZK_ORG_ID=101
ZK_ORG_NAME=Primary Enterprise SOC
NEXUSTHREATNET_DATA_DIR=/app/data

# Injected from KMS / Secrets Manager
ZK_ADMIN_API_KEY=nexus_admin_<random_hex>
ZK_SESSION_SECRET=<64_char_hex>
ZK_STORAGE_MASTER_KEY=<64_char_hex>
ZK_HSM_MASTER_KEY=<64_char_hex>

# Reverse Proxy & CORS
ALLOWED_ORIGINS=https://soc.yourdomain.com
TRUST_PROXY=1
FORCE_SECURE_COOKIE=true

# Optional Enterprise IAM, SIEM Streaming & Observability
ZK_DEFAULT_KEY_TTL_DAYS=90
# ZK_OIDC_PUBLIC_KEY_PEM="-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
# ZK_OIDC_ISSUER=https://accounts.google.com
# ZK_OIDC_AUDIENCE=nexusthreatnet-enterprise
# SIEM_WEBHOOK_URL=https://siem.yourdomain.com/services/collector/event
# SIEM_WEBHOOK_TOKEN=<hec_bearer_token>
```

## 4. Kubernetes Probes & Observability
- **Liveness:** `GET /healthz`
- **Readiness:** `GET /readyz` (verifies all 5 Groth16 circuits initialized & ledger hash-chain integrity valid)
- **Prometheus Metrics (Authenticated):** `GET /metrics` (`Authorization: Bearer <AUDITOR_OR_ADMIN_KEY>`)
- **OASIS TAXII 2.1 Delta Feeds:** `/taxii2/api1/collections/.../objects/?added_after=<ISO>&limit=100` and `/manifest/`

Verify full cryptographic & Zero-Trust readiness before cutover:
```bash
npm run audit
```
