# Threat Model

This document defines the assets, trust boundaries, adversary capabilities, implemented mitigations, and residual risks for NexusThreatNet v3.0.0.

## 1. Assets Protected

| Asset | Location | Security Objective |
| --- | --- | --- |
| Organization ZK secret key (`sk`) and `orgId` | `data/vault_config.json` (mode `0600`) | Confidentiality (never leaves local enclave) |
| API keys, session HMAC secret, storage/HSM master keys | `.env` or KMS-injected env vars / `data/api_keys.json` (SHA-256 hashed) | Confidentiality, integrity, least privilege |
| Consortium Merkle membership state | `data/node_state.json`, `consortiumTree` | Integrity (prevents unauthorized submitters) |
| Verified threat ledger & audit trail | `data/node_ledger.json`, `data/security_audit.jsonl` | Integrity, tamper evidence (SHA-256 hash chaining) |
| PQC private keys | `data/pqc_keyring.json` (AES-256-GCM encrypted at rest) | Confidentiality, authenticity |
| Queried suspicious IOC hashes | In-memory during blind query | Confidentiality (no raw search leak) |

## 2. Trust Boundaries

1. **Local Node Enclave (`core/`, `data/`):** Trusted by its owning organization only. Holds private keys, raw incident telemetry, and unredacted host compliance records.
2. **P2P Gossip Transport (`p2p/mesh_network.js`):** Untrusted network. Peers exchange Ed25519-signed envelopes carrying Groth16 proofs and sanitized public metadata (`reportedBy` stripped in `mint-local` broadcasts).
3. **HTTP API & SOC Console (`node/threat_node.js`, `dashboard/index.html`):** Exposed through Caddy TLS 1.3 reverse proxy in Docker deployments; loopback-bound otherwise. Authenticated via API keys (RBAC: `ADMIN`, `ANALYST`, `SENSOR`, `AUDITOR`), optional OIDC RS256 JWTs, HttpOnly `SameSite=Strict` cookies, and per-session HMAC CSRF tokens.
4. **External Integrations (`integrations/`, `soar/`):** Outbound SIEM/SOAR webhooks are SSRF-guarded (`SecurityManager.isSafeOutboundUrl`) and opt-in; TAXII 2.1 requires authentication.

## 3. STRIDE Analysis & Mitigations

| Threat Class | Scenario | Control Implemented | Residual Risk |
| --- | --- | --- | --- |
| **Spoofing** | Unauthorized party submits fake threat proof or impersonates P2P peer | Groth16 Merkle inclusion over trusted `consortiumRoot`; Ed25519-signed P2P envelopes with timestamp and nonce replay checks; RBAC API keys + OIDC RS256 JWT | Single-contributor dev trusted setup allows trapdoor knowledge if not regenerated in production |
| **Tampering** | In-transit modification of severity/tactic/proof or on-disk ledger editing | Groth16 pairing check rejects modified public signals; ML-DSA-87 dual-layer block signature check; boot-time SHA-256 hash-chain verification on `node_ledger.json` and `security_audit.jsonl` | Attacker with full host root access can rewrite both disk files and recompute hashes unless logs are externally shipped |
| **Repudiation** | Operator denies issuing keys, altering governance, or minting local proofs | Append-only hash-chained audit events with actor `keyId`, `X-Request-Id`, timestamp, and optional SIEM CEF streaming | Requires immutable off-host SIEM retention for formal forensic non-repudiation |
| **Information Disclosure** | Receiver identifies submitting organization from alert or learns internal fleet host list | Zero-knowledge witness hides `orgSecretKey`, `orgId`, leaf index, salt, and fleet hostnames; `reportedBy` stripped prior to P2P gossip broadcast (`sourcePrivacy: ANONYMOUS_ZK_PROVEN`); `blind_ioc_match` avoids transmitting raw hashes in proofs | Adjacent P2P peers can observe source IP addresses and timing correlation unless routed over Tor/mixnets; `attackName` free-text entered by an operator can still leak identifying clues if poorly authored |
| **Denial of Service** | Flood of invalid Groth16 proofs, duplicate alerts, oversized uploads, or unbounded WS messages | Prover concurrency slot guard (`withProverSlot`); rate limiting; deterministic Poseidon nullifiers drop duplicates/replays; 10 MB binary upload cap; WS message dedup and peer cap | Large-scale distributed DDoS requires upstream edge/WAF controls |
| **Elevation of Privilege** | `SENSOR`/`AUDITOR` invokes `ADMIN` governance, key issuance, or HSM sealing; prototype pollution | Strict route-level role middleware (`requireRead`, `requireSensor`, `requireAnalyst`, `requireAdmin`); body sanitizer; CSP/HSTS/X-Frame-Options headers; non-root Docker user | Compromised `ADMIN` key grants local node administration; consortium root updates require 3-of-5 MPC approvals at the governance layer |

## 4. Non-Goals

- **Traffic-analysis resistance:** Transport-layer IP anonymity (onion routing / cover traffic) is outside current scope.
- **Malware sandboxing:** `integrations/binary_analyzer.js` performs static header/section/entropy parsing only; it does not detonate binaries in a VM sandbox.
- **Hardware side-channel resistance:** Software cryptographic implementations in Node.js do not claim FIPS 140-3 Level 3 physical tamper resistance.
- **Automated live firewall mutation without adapters:** Default SOAR actions generate rules locally (`LOCAL_RULE_ONLY`) to prevent accidental production outages during evaluation.
