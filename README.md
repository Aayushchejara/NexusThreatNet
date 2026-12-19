# NexusThreatNet

[![License](https://img.shields.io/badge/license-Apache--2.0-555555?style=flat-square)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D24.0.0-555555?style=flat-square)](package.json)
[![Circuits](https://img.shields.io/badge/groth16%20circuits-5%20compiled-555555?style=flat-square)](#circuits)
[![Tests](https://img.shields.io/badge/audit%20suites-11%2F11%20passing-2e7d32?style=flat-square)](docs/AUDIT_REPORT.md)

NexusThreatNet is a privacy-preserving cyber threat intelligence (CTI) node and reference consortium architecture built with **Groth16 zero-knowledge proofs (BN128 / Poseidon)**, **Ed25519-signed P2P WebSocket gossip**, **NIST FIPS 204 ML-DSA-87 post-quantum block attestations**, **hash-chained audit ledgers**, and **OASIS STIX 2.1 / TAXII 2.1** feeds.

It demonstrates how participating organizations (such as banks, SOCs, or incident response teams) can verify consortium membership, share threat indicators, run blind IOC lookups, and prove patch compliance without disclosing their identity, internal host inventories, or raw private keys.

- **Verification report:** [docs/AUDIT_REPORT.md](docs/AUDIT_REPORT.md)
- **Threat model:** [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- **Security policy & caveats:** [SECURITY.md](SECURITY.md)
- **Protocol specification:** [docs/WHITEPAPER.md](docs/WHITEPAPER.md)
- **Dual-node P2P demo video (1080p):** [docs/demo/live_2node_p2p_demo.mp4](docs/demo/live_2node_p2p_demo.mp4)
- **Non-technical briefing (Hinglish PDF):** [docs/NexusThreatNet_Complete_Guide_Hinglish.pdf](docs/NexusThreatNet_Complete_Guide_Hinglish.pdf)

---

## Why This Problem Matters

Organizations sharing operational breach telemetry routinely hesitate because disclosure can reveal victim identity, leak internal architecture, or conflict with legal/regulatory timelines (SEC Form 8-K cyber incident rules, EU DORA/NIS2, RBI cyber resilience guidelines).

Mature platforms such as **MISP**, **OpenCTI**, **OASIS STIX/TAXII 2.1**, **TLP 2.0**, and sector **ISACs** already handle distribution, enrichment, and legal trust frameworks effectively—but they rely on policy enforcement and trusted clearinghouses rather than cryptographic separation of authorization from attribution.

| Dimension | Policy-Based Sharing (MISP / ISACs / TLP 2.0) | NexusThreatNet Approach |
| --- | --- | --- |
| Submitter authorization | Account identity visible to clearinghouse | Groth16 Merkle membership proof against shared consortium root |
| Replay / duplicate control | Account quotas and server-side checks | Deterministic Poseidon nullifiers |
| Suspicious IOC lookup | Queried hash exposed to lookup server | `blind_ioc_match` circuit keeps queried hash in private witness |
| Patch compliance check | Host inventory or scan export shared | `fleet_patch_attestation` proves receipts without hostnames/IPs |
| Post-quantum attestation | Classical TLS/signatures | Dual-layer Node 24 / OpenSSL 3.5+ `ml-dsa-87` block seals |
| SIEM / SOAR integration | STIX/TAXII, Sigma, Suricata | Built-in authenticated TAXII 2.1 + Sigma/Suricata/YARA-L/Splunk/KQL exporters |

NexusThreatNet is designed as a **complementary cryptographic layer and engineering reference**, not a drop-in replacement for established legal ISAC governance.

---

## Architecture

```mermaid
flowchart LR
    subgraph Enclave ["Local Node Enclave"]
        Input["IOC / Flow / Canary Event"] --> Node["ThreatNode REST & UI"]
        Vault["Local Secret Key (vault_config.json)"] --> Prover["Groth16 Prover (snarkjs / WASM)"]
        Node --> Prover
    end

    subgraph Mesh ["Signed P2P Overlay"]
        Prover -->|"Strips reportedBy"| Gossip["Ed25519 WebSocket Gossip (p2p/mesh_network.js)"]
        Gossip --> PeerVerify["Peer Groth16 + Root + Nullifier Audit"]
    end

    subgraph Defense ["Peer Ledger & Integrations"]
        PeerVerify --> Ledger["Hash-Chained Ledger (node_ledger.json)"]
        Ledger --> PQC["ML-DSA-87 Attestation"]
        Ledger --> Graph["Knowledge Graph & MITRE v15"]
        Ledger --> SOAR["SOAR Rules (LOCAL_RULE_ONLY / Webhooks)"]
        Ledger --> TAXII["Authenticated TAXII 2.1 & SIEM Exporters"]
    end
```

---

## Circuits

All five circuits are implemented in `circuits/` and compiled to R1CS, WASM witness calculators, `.zkey` proving keys, and `_vkey.json` verifiers under `build/`. Metrics below come verbatim from `node node_modules/snarkjs/cli.js r1cs info build/<circuit>.r1cs`:

| Circuit | Purpose | Public | Private | Constraints | Wires |
| --- | --- | ---: | ---: | ---: | ---: |
| `anonymous_reporter.circom` | Consortium membership proof + threat commitment + anti-replay nullifier | 6 | 24 | 6,889 | 6,899 |
| `blind_ioc_match.circom` | Private membership check against threat-cluster Merkle root | 3 | 22 | 5,816 | 5,830 |
| `fleet_patch_attestation.circom` | Attest host patch timestamps against cutoff and auditor nonce | 4 | 8 | 5,193 | 5,192 |
| `honeytoken_deception.circom` | Canary compromise proof bound to consortium membership | 6 | 26 | 7,482 | 7,496 |
| `exploit_poc_attestation.circom` | Proof-of-Exploit escrow verification without raw exploit disclosure | 7 | 27 | 7,291 | 7,298 |

---

## Measured Verification Summary

Host: `Intel(R) Core(TM) i7-8650U CPU @ 1.90GHz`, `7.9 GB RAM`, `Node.js v24.16.0` (full breakdown in [docs/AUDIT_REPORT.md](docs/AUDIT_REPORT.md)):

- `npm run audit`: **11/11 suites passed in 34.62s**
- `anonymous_reporter`: prove `885 ms`, verify `34 ms` (tampered severity rejected)
- `blind_ioc_match`: prove `496 ms` (zero-leaf padding rejected)
- Dual-node live P2P sync: peer verified incoming proof in `881 ms`, mined local block, fired `P2P_THREAT_SYNCED` over SSE, and persisted zero sender-identity string in receiver ledger JSON
- `ML-DSA-87`: sign `3 ms`, verify `2 ms` (bit-flip tamper rejected)

---

## Quick Start

### Prerequisites

- **Node.js `>= 24.0.0`** (OpenSSL 3.5+ required for native `ml-dsa-87`)
- **Docker** *(optional, for multi-node Caddy TLS 1.3 deployment)*

### Install & Verify

```bash
npm install
npm run audit
```

### Run a Single Node

```bash
npm start
# Or double-click Start_NexusThreatNet.bat on Windows
```

Open `http://localhost:4000/`. Health probes are exposed at `/healthz` and `/readyz`; authenticated Prometheus metrics are exposed at `/metrics`.

### Run the Live 2-Node P2P Demo (Sender + Receiver)

Spins up two isolated OS processes (`BANK-ALPHA-SOC` on `http://localhost:4001/` and `BANK-BETA-SOC` on `http://127.0.0.1:4002/`) with separate vaults and secret keys sharing the same public consortium Merkle root over `ws://127.0.0.1:6001 <-> 6002`:

```bash
# Windows
Demo_2Banks_Live.bat

# Cross-platform
node scripts/launch_dual_consortium_demo.js --reset --open
```

Use `localhost:4001` and `127.0.0.1:4002` (distinct hostnames) so session cookies stay isolated in the same browser window.

### CLI Examples

```bash
node cli/nexusthreat.js status
node cli/nexusthreat.js security-audit
node cli/nexusthreat.js binary-inspect ./sample.bin
node cli/nexusthreat.js canaries
node cli/nexusthreat.js soar-audit
node cli/nexusthreat.js taxii-info
node cli/nexusthreat.js help
```

### Docker Compose (Caddy TLS 1.3)

See [docs/ENTERPRISE_DEPLOYMENT.md](docs/ENTERPRISE_DEPLOYMENT.md):

```bash
./Deploy_Enterprise.sh soc.yourdomain.com "Primary SOC Node"
# Windows PowerShell:
.\Deploy_Enterprise.ps1 -Domain soc.yourdomain.com -OrgName "Primary SOC Node" -RunAudit
```

---

## Implementation Status & Known Boundaries

Honest distinction between what executes locally out of the box and what requires external infrastructure:

| Area | Implemented Today | External / Production Requirement |
| --- | --- | --- |
| Groth16 circuits (`build/`) | Compiled, tested, verified locally | Re-run Phase 2 setup atop a multi-party Powers of Tau ceremony |
| P2P anonymity | Witness hides key/ID; `reportedBy` stripped on broadcast | Use Tor/I2P/mixnet relay if source IP must be hidden from adjacent peers |
| HSM enclave (`core/hsm_enclave.js`) | Software HKDF-SHA256 + AES-256-GCM keystore + ECDSA seals | Integrate FIPS 140-3 physical HSM (PKCS#11) or cloud KMS |
| Encrypted vault (`integrations/decentralized_storage.js`) | Local AES-256-GCM content-addressed store | Connect external IPFS pinning cluster or object store |
| SOAR (`soar/playbook_runner.js`) | Generates playbooks/rules (`LOCAL_RULE_ONLY`) | Point webhook adapters at live WAF/EDR/IdP APIs |
| Smart contracts (`contracts/`) | `Verifier.sol` & `NexusThreatLedger.sol` + calldata tested | Deploy/audit on target EVM network |
| External audit | Internal automated suites only | Third-party cryptographic and penetration testing |

See [SECURITY.md](SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for full details.

---

## Repository Layout

```
.
├── agent/                  # Active deception canaries, network sniffer, live sensor
├── ai/                     # Markov kill-chain analyzer & bipartite threat graph
├── build/                  # Compiled R1CS, WASM, zkey, vkey, and dev ptau artifacts
├── circuits/               # 5 Circom Groth16 circuits + Merkle verifier template
├── cli/                    # nexusthreat.js CLI client
├── contracts/              # Verifier.sol and NexusThreatLedger.sol
├── core/                   # ZK engine, Poseidon Merkle tree, RBAC/IAM, PQC, MPC, HSM
├── dashboard/              # 12-tab SOC web UI (index.html)
├── docker/                 # Non-root Dockerfile, Caddyfile, docker-compose.yml
├── docs/                   # Audit report, threat model, whitepaper, deploy guide, demo, PDF
├── integrations/           # Binary dissector, TAXII 2.1, STIX 2.1, SIEM/SPL/KQL/YARA-L/MITRE
├── node/                   # ThreatNode Express API & hash-chained ThreatLedger
├── p2p/                    # Ed25519-signed WebSocket gossip mesh
├── scripts/                # Verification suites (11), dual-node demo, ceremony, setup
├── soar/                   # Automated rule generation & webhook playbook runner
├── Demo_2Banks_Live.bat    # Windows 2-node live P2P demo launcher
├── Start_NexusThreatNet.bat# Windows single-node launcher
├── Deploy_Enterprise.ps1   # Windows Docker/Caddy deploy script
├── Deploy_Enterprise.sh    # Linux/macOS Docker/Caddy deploy script
├── LICENSE                 # Apache License 2.0
└── SECURITY.md             # Vulnerability disclosure & cryptographic assumptions
```

---

## License

Licensed under the [Apache License 2.0](LICENSE).
