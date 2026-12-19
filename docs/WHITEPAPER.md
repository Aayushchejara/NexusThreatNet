# NexusThreatNet Protocol Specification (v3.0.0)

**Status:** Technical Reference / Engineering Prototype  
**Protocol Version:** `3.0.0`  
**Cryptographic Suite:** Groth16 (BN128), Poseidon Hash, Ed25519 (P2P Transport), NIST FIPS 204 ML-DSA-87 (Node Attestation), HKDF-SHA256 / AES-256-GCM (Storage)

---

## Abstract

Operational threat intelligence sharing across organizations faces a well-documented incentive barrier: reporting observed compromise indicators can expose victim identity, reveal internal infrastructure details, and complicate legal or regulatory disclosure timelines (e.g., SEC Form 8-K, EU DORA/NIS2, RBI cyber resilience reporting). Existing platforms such as MISP, OpenCTI, and sector ISACs rely on Traffic Light Protocol (TLP 2.0) policy controls and trusted clearinghouses rather than cryptographic privacy guarantees.

NexusThreatNet explores a complementary architecture combining five Groth16 zero-knowledge circuits over BN128, a Poseidon-based consortium Merkle accumulator, Ed25519-signed peer-to-peer WebSocket gossip, ML-DSA-87 block attestation (via Node.js 24 / OpenSSL 3.5+), hash-chained local ledgers, and standard OASIS STIX 2.1 / TAXII 2.1 interoperability. This document specifies the implemented protocol, measured circuit metrics, and operational boundaries.

---

## 1. Threat Sharing Problem & Security Objectives

Let a consortium of $N$ organizations maintain a shared Merkle tree of public identity commitments:

$$C_i = \text{Poseidon}_2(sk_i, id_i)$$

Each organization retains its secret key $sk_i$ inside its own local enclave (`data/vault_config.json`). When organization $i$ observes an indicator $T$, traditional sharing transmits organizational identity alongside the indicator and often internal context. NexusThreatNet separates **authorization** (proof that the sender holds a valid commitment in the consortium root) from **attribution** (no secret key, organization ID, or leaf index is included in the proof witness output).

### Security Properties & Scope

- **Zero-Knowledge Witness Privacy:** Groth16 proofs reveal only declared public signals. In P2P broadcast mode (`mint-local`), `node/threat_node.js` strips `reportedBy` from outbound gossip metadata before relay.
- **Nullifier Deduplication & Anti-Replay:** Deterministic nullifiers computed inside Circom prevent the same organization from submitting duplicate reports for the same threat commitment within an epoch.
- **Integrity & Non-Malleability:** Any mutation of public signals (severity, tactic, epoch, threat commitment) fails Groth16 pairing verification.
- **Transport Authenticity:** P2P WebSocket messages carry Ed25519 signatures, timestamps, and nonces to block tampering and replay between peers.
- **Residual Limitations:** Direct peer-to-peer IP connections do not provide network-layer anonymity (mixnet/Tor is out of scope), and committed `.zkey` files use a single-contributor development ceremony (`scripts/setup_ceremony.js`). See [`SECURITY.md`](../SECURITY.md) and [`THREAT_MODEL.md`](THREAT_MODEL.md) for the full boundary specification.

---

## 2. Elliptic Curve & Hash Primitives

- **Curve:** BN128 (`alt_bn128`), scalar field order $r = 21888242871839275222246405745257275088548364400416034343698204186575808495617$.
- **Algebraic Hash:** Poseidon sponge hash (`circomlib` / `circomlibjs`), substantially reducing R1CS constraint counts compared to bitwise SHA-256 inside arithmetic circuits.
- **Merkle Accumulator:** Fixed-depth binary Merkle tree (`depth = 10`, supporting up to $2^{10} = 1,024$ consortium members or threat cluster indicators per tree).
- **Post-Quantum Attestation:** Node-level signatures over committed threat metadata use `ml-dsa-87` (NIST FIPS 204) via Node.js 24+ / OpenSSL 3.5+. Note that BN128 Groth16 proofs themselves rely on pre-quantum pairing assumptions.

---

## 3. Compiled Circom Circuits (`circuits/`)

All circuits are compiled with Circom into R1CS, WASM witness generators, Groth16 `.zkey` proving keys, and verification keys under `build/`.

| Circuit | Public Inputs | Private Inputs | R1CS Constraints | Wires | Labels |
| --- | ---: | ---: | ---: | ---: | ---: |
| `anonymous_reporter` | 6 | 24 | 6,889 | 6,899 | 10,319 |
| `blind_ioc_match` | 3 | 22 | 5,816 | 5,830 | 8,726 |
| `fleet_patch_attestation` | 4 | 8 | 5,193 | 5,192 | 7,654 |
| `honeytoken_deception` | 6 | 26 | 7,482 | 7,496 | 11,237 |
| `exploit_poc_attestation` | 7 | 27 | 7,291 | 7,298 | 11,002 |

*(Exact values measured via `node node_modules/snarkjs/cli.js r1cs info build/<circuit>.r1cs`.)*

### 3.1 `anonymous_reporter.circom`

Public instance: `(consortiumRoot, nullifier, threatCommitment, tactic, severity, epoch)`.
Enforces:
1. $C_{\text{org}} = \text{Poseidon}_2(sk, id)$ belongs to `consortiumRoot` at depth 10.
2. $T_{\text{commit}} = \text{Poseidon}_2(T_{\text{raw}}, \text{salt})$.
3. $\text{nullifier} = \text{Poseidon}_3(sk, \text{epoch}, T_{\text{commit}})$.
4. Range constraints on `severity` ($1..5$) and `tactic` ($1..14$).

### 3.2 `blind_ioc_match.circom`

Proves membership of a non-zero `observedIOC` inside a threat-cluster Merkle root without disclosing `observedIOC` in the public instance, binding the proof to a session ID and nonce.

### 3.3 `fleet_patch_attestation.circom`

Proves patch receipt timestamps meet or exceed a target cutoff across attested hosts, bound to a CVE identifier and auditor nonce, without exposing hostnames, IPs, or OS fingerprints.

### 3.4 `honeytoken_deception.circom`

Proves a planted decoy token commitment belonging to a valid consortium organization was triggered, generating a non-replayable nullifier without exposing the canary credential or organization identity.

### 3.5 `exploit_poc_attestation.circom`

Provides Proof-of-Exploit escrow verification bound to target software hash, vulnerability class, and severity without publishing raw exploit payloads.

---

## 4. P2P Gossip & Ledger Protocol

Nodes communicate via `p2p/mesh_network.js` over WebSockets:

1. **Ed25519 Transport Envelopes:** Every message is signed with the node's ephemeral Ed25519 transport keypair and validated against timestamp staleness and nonce replay caches.
2. **Handshake & Sync:** Peers exchange `HANDSHAKE`, `HANDSHAKE_ACK`, `SYNC_REQUEST`, and bounded `SYNC_RESPONSE` messages (max 50 blocks per batch; unsolicited sync responses are rejected).
3. **Threat Gossip Verification:** On `GOSSIP_THREAT`, receivers verify:
   - `publicSignals[0]` matches a trusted consortium root.
   - `publicSignals[1]` (nullifier) is not already spent.
   - Groth16 pairing verification passes against `build/anonymous_reporter_vkey.json`.
   - Valid entries are appended to `data/node_ledger.json` (SHA-256 hash-chained), ingested into the threat graph, processed by `soar/playbook_runner.js`, published via SSE (`P2P_THREAT_SYNCED`), and relayed.
4. **Canonical Multi-Node Consortium Ordering:** When `node_state.json` contains a shared ordered `consortiumMembers` list matching the node's local commitment, `node/threat_node.js` derives the exact same Merkle root across all participating nodes while each node keeps only its own secret key.

---

## 5. Measured Verification & Runtime Characteristics

Measured on `Intel(R) Core(TM) i7-8650U CPU @ 1.90GHz`, `7.9 GB RAM`, `Node.js v24.16.0` (Windows):

- **Proof representation:** Groth16 BN128 proof consists of 3 curve points (`pi_a`, `pi_b`, `pi_c`; 256 bytes uncompressed binary; JSON-serialized over HTTP/WebSocket).
- **Local verification latency:** Observed at `34–96 ms` for `anonymous_reporter` and `blind_ioc_match` during audit and live dual-node verification runs.
- **Single-node proof synthesis:** Observed at `~0.5–2.5 s` depending on circuit and concurrent system load (`885 ms` for `anonymous_reporter`, `496 ms` for `blind_ioc_match` in the latest audit run).
- **Two-node P2P gossip end-to-end verification:** Observed at `881 ms` on the receiving peer during the recorded dual-node demo (`docs/demo/live_2node_p2p_demo.mp4`), and `49–55 ms` inside the 3-node in-process cluster test.
- **ML-DSA-87 attestation:** Observed at `3 ms` sign / `2 ms` verify in `scripts/test_pqc_hybrid.js`.

Full suite-by-suite timings are recorded in [`AUDIT_REPORT.md`](AUDIT_REPORT.md).

---

## 6. Market Context & Practical Positioning

Organizations do not adopt zero-knowledge CTI in a vacuum. Mature ecosystems already exist around **MISP**, **OpenCTI**, **OASIS STIX/TAXII 2.1**, **TLP 2.0**, and sector **ISACs** (e.g., FS-ISAC, H-ISAC). Those platforms solve operational distribution, enrichment, and legal trust frameworks well, but rely on policy enforcement to keep submitter identity private.

Cryptographic approaches like NexusThreatNet are most useful as an **interoperable privacy layer** alongside—not replacing—existing SOC workflows:

- Where legal counsel restricts attribution during an active breach investigation.
- Where blind intersection queries (`blind_ioc_match`) reduce sensitivity of outbound hunting checks.
- Where verifiable patch attestations reduce disclosure surface during third-party audits.

Practical adoption still requires institutional governance: multi-party Powers of Tau ceremonies, hardware KMS/HSM custody, legal safe-harbor alignment, and mixnet/relay transport if network-level anonymity is required.
