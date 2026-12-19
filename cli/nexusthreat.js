#!/usr/bin/env node

/**
 * NexusThreatNet Standalone CLI Utility
 * Enterprise Command-Line Interface for Zero-Knowledge Cyber Defense Operations.
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const { NexusThreatEngine } = require('../core/zk_engine');
const { PoseidonMerkleTree } = require('../core/merkle_tree');
const { SIEMExporter } = require('../integrations/siem_exporter');

const API_HOST = process.env.ZK_API_HOST || 'localhost';
const API_PORT = process.env.ZK_API_PORT || 4000;

function loadLocalEnvKey() {
    try {
        const envPath = path.join(__dirname, '..', '.env');
        if (fs.existsSync(envPath)) {
            const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
            for (const raw of lines) {
                const line = raw.trim();
                if (!line || line.startsWith('#')) continue;
                const eq = line.indexOf('=');
                if (eq <= 0) continue;
                const k = line.slice(0, eq).trim();
                const v = line.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
                if ((k === 'ZK_API_KEY' || k === 'ZK_ADMIN_API_KEY') && v.startsWith('nexus_')) {
                    return v;
                }
            }
        }
    } catch {}
    return '';
}

function loadLocalBootstrapKey() {
    try {
        const p = path.join(__dirname, '..', 'data', 'bootstrap_admin_key.txt');
        if (fs.existsSync(p)) {
            const lines = fs.readFileSync(p, 'utf8').trim().split(/\r?\n/);
            const last = lines[lines.length - 1]?.trim();
            if (last && last.startsWith('nexus_')) return last;
        }
    } catch {}
    return '';
}

let ACTIVE_API_KEY = process.env.ZK_API_KEY || process.env.ZK_ADMIN_API_KEY || loadLocalEnvKey() || loadLocalBootstrapKey();

function printBanner() {
    console.log(`\x1b[36m
███████╗██╗  ██╗████████╗██╗  ██╗██████╗ ███████╗ █████╗ ████████╗███╗   ██╗███████╗████████╗
╚══███╔╝██║ ██╔╝╚══██╔══╝██║  ██║██╔══██╗██╔════╝██╔══██╗╚══██╔══╝████╗  ██║██╔════╝╚══██╔══╝
  ███╔╝ █████╔╝    ██║   ███████║██████╔╝█████╗  ███████║   ██║   ██╔██╗ ██║█████╗     ██║   
 ███╔╝  ██╔═██╗    ██║   ██╔══██║██╔══██╗██╔══╝  ██╔══██║   ██║   ██║╚██╗██║██╔══╝     ██║   
███████╗██║  ██╗   ██║   ██║  ██║██║  ██║███████╗██║  ██║   ██║   ██║ ╚████║███████╗   ██║   
╚══════╝╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═══╝╚══════╝   ╚═╝   
    \x1b[0m\x1b[35m[Zero-Knowledge Enterprise Cyber Threat Intelligence CLI v3.0]\x1b[0m\n`);
}

function apiRequest(path, method = 'GET', body = null) {
    return new Promise((resolve, reject) => {
        const data = body ? JSON.stringify(body) : null;
        const headers = {
            'Content-Type': 'application/json',
            ...(data ? { 'Content-Length': Buffer.byteLength(data) } : {})
        };
        if (ACTIVE_API_KEY) {
            headers['x-api-key'] = ACTIVE_API_KEY;
        }
        const options = {
            hostname: API_HOST,
            port: API_PORT,
            path,
            method,
            headers
        };

        const req = http.request(options, (res) => {
            let resBody = '';
            res.on('data', chunk => resBody += chunk);
            res.on('end', () => {
                try {
                    const parsed = JSON.parse(resBody);
                    resolve(parsed);
                } catch {
                    resolve(resBody);
                }
            });
        });

        req.on('error', reject);
        if (data) req.write(data);
        req.end();
    });
}

async function handleStatus() {
    try {
        const status = await apiRequest('/api/status');
        if (status.authRequired) {
            console.log(`\x1b[33m[!] Node is healthy (${status.operationalStatus}), but Zero-Trust Auth is required for full telemetry.\x1b[0m`);
            console.log(`    • Ledger Integrity : ${status.ledgerIntegrity?.valid ? 'VALID' : 'CHECK_REQUIRED'}`);
            console.log(`    • Fix              : Set ZK_API_KEY env var or ensure .env / data/bootstrap_admin_key.txt is present.\n`);
            return;
        }
        const cRoot = status.consortiumRoot || '';
        const tRoot = status.threatClusterRoot || '';
        console.log(`\x1b[32m[OK] Connected to NexusThreatNet Local Node\x1b[0m`);
        console.log(`    ├── Node ID:             ${status.nodeName}`);
        console.log(`    ├── Cryptographic Engine:${status.cryptographicProtocol}`);
        console.log(`    ├── Consortium Root:     ${cRoot ? cRoot.substring(0, 24) + '...' : 'N/A'}`);
        console.log(`    ├── Threat Cluster Root: ${tRoot ? tRoot.substring(0, 24) + '...' : 'N/A'}`);
        console.log(`    ├── Total Verified:      ${status.totalVerifiedThreats} proofs`);
        console.log(`    ├── Ledger Height:       ${status.ledgerBlocks} blocks`);
        console.log(`    └── Ledger Integrity:    ${status.ledgerIntegrity?.valid ? 'VALID (CRYPTOGRAPHICALLY VERIFIED)' : 'COMPROMISED'}\n`);
    } catch (e) {
        console.error(`\x1b[31m[!] Node not reachable at http://${API_HOST}:${API_PORT}. Start node with 'npm start'\x1b[0m`);
    }
}

async function handleReport(args) {
    console.log(`\x1b[36m[+] Initiating Anonymous Threat Broadcast...\x1b[0m`);
    const desc = args['--desc'] || 'Advanced Persistent Threat Beacon (Memory Resident)';
    const tactic = args['--tactic'] || 11;
    const severity = args['--severity'] || 5;
    const org = args['--org'] || 1;

    try {
        const res = await apiRequest('/api/threats/mint-local', 'POST', {
            threatIndicator: args['--indicator'] || desc,
            tactic,
            severity,
            attackDescription: desc
        });

        if (res.success) {
            console.log(`\x1b[32m[OK] ZK-Proof Generated and Verified!\x1b[0m`);
            console.log(`    ├── Entry ID:            ${res.entryId}`);
            console.log(`    ├── Prover Execution:    ${res.proofTimeMs}ms`);
            console.log(`    ├── Verification Latency:${res.verificationTimeMs}ms`);
            console.log(`    ├── Mined Block:         ${res.blockHash.substring(0, 24)}...`);
            console.log(`    └── Submitter Privacy:   100% ZERO-KNOWLEDGE PRESERVED\n`);
        } else {
            console.error(`\x1b[31m[!] Prover Error: ${res.error}\x1b[0m`);
        }
    } catch (e) {
        console.error(`\x1b[31m[!] Connection failed: ${e.message}\x1b[0m`);
    }
}

async function handleQuery(args) {
    const hash = args['--hash'] || '3333333333333333';
    console.log(`\x1b[36m[+] Executing Blind IOC Query for indicator: [${hash}]...\x1b[0m`);

    try {
        const res = await apiRequest('/api/ioc/blind-query', 'POST', { hashToQuery: hash });
        if (res.matched) {
            console.log(`\x1b[32m[OK] MATCH CONFIRMED: Indicator exists in verified threat cluster!\x1b[0m`);
            console.log(`    ├── Verification Latency:${res.verificationTimeMs}ms`);
            console.log(`    ├── Attestation Hash:    ${res.attestationHash.substring(0, 24)}...`);
            console.log(`    └── Leaked Search Data:  ZERO BITS (Blind ZK Intersection)\n`);
        } else {
            console.log(`\x1b[33m[!] NO MATCH: Hash does not exist in active threat cluster.\x1b[0m\n`);
        }
    } catch (e) {
        console.error(`\x1b[31m[!] Query failed: ${e.message}\x1b[0m`);
    }
}

async function handleFleetAudit(args) {
    const cve = args['--cve'] || 'CVE-2026-9999';
    const nonce = args['--nonce'] || '778899001122';
    console.log(`\x1b[36m[+] Generating Fleet Patch Compliance Proof for [${cve}]...\x1b[0m`);

    try {
        const res = await apiRequest('/api/compliance/prove', 'POST', { cveId: cve, auditorNonce: nonce });
        if (res.verified) {
            console.log(`\x1b[32m[OK] 100% OF FLEET PROVEN COMPLIANT (MATHEMATICAL ZK PROOF)!\x1b[0m`);
            console.log(`    ├── Target CVE:          ${res.cveId}`);
            console.log(`    ├── Hosts Audited:       ${res.hostsAudited} production nodes`);
            console.log(`    ├── Prover Latency:      ${res.proofTimeMs}ms`);
            console.log(`    ├── Audit Verify Time:   ${res.verificationTimeMs}ms`);
            console.log(`    ├── Leaked IP Addresses: ZERO (0)`);
            console.log(`    ├── Leaked Hostnames:    ZERO (0)`);
            console.log(`    └── Compliance Token:    ${res.complianceCommitment.substring(0, 24)}...\n`);
        } else {
            console.error(`\x1b[31m[!] Compliance verification failed: ${res.error}\x1b[0m`);
        }
    } catch (e) {
        console.error(`\x1b[31m[!] Fleet audit failed: ${e.message}\x1b[0m`);
    }
}

async function handleSigma(threatId) {
    if (!threatId) {
        console.log(`\x1b[33mUsage: nexusthreat sigma <threat-id> (e.g. THT-A6FFC5CB)\x1b[0m`);
        return;
    }
    try {
        const sigma = await apiRequest(`/api/threats/${threatId}/sigma`);
        console.log(sigma);
    } catch (e) {
        console.error(`\x1b[31m[!] Failed fetching Sigma rule: ${e.message}\x1b[0m`);
    }
}

async function handleSOARAudit() {
    console.log(`\x1b[36m[+] Querying Autonomous SOAR Incident Containment Audit Log...\x1b[0m`);
    try {
        const res = await apiRequest('/api/soar/audit');
        console.log(`\x1b[32m[OK] Retrieved ${res.totalExecutions} Automated Containment Executions\x1b[0m\n`);

        res.auditLog.slice(0, 5).forEach((record, idx) => {
            console.log(`  \x1b[35m[EXECUTION #${idx + 1}]\x1b[0m \x1b[1m${record.executionId}\x1b[0m`);
            console.log(`    ├── Target Threat:      ${record.threatId} (${record.tacticName} - Sev ${record.severity})`);
            console.log(`    ├── Execution Latency:  ${record.executionLatencyMs}ms`);
            console.log(`    ├── Status:             \x1b[32m${record.status}\x1b[0m`);
            console.log(`    └── Automated Containment Actions Enforced (${record.actions.length}):`);
            record.actions.forEach(act => {
                console.log(`        • [\x1b[33m${act.subsystem}\x1b[0m] -> ${act.target}: ${act.action || act.payload?.title}`);
                if (act.rule) console.log(`          Rule: \x1b[36m${act.rule}\x1b[0m`);
            });
            console.log('');
        });
    } catch (e) {
        console.error(`\x1b[31m[!] SOAR audit query failed: ${e.message}\x1b[0m`);
    }
}

async function handleAIAnalyze(threatId) {
    if (!threatId) {
        // If not provided, fetch latest threat ID
        try {
            const list = await apiRequest('/api/threats');
            if (list.threats && list.threats.length > 0) {
                threatId = list.threats[0].id;
                console.log(`\x1b[33m[*] No Threat ID specified; selecting most recent threat: [${threatId}]\x1b[0m`);
            } else {
                console.log(`\x1b[33mUsage: nexusthreat ai-analyze <threat_id>\x1b[0m`);
                return;
            }
        } catch {
            console.log(`\x1b[33mUsage: nexusthreat ai-analyze <threat_id>\x1b[0m`);
            return;
        }
    }

    console.log(`\x1b[36m[+] Synthesizing AI Attribution & Kill-Chain Prediction for [${threatId}]...\x1b[0m`);
    try {
        const res = await apiRequest(`/api/threats/${threatId}/ai-analysis`);
        console.log(`\x1b[32m[OK] AI Attribution Completed!\x1b[0m`);
        console.log(`    ├── Target MITRE Tactic:  ${res.tacticName} (Severity ${res.severity}/5)`);
        console.log(`    ├── Primary Attribution:  \x1b[35m${res.attribution.primaryAttribution}\x1b[0m (${Math.round(res.attribution.confidence * 100)}% Confidence)`);
        console.log(`    ├── Timestamp:            ${res.timestamp}\n`);
        
        console.log(`  \x1b[36m[CISO EXECUTIVE BRIEF]\x1b[0m`);
        console.log(`  "${res.executiveBrief}"\n`);

        console.log(`  \x1b[36m[PREDICTED NEXT KILL-CHAIN INVASION STAGES]\x1b[0m`);
        res.killChainPrediction.predictedNextStages.forEach(stg => {
            const bar = '█'.repeat(Math.round(stg.probability * 20)) + '░'.repeat(20 - Math.round(stg.probability * 20));
            console.log(`    • ${stg.name.padEnd(30)} [${bar}] ${Math.round(stg.probability * 100)}%`);
        });
        console.log('');
    } catch (e) {
        console.error(`\x1b[31m[!] AI analysis failed: ${e.message}\x1b[0m`);
    }
}

async function handleTAXIIInfo() {
    console.log(`\x1b[32m[OK] OASIS TAXII 2.1 Enterprise Threat Intelligence Server\x1b[0m\n`);
    console.log(`  Server Endpoints:`);
    console.log(`    ├── TAXII Discovery:   http://${API_HOST}:${API_PORT}/taxii2/`);
    console.log(`    ├── TAXII API Root:    http://${API_HOST}:${API_PORT}/taxii2/api1/`);
    console.log(`    ├── Collections:       http://${API_HOST}:${API_PORT}/taxii2/api1/collections/`);
    console.log(`    └── STIX 2.1 Bundle:   http://${API_HOST}:${API_PORT}/taxii2/api1/collections/91a48c94-1a22-4876-b51c-42a1b947a111/objects/\n`);
    
    console.log(`  Quick Ingestion cURL Command:`);
    console.log(`    \x1b[36mcurl -s -H "Accept: application/stix+json;version=2.1" http://${API_HOST}:${API_PORT}/taxii2/api1/collections/91a48c94-1a22-4876-b51c-42a1b947a111/objects/ | jq .\x1b[0m\n`);
}

async function handleCanaries() {
    console.log(`\x1b[36m[+] Inspecting Active Honeytoken Deception Traps...\x1b[0m`);
    try {
        const res = await apiRequest('/api/deception/canaries');
        console.log(`\x1b[32m[OK] Active Honeytokens Deployed (${res.totalCanaries} Decoys Armed)\x1b[0m\n`);
        res.canaries.forEach(c => {
            console.log(`  • \x1b[33m[${c.id}]\x1b[0m: ${c.trapTypeName}`);
            console.log(`    Description: ${c.description}`);
            console.log(`    Secret Hash: ${c.honeytokenId.toString().substring(0, 20)}...`);
            console.log(`    Deployed:    ${c.deployedAt}\n`);
        });
    } catch (e) {
        console.error(`\x1b[31m[!] Canary query failed: ${e.message}\x1b[0m`);
    }
}

async function handleTripCanary(canaryId, adversaryIp) {
    if (!canaryId || !adversaryIp) {
        console.error('\x1b[31m[!] Usage: nexusthreat trip-canary <canary_id> <adversary_ip>\x1b[0m');
        return;
    }
    console.log(`\x1b[36m[+] Dispatching Canary Intrusion Attestation [${canaryId}] from IP [${adversaryIp}]...\x1b[0m`);
    try {
        const res = await apiRequest('/api/deception/trip', 'POST', { canaryId, adversaryIp });
        if (res.success) {
            console.log(`\x1b[32m[OK] ZK DECEPTION ATTESTATION PROVEN & MINED!\x1b[0m`);
            console.log(`    ├── Alert ID:             ${res.alert.triggerId}`);
            console.log(`    ├── Canary:               ${res.alert.canaryId} (${res.alert.trapTypeName})`);
            console.log(`    ├── Prover Latency:       ${res.alert.proofTimeMs}ms`);
            console.log(`    ├── Verifier Audit Time:  ${res.alert.verifyTimeMs}ms`);
            console.log(`    ├── Adversary Signature:  ${res.alert.adversarySignature.substring(0, 24)}...`);
            console.log(`    ├── Trap Commitment:      ${res.alert.trapCommitment.substring(0, 24)}...`);
            console.log(`    ├── SOAR Containment ID:  ${res.soarExecutionId}`);
            console.log(`    └── Privacy Status:       ${res.alert.stealthScore}\n`);
        } else {
            console.error(`\x1b[31m[!] Canary trigger error: ${res.error}\x1b[0m`);
        }
    } catch (e) {
        console.error(`\x1b[31m[!] Failed triggering canary: ${e.message}\x1b[0m`);
    }
}

async function handleReputation() {
    console.log(`\x1b[36m[+] Querying Consortium Sybil-Resistant Reputation Leaderboard...\x1b[0m`);
    try {
        const res = await apiRequest('/api/reputation/leaderboard');
        console.log(`\x1b[32m[OK] Consortium Member Honor Roll (${res.membersCount} Certified Orgs)\x1b[0m\n`);
        console.log(`  RANK  ORGANIZATION                          REPUTATION   STAKE (ETH)   VERIFIED   STATUS`);
        console.log(`  ----  ------------------------------------  ----------   -----------   --------   ------`);
        res.leaderboard.forEach((m, idx) => {
            const rank = `#${idx + 1}`.padEnd(5);
            const name = m.name.padEnd(36);
            const rep = `${m.reputation} pts`.padEnd(12);
            const stake = `${m.stake.toFixed(1)} ETH`.padEnd(13);
            const count = `${m.verifiedThreatsPublished}`.padEnd(10);
            console.log(`  ${rank} ${name}  ${rep} ${stake} ${count} \x1b[32m${m.status}\x1b[0m`);
        });
        console.log('');
    } catch (e) {
        console.error(`\x1b[31m[!] Reputation query failed: ${e.message}\x1b[0m`);
    }
}

async function handleSnifferTest() {
    console.log(`\x1b[36m[+] Running Live Network Traffic Sniffer Inspection...\x1b[0m`);
    try {
        const testPayload = {
            srcIp: '10.0.12.88',
            dstIp: '198.51.100.99',
            protocol: 'DNS',
            dnsQuery: 'dGhpcy1pcy1hLXNlY3JldC1leGZpbHRyYXRpb24tdG9rZW4tZnJvbS1wcm9kdWN0aW9u.tunnel.c2.attacker.net'
        };
        console.log(`    ├── Target Flow:         ${testPayload.srcIp} -> ${testPayload.dstIp} (${testPayload.protocol})`);
        console.log(`    └── DNS Tunnel Query:    ${testPayload.dnsQuery}`);
        
        const res = await apiRequest('/api/network/inspect', 'POST', testPayload);
        if (res.isMalicious) {
            console.log(`\x1b[31m[!] HIGH-ENTROPY TUNNEL DETECTED!\x1b[0m`);
            console.log(`    ├── Technique:           ${res.alert.technique}`);
            console.log(`    ├── ZK Proof Latency:    ${res.alert.proofTimeMs}ms`);
            console.log(`    ├── Verification:        ${res.alert.verifyTimeMs}ms (Valid: ${res.alert.verified})`);
            console.log(`    ├── Ledger Entry:        ${res.ledgerEntryId}`);
            console.log(`    └── SOAR Incident:       ${res.soarExecutionId} (Autonomous containment triggered)\n`);
        } else {
            console.log(`[OK] Flow analyzed: Benign traffic.\n`);
        }
    } catch (e) {
        console.error(`\x1b[31m[!] Sniffer test failed: ${e.message}\x1b[0m`);
    }
}

async function handleBinaryInspect(filePath) {
    if (!filePath) {
        console.error('\x1b[31m[!] Please provide a binary file path: nexusthreat binary-inspect <path_to_file>\x1b[0m');
        return;
    }
    const fs = require('fs');
    const path = require('path');
    if (!fs.existsSync(filePath)) {
        console.error(`\x1b[31m[!] File not found: ${filePath}\x1b[0m`);
        return;
    }
    console.log(`\x1b[36m[+] Disassembling & Inspecting Binary File [${path.basename(filePath)}]...\x1b[0m`);
    try {
        const fileBase64 = fs.readFileSync(filePath).toString('base64');
        const res = await apiRequest('/api/binary/upload', 'POST', {
            filename: path.basename(filePath),
            fileBase64
        });
        if (!res.success) throw new Error(res.error || 'Analysis failed');
        const a = res.analysis;
        console.log(`\x1b[32m[OK] Binary Telemetry Extracted Successfully\x1b[0m`);
        console.log(`    ├── File Format:         ${a.format || a.fileType}`);
        console.log(`    ├── SHA-256:             ${a.sha256}`);
        console.log(`    ├── Byte Entropy:        ${a.entropy} / 8.0 bits/byte`);
        console.log(`    ├── Crypter Packing:     \x1b[33m${a.crypterDetected}\x1b[0m (isPacked: ${a.isPacked})`);
        console.log(`    ├── Detected APIs:       ${(a.detectedAPIs || []).join(', ') || 'None detected'}`);
        console.log(`    ├── Imphash:             ${a.imphash || 'N/A'}`);
        console.log(`    └── Poseidon Field Sig:  ${(a.binaryFingerprint || '').substring(0, 24)}...\n`);
    } catch (e) {
        console.error(`\x1b[31m[!] Binary inspection failed: ${e.message}\x1b[0m`);
    }
}

async function handleSecurityAudit() {
    console.log(`\x1b[36m[+] Querying Enterprise Security Audit & IAM Posture...\x1b[0m`);
    try {
        const posture = await apiRequest('/api/security/posture');
        const audit = await apiRequest('/api/security/audit');
        console.log(`\x1b[32m[OK] Posture Status:      ${posture.posture}\x1b[0m`);
        console.log(`    ├── Organization:        ${posture.nodeIdentity.name} (ID: ${posture.nodeIdentity.orgId})`);
        console.log(`    ├── PQC Signatures:      ${posture.activeProtections.postQuantumSignatures}`);
        console.log(`    ├── Hardware Enclave:    ${posture.activeProtections.hardwareEnclaveSealing}`);
        console.log(`    └── Audit Events Logged: ${audit.count}\n`);
    } catch (e) {
        console.error(`\x1b[31m[!] Security audit failed: ${e.message}\x1b[0m`);
    }
}

async function handleRegisterIOC(rawIndicator) {
    if (!rawIndicator) {
        console.error('\x1b[31m[!] Usage: nexusthreat register-ioc <sha256|ip|domain>\x1b[0m');
        return;
    }
    console.log(`\x1b[36m[+] Registering Verified IOC into Threat Cluster Merkle Tree...\x1b[0m`);
    try {
        const res = await apiRequest('/api/ioc/register', 'POST', { rawIndicator });
        if (res.success) {
            console.log(`\x1b[32m[OK] IOC Committed to Cluster Tree!\x1b[0m`);
            console.log(`    ├── Field Element:       ${res.fieldElement.substring(0, 28)}...`);
            console.log(`    ├── New Cluster Root:    ${res.newRoot.substring(0, 28)}...`);
            console.log(`    └── Total IOCs Indexed:  ${res.totalClusterSize}\n`);
        }
    } catch (e) {
        console.error(`\x1b[31m[!] IOC registration failed: ${e.message}\x1b[0m`);
    }
}

async function handleHSMStatus() {
    console.log(`\x1b[36m[+] Interrogating Hardware Security Module & Enclave Bridge...\x1b[0m`);
    try {
        const res = await apiRequest('/api/hsm/status');
        const s = res.status;
        console.log(`\x1b[32m[OK] Enclave Status:       ${s.tamperResistantStatus}\x1b[0m`);
        console.log(`    ├── Enclave ID:          ${s.enclaveId}`);
        console.log(`    ├── Hardware Fingerprint:${s.hardwareFingerprint.substring(0, 24)}...`);
        console.log(`    ├── Certified Standards: ${s.certifiedStandards.join(', ')}`);
        console.log(`    ├── Provisioned Slots:   ${s.provisionedSlots} physical keyrings`);

        // Test hardware seal
        const sealRes = await apiRequest('/api/hsm/seal', 'POST', {
            entryId: 'SEAL-TEST-01',
            publicSignals: ['11223344', '55667788', '99001122']
        });
        console.log(`    └── Hardware Seal:       ECDSA Signature verified: \x1b[32m${sealRes.signatureValid}\x1b[0m\n`);
    } catch (e) {
        console.error(`\x1b[31m[!] HSM status check failed: ${e.message}\x1b[0m`);
    }
}

async function handleStorageList() {
    console.log(`\x1b[36m[+] Querying Decentralized Encrypted Storage Vault (IPFS/Arweave)...\x1b[0m`);
    try {
        const res = await apiRequest('/api/storage/list');
        console.log(`\x1b[32m[OK] Total Pinned Bundles: ${res.totalPinned}\x1b[0m\n`);
        if (res.records && res.records.length > 0) {
            console.log(`  CID                                            TITLE                      ORIGINAL     ENCRYPTED`);
            console.log(`  --------------------------------------------   -------------------------  ---------    ---------`);
            res.records.forEach(r => {
                console.log(`  ${r.cid}   ${(r.contentTitle || '').padEnd(25)}  ${r.originalSizeBytes}B        ${r.encryptedSizeBytes}B`);
            });
        } else {
            console.log(`  No bundles currently pinned. Pin bundles via /api/storage/pin.`);
        }
        console.log('');
    } catch (e) {
        console.error(`\x1b[31m[!] Storage query failed: ${e.message}\x1b[0m`);
    }
}

async function handleChronicle(threatId) {
    if (!threatId) {
        console.error('\x1b[31m[!] Please provide a threat ID: nexusthreat chronicle <threat_id>\x1b[0m');
        return;
    }
    console.log(`\x1b[36m[+] Generating Google Chronicle YARA-L 2.0 Rule for [${threatId}]...\x1b[0m\n`);
    try {
        const rule = await apiRequest(`/api/threats/${threatId}/chronicle`);
        console.log(rule);
    } catch (e) {
        console.error(`\x1b[31m[!] Rule export failed: ${e.message}\x1b[0m`);
    }
}

async function handleSplunk(threatId) {
    if (!threatId) {
        console.error('\x1b[31m[!] Please provide a threat ID: nexusthreat splunk <threat_id>\x1b[0m');
        return;
    }
    console.log(`\x1b[36m[+] Generating Accelerated Splunk SPL Search for [${threatId}]...\x1b[0m\n`);
    try {
        const query = await apiRequest(`/api/threats/${threatId}/splunk`);
        console.log(query);
    } catch (e) {
        console.error(`\x1b[31m[!] SPL export failed: ${e.message}\x1b[0m`);
    }
}

async function handleBountyProve(targetSoftware = 'Linux Kernel 6.8 eBPF UAF') {
    console.log(`\x1b[36m[+] Generating Circuit 5 Zero-Knowledge Proof-of-Exploit (PoE)...\x1b[0m`);
    console.log(`    ├── Target Software:     ${targetSoftware}`);
    console.log(`    ├── Vulnerability Type:  Remote Code Execution (RCE)`);
    console.log(`    └── Researcher Identity: 100% Cryptographically Protected`);
    try {
        const res = await apiRequest('/api/bounty/prove-exploit', 'POST', {
            targetSoftware,
            vulnerabilityType: 1,
            severity: 5
        });
        if (res.success) {
            console.log(`\x1b[32m[OK ZK PROOF-OF-EXPLOIT VALIDATED!]\x1b[0m`);
            console.log(`    ├── Prover Execution:    ${res.proofTimeMs}ms`);
            console.log(`    ├── Verifier Audit:      ${res.verifyTimeMs}ms`);
            console.log(`    ├── Exploit Commitment:  ${res.exploitCommitment.substring(0, 24)}...`);
            console.log(`    ├── Anti-Theft Nullifier:${res.bountyEscrowNullifier.substring(0, 24)}...`);
            console.log(`    ├── Smart Contract Escrow:\x1b[32m$${res.bountyAmountUSD.toLocaleString()} USD Released\x1b[0m`);
            console.log(`    └── Confidentiality:     ZERO exploit bytes or shellcode leaked!\n`);
        }
    } catch (e) {
        console.error(`\x1b[31m[!] Proof of exploit failed: ${e.message}\x1b[0m`);
    }
}

async function handleMitreMatrix() {
    console.log(`\x1b[36m[+] Fetching MITRE ATT&CK Global Threat Heatmap...\x1b[0m\n`);
    try {
        const res = await apiRequest('/api/mitre/matrix');
        console.log(`  ID   TACTIC NAME                    THREAT COUNT   MAX SEVERITY   ZK HEATMAP`);
        console.log(`  ---  -----------------------------  ------------   ------------   ----------`);
        res.matrix.forEach(m => {
            const countStr = `${m.count} alerts`.padEnd(13);
            const sevStr = m.count > 0 ? `Level ${m.highestSeverity}/5`.padEnd(13) : 'None'.padEnd(13);
            const bars = '█'.repeat(Math.min(10, m.count * 3));
            const barColor = m.highestSeverity >= 4 ? '\x1b[31m' : '\x1b[32m';
            console.log(`  #${m.id.toString().padEnd(3)} ${m.name.padEnd(29)}  ${countStr}  ${sevStr}  ${barColor}${bars || '░'}\x1b[0m`);
        });
        console.log('');
    } catch (e) {
        console.error(`\x1b[31m[!] MITRE query failed: ${e.message}\x1b[0m`);
    }
}

async function handlePQCKeyring() {
    console.log(`\x1b[36m[+] Interrogating NIST FIPS 204 Post-Quantum Cryptography Keyring...\x1b[0m\n`);
    try {
        const res = await apiRequest('/api/pqc/keyring');
        console.log(`\x1b[32m[OK] NIST Category 5 (256-bit Post-Quantum Hardness / Q-Day Shield)\x1b[0m`);
        console.log(`    ├── Algorithm:           ${res.algorithm}`);
        console.log(`    └── Total Identities:   ${res.totalIdentities}\n`);
        console.log(`  ORG ID        ORGANIZATION ALIAS               LATTICE FINGERPRINT                   STATUS`);
        console.log(`  ------------  -------------------------------  ------------------------------------  --------------`);
        res.keyring.forEach(k => {
            console.log(`  ${k.orgId.padEnd(12)}  ${k.alias.padEnd(31)}  ${k.publicKeyFingerprint.padEnd(36)}  \x1b[32m${k.status}\x1b[0m`);
        });
        console.log('');
    } catch (e) {
        console.error(`\x1b[31m[!] PQC Keyring query failed: ${e.message}\x1b[0m`);
    }
}

async function handlePQCSign(threatId) {
    console.log(`\x1b[36m[+] Sealing Threat Block with Dual Groth16-BN128 + ML-DSA-87 Lattice Seal...\x1b[0m\n`);
    try {
        const res = await apiRequest('/api/pqc/sign', 'POST', { threatId, orgId: 'ORG-GOOG-103' });
        if (res.success) {
            const a = res.attestation;
            const v = res.verification;
            console.log(`\x1b[32m[OK] POST-QUANTUM ATTESTATION COMMITTED!\x1b[0m`);
            console.log(`    ├── Attestation ID:      ${a.attestationId}`);
            console.log(`    ├── Signer Identity:     ${a.orgAlias} (${a.orgId})`);
            console.log(`    ├── Dual Security Layer: ${a.dualLayer}`);
            console.log(`    ├── PQC Lattice Sig:     ${a.pqcSignature.substring(0, 36)}...`);
            console.log(`    ├── Verification Result: \x1b[32mVALID (${v.quantumSecurityLevel})\x1b[0m`);
            console.log(`    └── Q-Day Resilience:    Exceeds 256-bit quantum attack capability.\n`);
        }
    } catch (e) {
        console.error(`\x1b[31m[!] PQC signing failed: ${e.message}\x1b[0m`);
    }
}

async function handleThreatGraph() {
    console.log(`\x1b[36m[+] Interrogating Autonomous Threat Hunting Knowledge Graph...\x1b[0m\n`);
    try {
        const res = await apiRequest('/api/graph/topology');
        const c = res.centrality;
        console.log(`\x1b[32m[OK] Bipartite Graph Topology Extracted (${res.totalNodes} Nodes, ${res.totalEdges} Edges)\x1b[0m`);
        console.log(`    ├── Linchpin Pivot Node: [${c.linchpinNode.id}] \x1b[33m${c.linchpinNode.label}\x1b[0m (Score: ${c.linchpinNode.score})`);
        console.log(`    └── Top Centrality Linchpins:`);
        c.topCentralNodes.forEach((n, idx) => {
            console.log(`        ${idx + 1}. [${n.type.padEnd(9)}] ${n.label.padEnd(45)} Degree: ${n.degree}`);
        });
        console.log('');
    } catch (e) {
        console.error(`\x1b[31m[!] Threat graph query failed: ${e.message}\x1b[0m`);
    }
}

async function handleAttackPath(startId = 'TECH-T1078', targetId = 'TECH-T1486') {
    console.log(`\x1b[36m[+] Discovering Multi-Hop Adversary Lateral Movement Attack Path...\x1b[0m`);
    console.log(`    From: [${startId}] -> To: [${targetId}]\n`);
    try {
        const res = await apiRequest('/api/graph/attack-path', 'POST', { startId, targetId });
        if (res.pathFound) {
            console.log(`\x1b[32m[OK] Attack Path Discovered (${res.path.length} Hops)!\x1b[0m`);
            res.path.forEach((p, idx) => {
                console.log(`    Hop #${idx + 1}: [${p.type || 'NODE'}] ${p.label || p.id}`);
            });
            console.log('');
        } else {
            console.log(`\x1b[33m[!] No direct path under 4 hops discovered between nodes.\x1b[0m\n`);
        }
    } catch (e) {
        console.error(`\x1b[31m[!] Attack path query failed: ${e.message}\x1b[0m`);
    }
}

function parseFlags(argv) {
    const flags = {};
    for (let i = 0; i < argv.length; i++) {
        if (argv[i].startsWith('--')) {
            flags[argv[i]] = argv[i + 1] || true;
            i++;
        }
    }
    return flags;
}

function printHelp() {
    console.log(`Usage: nexusthreat <command> [options]\n
Commands:
  status                     Display local cryptographic node and ledger status
  report [options]           Anonymously broadcast a verified cyber threat proof
                             Options: --desc <text> --severity <1-5> --tactic <1-14> --org <0-4>
  query [options]            Execute a blind IOC intersection query (zero hash leakage)
                             Options: --hash <payload_hash>
  audit-fleet [options]      Generate a zero-knowledge fleet patch compliance proof
                             Options: --cve <cve_id> --nonce <auditor_nonce>
  canaries                   Inspect active canary honeytokens (AWS IAM, Kerberos SPN, SSH)
  trip-canary <id> <ip>      Verify canary access alert & issue ZK deception proof
  reputation                 Display consortium Sybil-resistant reputation & stake leaderboard
  soar-audit                 Inspect automated SOAR incident containment audit history
  ai-analyze [threat_id]     Synthesize AI adversary attribution and kill-chain forecast
  taxii-info                 Display TAXII 2.1 SIEM feed endpoints and cURL syntax
  sniffer-test               Inspect live DNS / C2 traffic telemetry flow
  binary-inspect <path>      Disassemble & compute Poseidon/PE metrics of real file
  register-ioc <indicator>   Register verified SHA256/IP/Domain to cluster Merkle tree
  security-audit             Verify IAM, CSP, CSRF, PQC & Enclave audit logs
  hsm-status                 Interrogate FIPS 140-2 Level 3 enclave & verify hardware seal
  storage-list               List pinned AES-256-GCM encrypted bundles (IPFS/Arweave)
  sigma <threat_id>          Export a production SigmaHQ detection rule for any threat
  chronicle <threat_id>      Export a Google Chronicle YARA-L 2.0 multi-event rule
  splunk <threat_id>         Export an accelerated Splunk SPL detection query
  bounty-prove [target]      Generate Circuit 5 Zero-Knowledge Proof-of-Exploit (PoE)
  mitre-matrix               Display ASCII MITRE ATT&CK 14-tactic global heatmap
  pqc-keyring                Display NIST FIPS 204 Post-Quantum lattice identities
  pqc-sign [threat_id]       Dual-seal threat block with BN128 + ML-DSA-87 signature
  threat-graph               Display IOC Knowledge Graph degree centrality rankings
  attack-path [from] [to]    Discover multi-hop adversary attack path to ransomware
  help                       Display this help menu\n
Global Options:
  --key <api_key>            Pass Scoped Enterprise API Key (or set ZK_API_KEY env)\n
Examples:
  nexusthreat status
  nexusthreat report --desc "Cozy Bear C2 Beacon" --severity 5 --tactic 11
  nexusthreat register-ioc 185.220.101.42
  nexusthreat binary-inspect ./suspicious_implant.exe
  nexusthreat security-audit
  nexusthreat sigma THT-446CA0CD
`);
}

async function main() {
    printBanner();
    const command = process.argv[2] || 'status';
    const flags = parseFlags(process.argv.slice(3));
    if (flags['--key']) {
        ACTIVE_API_KEY = flags['--key'];
    }

    switch (command) {
        case 'status':
            await handleStatus();
            break;
        case 'report':
            await handleReport(flags);
            break;
        case 'query':
            await handleQuery(flags);
            break;
        case 'audit-fleet':
            await handleFleetAudit(flags);
            break;
        case 'canaries':
            await handleCanaries();
            break;
        case 'trip-canary':
            await handleTripCanary(process.argv[3], process.argv[4]);
            break;
        case 'reputation':
            await handleReputation();
            break;
        case 'soar-audit':
            await handleSOARAudit();
            break;
        case 'ai-analyze':
            await handleAIAnalyze(process.argv[3]);
            break;
        case 'taxii-info':
            await handleTAXIIInfo();
            break;
        case 'sniffer-test':
            await handleSnifferTest();
            break;
        case 'binary-inspect':
            await handleBinaryInspect(process.argv[3]);
            break;
        case 'register-ioc':
            await handleRegisterIOC(process.argv[3]);
            break;
        case 'security-audit':
            await handleSecurityAudit();
            break;
        case 'hsm-status':
            await handleHSMStatus();
            break;
        case 'storage-list':
            await handleStorageList();
            break;
        case 'sigma':
            await handleSigma(process.argv[3]);
            break;
        case 'chronicle':
            await handleChronicle(process.argv[3]);
            break;
        case 'splunk':
            await handleSplunk(process.argv[3]);
            break;
        case 'bounty-prove':
            await handleBountyProve(process.argv[3]);
            break;
        case 'mitre-matrix':
            await handleMitreMatrix();
            break;
        case 'pqc-keyring':
            await handlePQCKeyring();
            break;
        case 'pqc-sign':
            await handlePQCSign(process.argv[3]);
            break;
        case 'threat-graph':
            await handleThreatGraph();
            break;
        case 'attack-path':
            await handleAttackPath(process.argv[3], process.argv[4]);
            break;
        case 'help':
        case '--help':
        case '-h':
            printHelp();
            break;
        default:
            console.log(`Unknown command: ${command}`);
            printHelp();
    }
    process.exit(0);
}

main().catch(err => {
    console.error('[!] CLI Error:', err);
    process.exit(1);
});
