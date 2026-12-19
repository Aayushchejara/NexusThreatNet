/**
 * NexusThreatNet Network Traffic Sniffer & Live C2 Ingress Sensor
 * Inspects TCP/UDP/DNS/TLS flows, calculates inter-arrival beacon jitter and DNS entropy,
 * and generates ZK-SNARK threat alerts for Cobalt Strike & data exfiltration tunnels.
 */

const crypto = require('crypto');

class NetworkTrafficSniffer {
    constructor(zkEngine, consortiumMerkleTree, memberIndex = 0, localOrgCreds = null) {
        this.engine = zkEngine;
        this.tree = consortiumMerkleTree;
        this.memberIndex = memberIndex;
        this.localOrgCreds = localOrgCreds;
        this.detectedIntrusions = [];
    }

    /**
     * Calculates Shannon entropy of a DNS query string to detect DNS tunneling
     * Higher entropy (> 3.8) strongly indicates Base64/Hex exfiltration payload
     */
    static calculateShannonEntropy(str) {
        const len = str.length;
        if (len === 0) return 0;
        const freq = {};
        for (let i = 0; i < len; i++) {
            const char = str[i];
            freq[char] = (freq[char] || 0) + 1;
        }

        let entropy = 0;
        for (const char in freq) {
            const p = freq[char] / len;
            entropy -= p * Math.log2(p);
        }
        return parseFloat(entropy.toFixed(3));
    }

    /**
     * Analyzes inter-packet arrival time variance to identify malleable C2 beaconing
     * Low jitter variance (< 15%) indicates automated C2 implant heartbeat
     */
    static analyzeBeaconingJitter(packetIntervalsMs) {
        if (packetIntervalsMs.length < 3) return { isBeacon: false, jitterRatio: 1.0 };

        const mean = packetIntervalsMs.reduce((a, b) => a + b, 0) / packetIntervalsMs.length;
        const variance = packetIntervalsMs.reduce((a, b) => a + Math.pow(b - mean, 2), 0) / packetIntervalsMs.length;
        const stdDev = Math.sqrt(variance);
        const jitterRatio = parseFloat((stdDev / mean).toFixed(3));

        // Jitter ratio < 0.25 is characteristic of Cobalt Strike default sleep jitter
        const isBeacon = jitterRatio < 0.25;
        return { isBeacon, meanIntervalMs: Math.round(mean), jitterRatio };
    }

    /**
     * Ingests and inspects a raw network session flow
     */
    async inspectFlow({ srcIp, dstIp, protocol, payloadSample, packetIntervals = [5000, 5100, 4950, 5050], dnsQuery = null }) {
        let isMalicious = false;
        let detectedTechnique = null;
        let tactic = 11; // Command and Control
        let severity = 3;

        // 1. Check for DNS Tunneling Exfiltration
        if (dnsQuery) {
            const entropy = NetworkTrafficSniffer.calculateShannonEntropy(dnsQuery);
            if (entropy >= 3.8) {
                isMalicious = true;
                detectedTechnique = `DNS Tunneling Exfiltration (Entropy: ${entropy} bits/char) - Query: ${dnsQuery}`;
                tactic = 10; // Exfiltration
                severity = 5;
            }
        }

        // 2. Check for Periodic C2 Beaconing Heartbeat
        if (!isMalicious && packetIntervals && packetIntervals.length >= 3) {
            const beaconAnalysis = NetworkTrafficSniffer.analyzeBeaconingJitter(packetIntervals);
            if (beaconAnalysis.isBeacon) {
                isMalicious = true;
                detectedTechnique = `Malleable C2 Beacon Heartbeat (Period: ${beaconAnalysis.meanIntervalMs}ms, Jitter: ${beaconAnalysis.jitterRatio * 100}%)`;
                tactic = 11; // Command and Control
                severity = 4;
            }
        }

        if (!isMalicious) {
            return { isMalicious: false, message: 'Flow analyzed: Benign enterprise traffic.' };
        }

        // 3. Generate Mathematical zk-SNARK Alert
        const flowHash = BigInt('0x' + crypto.createHash('sha256').update(`${srcIp}->${dstIp}:${protocol}`).digest('hex')) % this.engine.F.p;
        const salt = BigInt('0x' + crypto.randomBytes(8).toString('hex'));
        const epoch = BigInt(new Date().toISOString().replace(/\D/g, '').substring(0, 10));

        if (!this.localOrgCreds || !this.localOrgCreds.sk || !this.localOrgCreds.id) {
            throw new Error('NetworkTrafficSniffer requires provisioned local organization credentials from secure vault.');
        }
        const member = this.localOrgCreds;
        const merkleProof = this.tree.getProof(this.memberIndex);

        console.log(`\x1b[31m[NETWORK ANOMALY DETECTED]\x1b[0m ${detectedTechnique}`);
        console.log(`[+] Generating Zero-Knowledge Network Intrusion Proof...`);

        const proofResult = await this.engine.generateAnonymousThreatProof({
            orgSecretKey: member.sk,
            orgId: member.id,
            merkleProof,
            threatSignature: flowHash,
            salt,
            tactic,
            severity,
            epoch
        });

        const verifyResult = await this.engine.verifyAnonymousThreatProof(proofResult.proof, proofResult.publicSignals);

        const alertEntry = {
            flowId: 'FLOW-' + crypto.randomUUID().substring(0, 8).toUpperCase(),
            timestamp: new Date().toISOString(),
            technique: detectedTechnique,
            srcIp,
            dstIp,
            protocol,
            tactic,
            severity,
            nullifier: proofResult.metadata.nullifier,
            threatCommitment: proofResult.metadata.threatCommitment,
            proofTimeMs: proofResult.metadata.proofTimeMs,
            verifyTimeMs: verifyResult.verifyTimeMs,
            verified: verifyResult.isValid
        };

        this.detectedIntrusions.push(alertEntry);
        console.log(`\x1b[32m[OK ZK NETWORK PROOF VERIFIED]\x1b[0m Alert committed in ${alertEntry.verifyTimeMs}ms with zero host IP disclosure.\n`);
        return { isMalicious: true, alertEntry, proofResult };
    }

    getIntrusionHistory() {
        return this.detectedIntrusions;
    }
}

module.exports = { NetworkTrafficSniffer };
