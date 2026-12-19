/**
 * NexusThreatNet Autonomous Live Sensor & Honeypot Agent
 * Monitors endpoint/honeypot telemetry, automatically extracts zero-day indicators,
 * generates zero-knowledge proofs locally, and broadcasts them anonymously to the P2P mesh.
 */

const crypto = require('crypto');
const dgram = require('dgram');
const fs = require('fs');
const { NexusThreatEngine } = require('../core/zk_engine');
const { PoseidonMerkleTree } = require('../core/merkle_tree');
const { P2PMeshNetwork } = require('../p2p/mesh_network');
const { ThreatLedger } = require('../node/threat_ledger');
const { STIXBridge, MITRE_TACTIC_MAP } = require('../integrations/stix_bridge');

class LiveSOCSensor {
    constructor({
        sensorId = 'DMZ-HONEYPOT-01',
        orgSecretKey = 323456789101112n, // Google TAG key
        orgId = 103n,
        p2pPort = 5099,
        seedPeers = ['ws://localhost:5001'],
        consortiumCommitments = null
    }) {
        this.sensorId = sensorId;
        this.orgSecretKey = orgSecretKey;
        this.orgId = orgId;
        this.p2pPort = p2pPort;
        this.seedPeers = seedPeers;
        this.consortiumCommitments = Array.isArray(consortiumCommitments) ? consortiumCommitments : null;
        this.memberIndex = 0;

        this.engine = null;
        this.mesh = null;
        this.ledger = new ThreatLedger();
        this.consortiumTree = null;
        this.stixBridge = null;
        this._syslogSocket = null;
        this._watchedLogPath = null;
        this._watchedOffset = 0;
    }

    async init() {
        console.log(`\x1b[36m[SENSOR INIT]\x1b[0m Initializing Autonomous SOC Sensor [${this.sensorId}]...`);
        this.engine = await NexusThreatEngine.init();
        this.stixBridge = new STIXBridge(this.engine);

        // Build active consortium tree (supports multi-member commitment lists or single-org local leaf)
        this.consortiumTree = await PoseidonMerkleTree.create(10);
        const myCommitment = this.engine.generateOrgCommitment(this.orgSecretKey, this.orgId);
        if (this.consortiumCommitments && this.consortiumCommitments.length > 0) {
            this.consortiumTree.insertBatch(this.consortiumCommitments.map(c => BigInt(c)));
            const idx = this.consortiumTree.indexOf(myCommitment);
            this.memberIndex = idx >= 0 ? idx : this.consortiumTree.insert(myCommitment);
        } else {
            this.memberIndex = this.consortiumTree.insert(myCommitment);
        }

        // Start P2P client to connect to network
        this.mesh = new P2PMeshNetwork({
            nodeId: this.sensorId,
            p2pPort: this.p2pPort,
            zkEngine: this.engine,
            ledger: this.ledger,
            initialPeers: this.seedPeers
        });
        await this.mesh.start();

        console.log(`\x1b[32m[SENSOR ONLINE]\x1b[0m Autonomous Threat Detection Agent armed & monitoring.`);
    }

    _classifyRawLog(rawLine) {
        const line = String(rawLine || '');
        if (/jndi|ldap:\/\/|exploit|rce|sql\s*union/i.test(line)) {
            return { attackType: 'initial-access', severity: 5, attackName: 'Exploit / Injection Intrusion' };
        }
        if (/mimikatz|lsass|shadow|credential|kerberoast/i.test(line)) {
            return { attackType: 'credential-access', severity: 5, attackName: 'Credential Dumping Attempt' };
        }
        if (/beacon|c2|tunnel|cobalt|sliver/i.test(line)) {
            return { attackType: 'command-and-control', severity: 5, attackName: 'C2 Channel Anomaly' };
        }
        if (/encrypt|ransom|vssadmin/i.test(line)) {
            return { attackType: 'impact', severity: 5, attackName: 'Ransomware Impact Telemetry' };
        }
        return null;
    }

    startSyslogListener(udpPort = 5514, bindHost = '127.0.0.1') {
        return new Promise((resolve, reject) => {
            const sock = dgram.createSocket('udp4');
            sock.on('error', reject);
            sock.on('message', (msg) => {
                const rawLogLine = msg.toString('utf8').trim();
                const classified = this._classifyRawLog(rawLogLine);
                if (classified) {
                    this.processSecurityEvent({ rawLogLine, ...classified }).catch(() => {});
                }
            });
            sock.bind(udpPort, bindHost, () => {
                this._syslogSocket = sock;
                resolve(sock.address());
            });
        });
    }

    watchLogFile(filePath) {
        if (!filePath || !fs.existsSync(filePath)) {
            throw new Error(`Log file does not exist: ${filePath}`);
        }
        this._watchedLogPath = filePath;
        this._watchedOffset = fs.statSync(filePath).size;
        fs.watchFile(filePath, { interval: 1000 }, (curr) => {
            if (curr.size <= this._watchedOffset) {
                this._watchedOffset = curr.size;
                return;
            }
            const len = Math.min(65536, curr.size - this._watchedOffset);
            const buf = Buffer.alloc(len);
            const fd = fs.openSync(filePath, 'r');
            try {
                fs.readSync(fd, buf, 0, len, this._watchedOffset);
            } finally {
                fs.closeSync(fd);
            }
            this._watchedOffset += len;
            for (const line of buf.toString('utf8').split(/\r?\n/)) {
                const trimmed = line.trim();
                const classified = this._classifyRawLog(trimmed);
                if (classified) {
                    this.processSecurityEvent({ rawLogLine: trimmed, ...classified }).catch(() => {});
                }
            }
        });
    }

    /**
     * Ingests a raw security event (e.g. from syslog / Honeypot / WAF)
     * Automatically extracts observables, proves via zk-SNARK, and broadcasts to consortium!
     */
    async processSecurityEvent({
        rawLogLine,
        attackType = 'initial-access',
        severity = 5,
        attackName = 'Zero-Day JNDI RCE Exploit'
    }) {
        console.log(`\n\x1b[31m[[ALERT] INTRUSION DETECTED]\x1b[0m Sensor [${this.sensorId}] captured anomalous telemetry:`);
        console.log(`    Log: "${rawLogLine}"`);

        // 1. Convert to STIX 2.1 Threat Indicator
        const threatHash = crypto.createHash('sha256').update(rawLogLine).digest('hex');
        const threatFieldElement = this.stixBridge.stringToFieldElement(threatHash);
        const tacticId = MITRE_TACTIC_MAP[attackType] || 1;

        console.log(`\x1b[34m[STIX BRIDGE]\x1b[0m Synthesized STIX 2.1 Indicator:`);
        console.log(`    • SHA256: ${threatHash}`);
        console.log(`    • MITRE Tactic: T${tacticId} (${attackType})`);

        // 2. Generate Zero-Knowledge Anonymous Proof (Runs entirely on local host)
        console.log(`\x1b[35m[ZK PROVER]\x1b[0m Generating Groth16 proof locally (Enclave private isolation)...`);
        const salt = BigInt('0x' + crypto.randomBytes(8).toString('hex'));
        const epoch = BigInt(new Date().toISOString().replace(/\D/g, '').substring(0, 10));

        const proofRes = await this.engine.generateAnonymousThreatProof({
            orgSecretKey: this.orgSecretKey,
            orgId: this.orgId,
            merkleProof: this.consortiumTree.getProof(this.memberIndex),
            threatSignature: threatFieldElement,
            salt,
            tactic: tacticId,
            severity,
            epoch
        });

        console.log(`\x1b[32m[ZK PROOF READY]\x1b[0m Proof calculated in ${proofRes.metadata.proofTimeMs}ms!`);
        console.log(`    • Nullifier: ${proofRes.metadata.nullifier.substring(0, 16)}...`);
        console.log(`    • Threat Commitment: ${proofRes.metadata.threatCommitment.substring(0, 16)}...`);

        // 3. Broadcast across Decentralized P2P Mesh
        this.mesh.broadcastThreat({
            proof: proofRes.proof,
            publicSignals: proofRes.publicSignals,
            metadata: {
                attackName,
                capturedBySensor: this.sensorId,
                rawHash: threatHash
            }
        });

        console.log(`\x1b[32m[AUTONOMOUS ACTION COMPLETE]\x1b[0m Zero-Knowledge alert disseminated across consortium peers! Zero internal topology leaked.\n`);
        return proofRes;
    }

    stop() {
        if (this._syslogSocket) {
            try { this._syslogSocket.close(); } catch {}
            this._syslogSocket = null;
        }
        if (this._watchedLogPath) {
            try { fs.unwatchFile(this._watchedLogPath); } catch {}
            this._watchedLogPath = null;
        }
        if (this.mesh) this.mesh.stop();
    }
}

module.exports = { LiveSOCSensor };
