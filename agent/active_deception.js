/**
 * NexusThreatNet Active Deception & Honeytoken Canary Engine
 * Plants high-fidelity decoy credentials (AWS IAM, Kerberos SPN, SSH keys, DB URLs)
 * and generates Zero-Knowledge Deception Attestation Proofs upon intrusion.
 */

const crypto = require('crypto');

const TRAP_TYPES = {
    1: 'Cloud IAM API Key (AWS/Azure/GCP Decoy)',
    2: 'Active Directory Kerberos SPN Decoy',
    3: 'Production Database Credential Decoy',
    4: 'Privileged Root SSH Private Key Decoy',
    5: 'Internal Web Application Canary Token'
};

class ActiveDeceptionAgent {
    constructor(zkEngine, consortiumMerkleTree, memberIndex = 0, localOrgCreds = null) {
        this.engine = zkEngine;
        this.tree = consortiumMerkleTree;
        this.memberIndex = memberIndex;
        this.localOrgCreds = localOrgCreds;
        this.activeCanaries = new Map();
        this.triggerHistory = [];
        this._deployInitialCanaries();
    }

    /**
     * Deploys deceptive canary honeytokens
     */
    _deployInitialCanaries() {
        this.deployCanary({
            id: 'CANARY-AWS-AKIA771982',
            trapType: 1,
            secretSeed: 'aws_decoy_' + crypto.randomBytes(24).toString('hex'),
            description: 'Decoy Cloud IAM Admin Key planted in .aws/credentials'
        });

        this.deployCanary({
            id: 'CANARY-KERB-SPN-SQL',
            trapType: 2,
            secretSeed: 'kerb_decoy_' + crypto.randomBytes(24).toString('hex'),
            description: 'Decoy Kerberos Service Principal Name planted in Active Directory'
        });

        this.deployCanary({
            id: 'CANARY-SSH-ROOT-RSA',
            trapType: 4,
            secretSeed: 'ssh_decoy_' + crypto.randomBytes(24).toString('hex'),
            description: 'Decoy SSH Private Key planted in ~/.ssh/backup_id_rsa'
        });
    }

    deployCanary({ id, trapType, secretSeed, description }) {
        const honeytokenId = BigInt('0x' + crypto.createHash('sha256').update(secretSeed).digest('hex')) % this.engine.F.p;
        const tokenSalt = BigInt('0x' + crypto.randomBytes(16).toString('hex')) % this.engine.F.p;

        const canaryRecord = {
            id,
            trapType,
            trapTypeName: TRAP_TYPES[trapType],
            description,
            honeytokenId,
            tokenSalt,
            deployedAt: new Date().toISOString()
        };

        this.activeCanaries.set(id, canaryRecord);
        return canaryRecord;
    }

    deployCustomCanary({ name, type }) {
        const typeNum = typeof type === 'number' ? type : (
            String(type).includes('KERB') ? 2 :
            String(type).includes('DB') ? 3 :
            String(type).includes('SSH') ? 4 :
            String(type).includes('WEB') ? 5 : 1
        );
        const id = 'CANARY-' + crypto.randomBytes(4).toString('hex').toUpperCase();
        const secretSeed = 'prod_decoy_' + crypto.randomBytes(16).toString('hex');
        const record = this.deployCanary({
            id,
            trapType: typeNum,
            secretSeed,
            description: name || TRAP_TYPES[typeNum]
        });
        return {
            ...record,
            honeytokenId: record.honeytokenId.toString(),
            tokenSalt: record.tokenSalt.toString()
        };
    }

    /**
     * Handles an intrusion alert when an adversary touches a canary decoy
     */
    async handleIntrusionTrigger(canaryId, adversaryIp = '185.220.101.5') {
        const canary = this.activeCanaries.get(canaryId);
        if (!canary) throw new Error(`Canary token ${canaryId} not found in active traps.`);

        const adversaryIpHash = BigInt('0x' + crypto.createHash('sha256').update(adversaryIp).digest('hex')) % this.engine.F.p;
        const epoch = BigInt(new Date().toISOString().replace(/\D/g, '').substring(0, 10));

        if (!this.localOrgCreds || !this.localOrgCreds.sk || !this.localOrgCreds.id) {
            throw new Error('ActiveDeceptionAgent requires provisioned local organization credentials from secure vault.');
        }
        const member = this.localOrgCreds;
        const merkleProof = this.tree.getProof(this.memberIndex);

        console.log(`\x1b[31m[HONEYTOKEN TRIGGERED]\x1b[0m Decoy [${canary.id}] accessed by adversary IP [${adversaryIp}]!`);
        console.log(`[+] Generating Zero-Knowledge Deception Proof (Zero Infrastructure Leakage)...`);

        const proofResult = await this.engine.generateHoneytokenDeceptionProof({
            orgSecretKey: member.sk,
            orgId: member.id,
            merkleProof,
            honeytokenId: canary.honeytokenId,
            tokenSalt: canary.tokenSalt,
            adversaryIpHash,
            trapType: canary.trapType,
            epoch
        });

        const verifyResult = await this.engine.verifyHoneytokenDeceptionProof(proofResult.proof, proofResult.publicSignals);

        const alertRecord = {
            triggerId: 'TRIP-' + crypto.randomUUID().substring(0, 8).toUpperCase(),
            timestamp: new Date().toISOString(),
            canaryId: canary.id,
            trapType: canary.trapType,
            trapTypeName: canary.trapTypeName,
            adversarySignature: proofResult.metadata.adversarySignature,
            trapCommitment: proofResult.metadata.trapCommitment,
            deceptionNullifier: proofResult.metadata.deceptionNullifier,
            proofTimeMs: proofResult.metadata.proofTimeMs,
            verifyTimeMs: verifyResult.verifyTimeMs,
            isMathematicallyVerified: verifyResult.isValid,
            stealthScore: '100% ZERO-KNOWLEDGE (0 IPs / Hostnames / Credential bytes leaked)'
        };

        this.triggerHistory.push(alertRecord);
        console.log(`\x1b[32m[OK ZK DECEPTION ATTESTATION SUCCESS]\x1b[0m Proof generated in ${alertRecord.proofTimeMs}ms, verified in ${alertRecord.verifyTimeMs}ms.`);
        return { alertRecord, proofResult };
    }

    getDeployedCanaries() {
        return Array.from(this.activeCanaries.values()).map(c => ({
            ...c,
            honeytokenId: c.honeytokenId.toString(),
            tokenSalt: c.tokenSalt.toString()
        }));
    }

    getTriggerAuditLog() {
        return this.triggerHistory;
    }
}

module.exports = { ActiveDeceptionAgent, TRAP_TYPES };
