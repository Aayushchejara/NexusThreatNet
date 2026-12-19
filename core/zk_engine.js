/**
 * NexusThreatNet Core Cryptographic Engine
 * High-performance Zero-Knowledge Prover and Verifier
 */

const snarkjs = require('snarkjs');
const { buildPoseidon } = require('circomlibjs');
const { PoseidonMerkleTree } = require('./merkle_tree');
const fs = require('fs');
const path = require('path');

const BUILD_DIR = path.join(__dirname, '..', 'build');
const BN128_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

class NexusThreatEngine {
    constructor(poseidon) {
        this.poseidon = poseidon;
        this.F = poseidon.F;
        this._vKeyCache = new Map();
    }

    _getVKey(circuitName) {
        if (this._vKeyCache.has(circuitName)) {
            return this._vKeyCache.get(circuitName);
        }
        const vKeyPath = path.join(BUILD_DIR, `${circuitName}_vkey.json`);
        const vKey = JSON.parse(fs.readFileSync(vKeyPath, 'utf8'));
        this._vKeyCache.set(circuitName, vKey);
        return vKey;
    }

    _validatePublicSignals(publicSignals, expectedCount) {
        if (!Array.isArray(publicSignals) || publicSignals.length !== expectedCount) {
            return false;
        }
        for (const sig of publicSignals) {
            try {
                const v = BigInt(sig.toString());
                if (v < 0n || v >= BN128_PRIME) return false;
            } catch {
                return false;
            }
        }
        return true;
    }

    async _verifyGroth16(circuitName, proof, publicSignals, expectedSignalsCount) {
        if (!proof || !this._validatePublicSignals(publicSignals, expectedSignalsCount)) {
            return { isValid: false, verifyTimeMs: 0 };
        }
        const vKey = this._getVKey(circuitName);
        const startTime = Date.now();
        let isValid = false;
        try {
            isValid = await snarkjs.groth16.verify(vKey, publicSignals.map(s => s.toString()), proof);
        } catch {
            isValid = false;
        }
        return { isValid, verifyTimeMs: Date.now() - startTime };
    }

    static async init() {
        const poseidon = await buildPoseidon();
        return new NexusThreatEngine(poseidon);
    }

    /**
     * Compute Poseidon hash of inputs
     */
    hash(inputs) {
        const bigInputs = inputs.map(x => BigInt(x.toString()));
        const h = this.poseidon(bigInputs);
        return BigInt(this.F.toString(h));
    }

    /**
     * Generate an Organization Identity Commitment
     * C = Poseidon(secretKey, orgId)
     */
    generateOrgCommitment(orgSecretKey, orgId) {
        return this.hash([orgSecretKey, orgId]);
    }

    /**
     * Generate an Anonymous Threat Report ZK-Proof
     */
    async generateAnonymousThreatProof({
        orgSecretKey,
        orgId,
        merkleProof,
        threatSignature,
        salt,
        tactic,
        severity,
        epoch
    }) {
        const threatSig = BigInt(threatSignature.toString());
        const epochVal = BigInt(epoch.toString());
        if (threatSig <= 0n || threatSig >= BN128_PRIME) {
            throw new Error('threatSignature must be a non-zero BN128 scalar');
        }
        if (epochVal <= 0n) {
            throw new Error('epoch must be positive');
        }
        const threatCommitment = this.hash([threatSig, salt]);
        const nullifier = this.hash([orgSecretKey, epochVal, threatSig]);

        const circuitInput = {
            orgSecretKey: orgSecretKey.toString(),
            orgId: orgId.toString(),
            pathElements: merkleProof.pathElements,
            pathIndices: merkleProof.pathIndices,
            threatSignature: threatSignature.toString(),
            salt: salt.toString(),
            consortiumRoot: merkleProof.root.toString(),
            nullifier: nullifier.toString(),
            threatCommitment: threatCommitment.toString(),
            tactic: tactic.toString(),
            severity: severity.toString(),
            epoch: epoch.toString()
        };

        const wasmPath = path.join(BUILD_DIR, 'anonymous_reporter_js', 'anonymous_reporter.wasm');
        const zkeyPath = path.join(BUILD_DIR, 'anonymous_reporter_final.zkey');

        const startTime = Date.now();
        const { proof, publicSignals } = await snarkjs.groth16.fullProve(circuitInput, wasmPath, zkeyPath);
        const proofTimeMs = Date.now() - startTime;

        return {
            proof,
            publicSignals,
            metadata: {
                proofTimeMs,
                nullifier: nullifier.toString(),
                threatCommitment: threatCommitment.toString(),
                tactic,
                severity,
                epoch
            }
        };
    }

    /**
     * Verify an Anonymous Threat Report Proof
     */
    async verifyAnonymousThreatProof(proof, publicSignals) {
        const { isValid, verifyTimeMs } = await this._verifyGroth16('anonymous_reporter', proof, publicSignals, 6);

        return {
            isValid,
            verifyTimeMs,
            publicSignals: isValid ? {
                consortiumRoot: publicSignals[0],
                nullifier: publicSignals[1],
                threatCommitment: publicSignals[2],
                tactic: parseInt(publicSignals[3], 10),
                severity: parseInt(publicSignals[4], 10),
                epoch: parseInt(publicSignals[5], 10)
            } : null
        };
    }

    /**
     * Generate a Blind IOC Match ZK-Proof
     */
    async generateBlindIOCProof({
        observedIOC,
        merkleProof,
        queryNonce,
        querySessionId
    }) {
        const iocVal = BigInt(observedIOC.toString());
        if (iocVal <= 0n || iocVal >= BN128_PRIME) {
            throw new Error('observedIOC must be a non-zero BN128 field element');
        }
        const matchAttestationHash = this.hash([iocVal, queryNonce, querySessionId]);

        const circuitInput = {
            observedIOC: observedIOC.toString(),
            pathElements: merkleProof.pathElements,
            pathIndices: merkleProof.pathIndices,
            queryNonce: queryNonce.toString(),
            threatSetRoot: merkleProof.root.toString(),
            querySessionId: querySessionId.toString(),
            matchAttestationHash: matchAttestationHash.toString()
        };

        const wasmPath = path.join(BUILD_DIR, 'blind_ioc_match_js', 'blind_ioc_match.wasm');
        const zkeyPath = path.join(BUILD_DIR, 'blind_ioc_match_final.zkey');

        const startTime = Date.now();
        const { proof, publicSignals } = await snarkjs.groth16.fullProve(circuitInput, wasmPath, zkeyPath);
        const proofTimeMs = Date.now() - startTime;

        return {
            proof,
            publicSignals,
            metadata: {
                proofTimeMs,
                matchAttestationHash: matchAttestationHash.toString(),
                querySessionId
            }
        };
    }

    /**
     * Verify a Blind IOC Match Proof
     */
    async verifyBlindIOCProof(proof, publicSignals) {
        const { isValid, verifyTimeMs } = await this._verifyGroth16('blind_ioc_match', proof, publicSignals, 3);

        return {
            isValid,
            verifyTimeMs,
            publicSignals: isValid ? {
                threatSetRoot: publicSignals[0],
                querySessionId: publicSignals[1],
                matchAttestationHash: publicSignals[2]
            } : null
        };
    }

    /**
     * Format a Groth16 proof into Solidity-compatible calldata arguments
     */
    exportSolidityCalldata(proof, publicSignals) {
        const a = [proof.pi_a[0], proof.pi_a[1]];
        const b = [
            [proof.pi_b[0][1], proof.pi_b[0][0]],
            [proof.pi_b[1][1], proof.pi_b[1][0]]
        ];
        const c = [proof.pi_c[0], proof.pi_c[1]];
        const input = publicSignals.map(x => x.toString());
        return { a, b, c, input };
    }

    /**
     * Generate a Zero-Knowledge Fleet Patch & Compliance Proof
     */
    async generateFleetPatchProof({
        hostSalts,
        timestamps,
        expectedPatchId,
        auditorNonce,
        minTimestamp
    }) {
        if (hostSalts.length !== 4 || timestamps.length !== 4) {
            throw new Error('FleetPatchAttestation requires exactly 4 host receipts per batch');
        }
        const uniqueSalts = new Set(hostSalts.map(s => BigInt(s.toString()).toString()));
        if (uniqueSalts.size !== 4 || uniqueSalts.has('0')) {
            throw new Error('FleetPatchAttestation requires 4 distinct non-zero host salts');
        }

        // Calculate host receipts
        const receipts = [];
        for (let i = 0; i < 4; i++) {
            receipts.push(this.hash([hostSalts[i], expectedPatchId, timestamps[i]]));
        }

        // Cascade-hash receipts
        let accumulator = receipts[0];
        for (let i = 0; i < 3; i++) {
            accumulator = this.hash([accumulator, receipts[i + 1]]);
        }

        // Calculate compliance commitment
        const complianceCommitment = this.hash([accumulator, expectedPatchId, auditorNonce]);

        const circuitInput = {
            hostSalts: hostSalts.map(x => x.toString()),
            timestamps: timestamps.map(x => x.toString()),
            expectedPatchId: expectedPatchId.toString(),
            auditorNonce: auditorNonce.toString(),
            minTimestamp: minTimestamp.toString(),
            complianceCommitment: complianceCommitment.toString()
        };

        const wasmPath = path.join(BUILD_DIR, 'fleet_patch_attestation_js', 'fleet_patch_attestation.wasm');
        const zkeyPath = path.join(BUILD_DIR, 'fleet_patch_attestation_final.zkey');

        const startTime = Date.now();
        const { proof, publicSignals } = await snarkjs.groth16.fullProve(circuitInput, wasmPath, zkeyPath);
        const proofTimeMs = Date.now() - startTime;

        return {
            proof,
            publicSignals,
            metadata: {
                proofTimeMs,
                complianceCommitment: complianceCommitment.toString(),
                auditorNonce: auditorNonce.toString(),
                expectedPatchId: expectedPatchId.toString()
            }
        };
    }

    /**
     * Verify a Zero-Knowledge Fleet Patch & Compliance Proof
     */
    async verifyFleetPatchProof(proof, publicSignals) {
        const { isValid, verifyTimeMs } = await this._verifyGroth16('fleet_patch_attestation', proof, publicSignals, 4);

        return {
            isValid,
            verifyTimeMs,
            publicSignals: isValid ? {
                expectedPatchId: publicSignals[0],
                auditorNonce: publicSignals[1],
                minTimestamp: publicSignals[2],
                complianceCommitment: publicSignals[3]
            } : null
        };
    }

    /**
     * Generate a Zero-Knowledge Honeytoken & Active Deception Attestation Proof
     */
    async generateHoneytokenDeceptionProof({
        orgSecretKey,
        orgId,
        merkleProof,
        honeytokenId,
        tokenSalt,
        adversaryIpHash,
        trapType = 1,
        epoch = 20261105n
    }) {
        const trapCommitment = this.hash([honeytokenId, trapType, tokenSalt]);
        const adversarySignature = this.hash([adversaryIpHash, trapCommitment]);
        const deceptionNullifier = this.hash([orgSecretKey, honeytokenId, epoch]);

        const circuitInput = {
            orgSecretKey: orgSecretKey.toString(),
            orgId: orgId.toString(),
            pathElements: merkleProof.pathElements.map(x => x.toString()),
            pathIndices: merkleProof.pathIndices.map(x => x.toString()),
            honeytokenId: honeytokenId.toString(),
            tokenSalt: tokenSalt.toString(),
            adversaryIpHash: adversaryIpHash.toString(),
            trapType: trapType.toString(),
            consortiumRoot: merkleProof.root.toString(),
            trapCommitment: trapCommitment.toString(),
            adversarySignature: adversarySignature.toString(),
            deceptionNullifier: deceptionNullifier.toString(),
            trapTypePublic: trapType.toString(),
            epoch: epoch.toString()
        };

        const wasmPath = path.join(BUILD_DIR, 'honeytoken_deception_js', 'honeytoken_deception.wasm');
        const zkeyPath = path.join(BUILD_DIR, 'honeytoken_deception_final.zkey');

        const startTime = Date.now();
        const { proof, publicSignals } = await snarkjs.groth16.fullProve(circuitInput, wasmPath, zkeyPath);
        const proofTimeMs = Date.now() - startTime;

        return {
            proof,
            publicSignals,
            metadata: {
                proofTimeMs,
                trapCommitment: trapCommitment.toString(),
                adversarySignature: adversarySignature.toString(),
                deceptionNullifier: deceptionNullifier.toString(),
                trapType: parseInt(trapType),
                epoch: epoch.toString()
            }
        };
    }

    /**
     * Verify a Zero-Knowledge Honeytoken Deception Proof
     */
    async verifyHoneytokenDeceptionProof(proof, publicSignals) {
        const { isValid, verifyTimeMs } = await this._verifyGroth16('honeytoken_deception', proof, publicSignals, 6);

        return {
            isValid,
            verifyTimeMs,
            publicSignals: isValid ? {
                consortiumRoot: publicSignals[0],
                trapCommitment: publicSignals[1],
                adversarySignature: publicSignals[2],
                deceptionNullifier: publicSignals[3],
                trapTypePublic: publicSignals[4],
                epoch: publicSignals[5]
            } : null
        };
    }

    /**
     * Generate Zero-Knowledge Proof-of-Exploit & Bug Bounty Escrow Attestation
     */
    async generateExploitPoCProof({
        researcherSecretKey,
        researcherId,
        merkleProof,
        exploitPayloadHash,
        payloadSalt,
        targetOffset = 4096n,
        vulnerabilityType = 1,
        exploitSeverity = 5,
        targetSoftwareCommitment,
        minSeverity = 4,
        epoch = 20261105n
    }) {
        const vulnInt = parseInt(vulnerabilityType, 10);
        const sevInt = parseInt(exploitSeverity, 10);
        const minSevInt = parseInt(minSeverity, 10);
        if (vulnInt < 1 || vulnInt > 5 || sevInt < 1 || sevInt > 5 || minSevInt < 1 || minSevInt > 5) {
            throw new Error('vulnerabilityType, exploitSeverity, and minSeverity must be in range 1..5');
        }
        if (sevInt < minSevInt) {
            throw new Error('exploitSeverity must be >= minSeverity');
        }
        const offsetVal = BigInt(targetOffset.toString());
        if (offsetVal <= 0n) {
            throw new Error('targetOffset must be > 0');
        }

        const exploitCommitment = this.hash([
            exploitPayloadHash,
            vulnInt,
            offsetVal,
            targetSoftwareCommitment,
            payloadSalt
        ]);
        const bountyEscrowNullifier = this.hash([researcherSecretKey, targetSoftwareCommitment, epoch]);

        const circuitInput = {
            researcherSecretKey: researcherSecretKey.toString(),
            researcherId: researcherId.toString(),
            pathElements: merkleProof.pathElements.map(x => x.toString()),
            pathIndices: merkleProof.pathIndices.map(x => x.toString()),
            exploitPayloadHash: exploitPayloadHash.toString(),
            payloadSalt: payloadSalt.toString(),
            targetOffset: targetOffset.toString(),
            vulnerabilityType: vulnerabilityType.toString(),
            exploitSeverity: exploitSeverity.toString(),
            whitehatConsortiumRoot: merkleProof.root.toString(),
            targetSoftwareCommitment: targetSoftwareCommitment.toString(),
            exploitCommitment: exploitCommitment.toString(),
            bountyEscrowNullifier: bountyEscrowNullifier.toString(),
            vulnerabilityTypePublic: vulnerabilityType.toString(),
            minSeverity: minSeverity.toString(),
            epoch: epoch.toString()
        };

        const wasmPath = path.join(BUILD_DIR, 'exploit_poc_attestation_js', 'exploit_poc_attestation.wasm');
        const zkeyPath = path.join(BUILD_DIR, 'exploit_poc_attestation_final.zkey');

        const startTime = Date.now();
        const { proof, publicSignals } = await snarkjs.groth16.fullProve(circuitInput, wasmPath, zkeyPath);
        const proofTimeMs = Date.now() - startTime;

        return {
            proof,
            publicSignals,
            metadata: {
                proofTimeMs,
                exploitCommitment: exploitCommitment.toString(),
                bountyEscrowNullifier: bountyEscrowNullifier.toString(),
                vulnerabilityType: parseInt(vulnerabilityType),
                exploitSeverity: parseInt(exploitSeverity),
                epoch: epoch.toString()
            }
        };
    }

    /**
     * Verify a Zero-Knowledge Proof-of-Exploit
     */
    async verifyExploitPoCProof(proof, publicSignals) {
        const { isValid, verifyTimeMs } = await this._verifyGroth16('exploit_poc_attestation', proof, publicSignals, 7);

        return {
            isValid,
            verifyTimeMs,
            publicSignals: isValid ? {
                whitehatConsortiumRoot: publicSignals[0],
                targetSoftwareCommitment: publicSignals[1],
                exploitCommitment: publicSignals[2],
                bountyEscrowNullifier: publicSignals[3],
                vulnerabilityTypePublic: publicSignals[4],
                minSeverity: publicSignals[5],
                epoch: publicSignals[6]
            } : null
        };
    }
}

module.exports = { NexusThreatEngine };
