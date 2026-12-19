/**
 * NexusThreatNet Cryptographic Threat Ledger
 * Maintains an immutable, cryptographically-chained sequence of verified ZK proofs.
 * Enforces nullifier uniqueness (Anti-Replay / Anti-Sybil), Consortium Merkle state,
 * and atomic on-disk persistence with boot-time hash-chain tamper verification.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

class ThreatLedger {
    constructor(storagePath = null) {
        this.storagePath = storagePath;
        this.blocks = [];
        this.spentNullifiers = new Set();
        this.pendingEntries = [];
        this.blockIndex = 0;

        if (this.storagePath && fs.existsSync(this.storagePath)) {
            this._loadFromDisk();
        } else {
            this._initGenesisBlock();
            if (this.storagePath) this._persistToDisk();
        }
    }

    _initGenesisBlock() {
        const genesis = {
            index: 0,
            timestamp: new Date('2026-11-04T00:00:00.000Z').toISOString(),
            previousHash: '0x0000000000000000000000000000000000000000000000000000000000000000',
            merkleRoot: 'GENESIS_CONSORTIUM_ROOT',
            entries: [],
            blockHash: '0x0000000000000000000000000000000000000000000000000000000000000000'
        };
        genesis.blockHash = this._computeBlockHash(genesis);
        this.blocks.push(genesis);
    }

    _loadFromDisk() {
        const raw = fs.readFileSync(this.storagePath, 'utf8');
        const parsed = JSON.parse(raw);
        if (!Array.isArray(parsed.blocks) || parsed.blocks.length === 0) {
            throw new Error('[LEDGER FATAL] Corrupted ledger file: missing genesis block.');
        }
        this.blocks = parsed.blocks;
        this.spentNullifiers = new Set();
        for (const block of this.blocks) {
            for (const entry of block.entries || []) {
                if (entry.nullifier) {
                    this.spentNullifiers.add(entry.nullifier.toString());
                }
            }
        }
        const integrity = this.verifyChainIntegrity();
        if (!integrity.valid) {
            throw new Error(`[LEDGER TAMPER DETECTED] Block #${integrity.brokenAtBlock}: ${integrity.reason}`);
        }
    }

    _persistToDisk() {
        if (!this.storagePath) return;
        const dir = path.dirname(this.storagePath);
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        const tmp = `${this.storagePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
        fs.writeFileSync(tmp, JSON.stringify({ blocks: this.blocks }, null, 2), { encoding: 'utf8', mode: 0o600 });
        fs.renameSync(tmp, this.storagePath);
    }

    _computeBlockHash(block) {
        const payload = JSON.stringify({
            index: block.index,
            timestamp: block.timestamp,
            previousHash: block.previousHash,
            entries: block.entries
        });
        return '0x' + crypto.createHash('sha256').update(payload).digest('hex');
    }

    /**
     * Check if a nullifier has already been spent in the network
     */
    isSpent(nullifier) {
        return this.spentNullifiers.has(nullifier.toString());
    }

    /**
     * Append a verified threat proof entry to the ledger
     */
    recordVerifiedThreat({
        proof,
        publicSignals,
        metadata = {}
    }) {
        const nullifier = publicSignals[1].toString();

        if (this.isSpent(nullifier)) {
            throw new Error(`Double-reporting attack detected: Nullifier ${nullifier} has already been registered!`);
        }

        const entry = {
            id: 'THT-' + crypto.randomUUID().substring(0, 8).toUpperCase(),
            timestamp: new Date().toISOString(),
            nullifier: nullifier,
            threatCommitment: publicSignals[2].toString(),
            consortiumRoot: publicSignals[0].toString(),
            tacticId: parseInt(publicSignals[3], 10),
            severity: parseInt(publicSignals[4], 10),
            epoch: publicSignals[5].toString(),
            proof: {
                pi_a: Array.isArray(proof.pi_a) ? proof.pi_a.slice() : [],
                pi_b: Array.isArray(proof.pi_b) ? proof.pi_b.slice() : [],
                pi_c: Array.isArray(proof.pi_c) ? proof.pi_c.slice() : [],
                protocol: proof.protocol || 'groth16',
                curve: proof.curve || 'bn128'
            },
            verificationLatencyMs: metadata.verificationTimeMs || 0,
            metadata: metadata.tags || {}
        };

        this.spentNullifiers.add(nullifier);

        const previousBlock = this.blocks[this.blocks.length - 1];
        const newBlock = {
            index: this.blocks.length,
            timestamp: new Date().toISOString(),
            previousHash: previousBlock.blockHash,
            entries: [entry],
            blockHash: ''
        };
        newBlock.blockHash = this._computeBlockHash(newBlock);

        this.blocks.push(newBlock);
        this._persistToDisk();
        return { block: newBlock, entry };
    }

    /**
     * Return all verified threats across the ledger
     */
    getAllThreats() {
        const all = [];
        for (const block of this.blocks) {
            for (const entry of block.entries) {
                all.push({
                    ...entry,
                    blockIndex: block.index,
                    blockHash: block.blockHash
                });
            }
        }
        return all;
    }

    getThreatById(id) {
        return this.getAllThreats().find(t => t.id === id) || null;
    }

    getBlocksFrom(fromHeight = 0, limit = 50) {
        const start = Math.max(0, parseInt(fromHeight, 10) || 0);
        const cap = Math.min(200, Math.max(1, parseInt(limit, 10) || 50));
        return this.blocks.slice(start, start + cap);
    }

    /**
     * Validate the entire cryptographic hash chain
     */
    verifyChainIntegrity() {
        if (this.blocks.length === 0) return { valid: false, brokenAtBlock: 0, reason: 'Empty ledger' };
        const genesisCheck = this._computeBlockHash(this.blocks[0]);
        if (this.blocks[0].blockHash !== genesisCheck) {
            return { valid: false, brokenAtBlock: 0, reason: 'Tampered genesis block' };
        }
        for (let i = 1; i < this.blocks.length; i++) {
            const current = this.blocks[i];
            const previous = this.blocks[i - 1];

            if (current.previousHash !== previous.blockHash) {
                return { valid: false, brokenAtBlock: i, reason: 'Broken previousHash link' };
            }

            const recalculatedHash = this._computeBlockHash(current);
            if (current.blockHash !== recalculatedHash) {
                return { valid: false, brokenAtBlock: i, reason: 'Tampered block data' };
            }
        }
        return { valid: true, blockCount: this.blocks.length, threatCount: this.spentNullifiers.size };
    }
}

module.exports = { ThreatLedger };
