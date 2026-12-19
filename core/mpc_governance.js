/**
 * NexusThreatNet Threshold Multi-Party Computation (MPC) Governance Engine
 * Implements Shamir's Secret Sharing & Lagrange Interpolation over the BN128 scalar field
 * with cryptographic share commitment validation, duplicate-coordinate protection,
 * and persistent proposal governance state.
 */

const crypto = require('crypto');

// BN128 Elliptic Curve Scalar Field Prime Modulus
const BN128_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

class MPCGovernanceEngine {
    constructor(threshold = 3, totalMembers = 5, options = {}) {
        if (!Number.isInteger(threshold) || !Number.isInteger(totalMembers) || threshold < 2 || threshold > totalMembers) {
            throw new Error(`Invalid MPC quorum config: threshold=${threshold}, totalMembers=${totalMembers}`);
        }
        this.threshold = threshold;
        this.totalMembers = totalMembers;
        this.p = BN128_PRIME;
        this.proposals = new Map();
        this.governanceAuditLog = [];
        this.shareCommitments = new Map(); // orgId -> { x, shareHash }
        this.requireCommitments = options.requireCommitments === true;
        this.onProposalExecuted = typeof options.onProposalExecuted === 'function' ? options.onProposalExecuted : null;
    }

    _randomFieldScalar() {
        while (true) {
            const buf = crypto.randomBytes(32);
            buf[0] &= 0x3f; // 254 bits max
            const candidate = BigInt('0x' + buf.toString('hex'));
            if (candidate < this.p) return candidate;
        }
    }

    modInverse(a, m = this.p) {
        let [m0, y, x] = [m, 0n, 1n];
        let aVal = ((a % m) + m) % m;

        if (aVal === 0n) throw new Error('Modular inverse does not exist for 0 (duplicate share coordinate).');
        if (m === 1n) return 0n;

        while (aVal > 1n) {
            const q = aVal / m0;
            let t = m0;
            m0 = aVal % m0;
            aVal = t;
            t = y;
            y = x - q * y;
            x = t;
        }

        if (x < 0n) x += m;
        return x;
    }

    splitMasterSecret(secretBigInt, total = this.totalMembers, threshold = this.threshold) {
        if (!Number.isInteger(threshold) || !Number.isInteger(total) || threshold < 2 || threshold > total) {
            throw new Error(`Invalid Shamir parameters: threshold=${threshold}, total=${total}`);
        }
        const coefficients = [((BigInt(secretBigInt) % this.p) + this.p) % this.p];
        for (let i = 1; i < threshold; i++) {
            coefficients.push(this._randomFieldScalar());
        }

        const shares = [];
        for (let x = 1n; x <= BigInt(total); x++) {
            let y = 0n;
            let xPower = 1n;
            for (let i = 0; i < coefficients.length; i++) {
                y = (y + coefficients[i] * xPower) % this.p;
                xPower = (xPower * x) % this.p;
            }
            shares.push({ x: Number(x), share: y.toString() });
        }
        return shares;
    }

    /**
     * Registers a cryptographic commitment for a consortium member's Shamir share
     * without storing the raw share itself in plaintext on the governance ledger.
     */
    registerMemberCommitment(orgId, x, shareStr) {
        const key = String(orgId);
        const shareHash = this._computeShareHash(key, x, shareStr);
        this.shareCommitments.set(key, { x: Number(x), shareHash });
        return { orgId: key, x: Number(x), shareHash };
    }

    _computeShareHash(orgId, x, shareStr) {
        return crypto.createHash('sha256').update(`${String(orgId)}:${Number(x)}:${BigInt(shareStr).toString()}`).digest('hex');
    }

    reconstructSecret(sharesSubset) {
        if (!Array.isArray(sharesSubset) || sharesSubset.length < this.threshold) {
            throw new Error(`Insufficient shares: Provided ${sharesSubset?.length || 0}, threshold is ${this.threshold}`);
        }

        const k = this.threshold;
        const subset = sharesSubset.slice(0, k);
        const seenX = new Set();

        for (const item of subset) {
            const xNum = Number(item.x);
            if (!Number.isInteger(xNum) || xNum < 1) {
                throw new Error(`Invalid share coordinate x=${item.x}`);
            }
            if (seenX.has(xNum)) {
                throw new Error(`Duplicate share coordinate detected (x=${xNum}): anti-Sybil check failed.`);
            }
            seenX.add(xNum);
        }

        let secret = 0n;
        for (let j = 0; j < k; j++) {
            const xj = BigInt(subset[j].x);
            const yj = BigInt(subset[j].share);

            let numerator = 1n;
            let denominator = 1n;

            for (let m = 0; m < k; m++) {
                if (m === j) continue;
                const xm = BigInt(subset[m].x);
                numerator = (numerator * (-xm % this.p + this.p)) % this.p;
                const diff = ((xj - xm) % this.p + this.p) % this.p;
                denominator = (denominator * diff) % this.p;
            }

            const lagrangeBasis = (numerator * this.modInverse(denominator)) % this.p;
            const term = (yj * lagrangeBasis) % this.p;
            secret = (secret + term) % this.p;
        }

        return (secret % this.p + this.p) % this.p;
    }

    createProposal({ title, action, targetPayload, proposerOrgId }) {
        const proposalId = 'GOV-' + crypto.randomUUID().substring(0, 8).toUpperCase();
        const proposal = {
            proposalId,
            title,
            action,
            targetPayload,
            proposerOrgId: String(proposerOrgId),
            thresholdRequired: this.threshold,
            votesCollected: [],
            status: 'PENDING_QUORUM',
            createdAt: new Date().toISOString()
        };

        this.proposals.set(proposalId, proposal);
        return proposal;
    }

    voteProposal(proposalId, orgId, memberShareObj) {
        const proposal = this.proposals.get(proposalId);
        if (!proposal) throw new Error(`Proposal ${proposalId} not found.`);
        if (proposal.status === 'PASSED_AND_EXECUTED') throw new Error(`Proposal already executed.`);

        if (!memberShareObj || memberShareObj.x === undefined || !memberShareObj.share) {
            throw new Error('Missing cryptographic share coordinate x or share value.');
        }

        const xNum = Number(memberShareObj.x);
        if (!Number.isInteger(xNum) || xNum < 1 || xNum > this.totalMembers) {
            throw new Error(`Invalid participant index x=${xNum}. Must be between 1 and ${this.totalMembers}.`);
        }

        let shareBigInt;
        try {
            shareBigInt = BigInt(String(memberShareObj.share));
        } catch {
            throw new Error('Malformed Shamir share scalar value.');
        }
        if (shareBigInt <= 0n || shareBigInt >= this.p) {
            throw new Error('Share scalar out of BN128 field range.');
        }

        const orgKey = String(orgId);

        // Enforce registered cryptographic share commitment when consortium commitments are configured or required
        if (this.requireCommitments && this.shareCommitments.size === 0) {
            throw new Error('[MPC SECURITY] No governance share commitments registered.');
        }
        if (this.shareCommitments.size > 0 || this.requireCommitments) {
            const committed = this.shareCommitments.get(orgKey);
            if (!committed) {
                throw new Error(`[MPC SECURITY] Organization ${orgKey} is not an authorized governance signer.`);
            }
            if (committed.x !== xNum) {
                throw new Error(`[MPC SECURITY] Share coordinate x=${xNum} does not match ${orgKey}'s bound index.`);
            }
            const presentedHash = Buffer.from(this._computeShareHash(orgKey, xNum, shareBigInt.toString()), 'hex');
            const expectedHash = Buffer.from(committed.shareHash, 'hex');
            if (presentedHash.length !== expectedHash.length || !crypto.timingSafeEqual(presentedHash, expectedHash)) {
                throw new Error(`[MPC SECURITY] Cryptographic share verification FAILED for ${orgKey}.`);
            }
        }

        const alreadyVoted = proposal.votesCollected.some(v => String(v.orgId) === orgKey || Number(v.x) === xNum);
        if (alreadyVoted) throw new Error(`Organization ${orgKey} or index ${xNum} has already voted on ${proposalId}.`);

        proposal.votesCollected.push({
            orgId: orgKey,
            x: xNum,
            share: shareBigInt.toString(),
            votedAt: new Date().toISOString()
        });

        if (proposal.votesCollected.length >= this.threshold) {
            proposal.status = 'QUORUM_REACHED';
            this._executeProposal(proposal);
        }

        return proposal;
    }

    _executeProposal(proposal) {
        const reconstructedGovernanceWitness = this.reconstructSecret(proposal.votesCollected);
        proposal.status = 'PASSED_AND_EXECUTED';
        proposal.executedAt = new Date().toISOString();
        proposal.reconstructedGovernanceWitness = reconstructedGovernanceWitness.toString();

        let executionResult = null;
        if (this.onProposalExecuted) {
            try {
                executionResult = this.onProposalExecuted(proposal);
            } catch (e) {
                executionResult = { error: e.message };
            }
        }
        proposal.executionResult = executionResult;

        const auditEntry = {
            proposalId: proposal.proposalId,
            title: proposal.title,
            action: proposal.action,
            quorumSigners: proposal.votesCollected.map(v => v.orgId),
            executedAt: proposal.executedAt,
            executionResult,
            governanceWitnessHash: crypto.createHash('sha256').update(proposal.reconstructedGovernanceWitness).digest('hex')
        };

        this.governanceAuditLog.push(auditEntry);
    }

    exportState() {
        return {
            proposals: Array.from(this.proposals.values()),
            governanceAuditLog: this.governanceAuditLog,
            shareCommitments: Array.from(this.shareCommitments.entries())
        };
    }

    importState(data = {}) {
        if (Array.isArray(data.proposals)) {
            this.proposals.clear();
            for (const p of data.proposals) this.proposals.set(p.proposalId, p);
        }
        if (Array.isArray(data.governanceAuditLog)) {
            this.governanceAuditLog = data.governanceAuditLog;
        }
        if (Array.isArray(data.shareCommitments)) {
            this.shareCommitments = new Map(data.shareCommitments);
        }
    }

    getProposals() {
        return Array.from(this.proposals.values());
    }

    getAuditHistory() {
        return this.governanceAuditLog;
    }
}

module.exports = { MPCGovernanceEngine, BN128_PRIME };
