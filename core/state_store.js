/**
 * NexusThreatNet Atomic State Store
 * Persists operational enterprise telemetry, consortium enrollments,
 * IOC cluster registrations, honeytoken configurations, compliance receipts,
 * SOAR logs, PQC attestations, and governance state across restarts.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

class StateStore {
    constructor(dataDir) {
        this.dataDir = dataDir || path.join(__dirname, '..', 'data');
        this.statePath = path.join(this.dataDir, 'node_state.json');
        this.state = {
            version: 1,
            consortiumMembers: [],      // Public only: { orgId, name, commitment, enrolledAt }
            iocCluster: [],             // Registered IOCs: { rawLabel, fieldElement, addedAt, addedBy }
            canaries: [],               // Honeytoken metadata & HMAC secrets (persisted safely)
            canaryTriggers: [],
            soarAuditLog: [],
            networkIntrusions: [],
            complianceCheckins: [],     // Real host patch telemetry receipts
            proposals: [],
            governanceAuditLog: [],
            pqcAttestations: [],
            reputationProfiles: [],
            reputationState: null,
            bountyNullifiers: [],
            storageRecords: []
        };
        this._load();
    }

    _load() {
        if (!fs.existsSync(this.dataDir)) {
            fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
        }
        if (fs.existsSync(this.statePath)) {
            try {
                const parsed = JSON.parse(fs.readFileSync(this.statePath, 'utf8'));
                this.state = { ...this.state, ...parsed };
            } catch (e) {
                throw new Error(`[STATE FATAL] Failed to parse node_state.json: ${e.message}`);
            }
        }
    }

    save() {
        const tmp = `${this.statePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
        fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), { encoding: 'utf8', mode: 0o600 });
        fs.renameSync(tmp, this.statePath);
    }
}

module.exports = { StateStore };
