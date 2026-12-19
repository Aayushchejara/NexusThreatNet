/**
 * NexusThreatNet Cryptographic Reputation & Slashing Consensus Engine
 * Implements Sybil-resistant stake accounting, slashed nullifier penalties,
 * and collaborative proof-of-threat-intelligence consensus scoring.
 */

const crypto = require('crypto');

class ReputationEngine {
    constructor(options = {}) {
        this.orgReputation = new Map();
        this.slashingAuditLog = [];
        this.rewardAuditLog = [];
        this.rewardedThreatIds = new Set();
        if (Array.isArray(options.initialMembers)) {
            this.registerMembers(options.initialMembers);
        } else {
            this._initConsortiumBalances();
        }
    }

    registerMembers(members = []) {
        for (const m of members) {
            const id = parseInt(m.orgId, 10);
            if (!Number.isInteger(id)) continue;
            if (!this.orgReputation.has(id)) {
                this.orgReputation.set(id, {
                    orgId: id,
                    name: m.name || `Org-${id}`,
                    reputation: Number.isFinite(Number(m.reputation)) ? Number(m.reputation) : 1000,
                    stake: Number.isFinite(Number(m.stake)) ? Number(m.stake) : 10,
                    verifiedThreatsPublished: m.verifiedThreatsPublished || 0,
                    slashedCount: m.slashedCount || 0,
                    status: m.status || 'ACTIVE_HONORABLE'
                });
            }
        }
    }

    _initConsortiumBalances() {
        const initialMembers = [
            { orgId: 101, name: 'JPMorgan Chase Cyber Defense', reputation: 1250, stake: 50.0 },
            { orgId: 103, name: 'Google Threat Analysis Group', reputation: 1480, stake: 100.0 },
            { orgId: 104, name: 'CrowdStrike Falcon Overwatch', reputation: 1420, stake: 80.0 },
            { orgId: 105, name: 'Palo Alto Networks Unit 42', reputation: 1390, stake: 75.0 },
            { orgId: 106, name: 'CISA National Cybersecurity Center', reputation: 1500, stake: 120.0 }
        ];

        for (const m of initialMembers) {
            this.orgReputation.set(m.orgId, {
                ...m,
                verifiedThreatsPublished: 0,
                slashedCount: 0,
                status: 'ACTIVE_HONORABLE'
            });
        }
    }

    /**
     * Records a valid, verified threat contribution (idempotent per threatId)
     */
    recordVerifiedContribution(orgId, threatId, severity) {
        const parsedOrgId = parseInt(orgId, 10);
        const profile = this.orgReputation.get(parsedOrgId);
        if (!profile) return null;
        if (profile.status === 'QUARANTINED_UNTRUSTED') return null;

        const cleanThreatId = String(threatId || '');
        if (cleanThreatId && this.rewardedThreatIds.has(cleanThreatId)) {
            return null;
        }
        const sev = Math.min(5, Math.max(1, parseInt(severity, 10) || 1));

        const bonusPoints = sev * 10;
        profile.reputation += bonusPoints;
        profile.verifiedThreatsPublished += 1;
        profile.stake = Math.round((profile.stake + 0.5 * sev) * 100) / 100;
        if (cleanThreatId) this.rewardedThreatIds.add(cleanThreatId);

        const event = {
            eventId: 'REWARD-' + crypto.randomBytes(4).toString('hex').toUpperCase(),
            orgId: parsedOrgId,
            orgName: profile.name,
            threatId: cleanThreatId,
            pointsAwarded: bonusPoints,
            newReputation: profile.reputation,
            timestamp: new Date().toISOString()
        };

        this.rewardAuditLog.push(event);
        if (this.rewardAuditLog.length > 500) this.rewardAuditLog.shift();
        return event;
    }

    /**
     * Executes a cryptographic slashing penalty for malicious/replayed proofs
     */
    executeSlashingPenalty(orgId, reason, nullifier) {
        const parsedOrgId = parseInt(orgId, 10);
        const profile = this.orgReputation.get(parsedOrgId);
        if (!profile) return null;

        const penaltyPoints = 250;
        const slashedStake = Math.round(Math.min(profile.stake, 10.0) * 100) / 100;

        profile.reputation = Math.max(0, profile.reputation - penaltyPoints);
        profile.stake = Math.max(0, Math.round((profile.stake - slashedStake) * 100) / 100);
        profile.slashedCount += 1;

        if (profile.reputation < 500) {
            profile.status = 'QUARANTINED_UNTRUSTED';
        }

        const slashRecord = {
            slashId: 'SLASH-' + crypto.randomBytes(4).toString('hex').toUpperCase(),
            orgId: parsedOrgId,
            orgName: profile.name,
            reason,
            nullifier: nullifier ? String(nullifier).substring(0, 24) + '...' : 'N/A',
            penaltyPoints,
            slashedStake,
            remainingStake: profile.stake,
            newReputation: profile.reputation,
            status: profile.status,
            timestamp: new Date().toISOString()
        };

        this.slashingAuditLog.push(slashRecord);
        if (this.slashingAuditLog.length > 500) this.slashingAuditLog.shift();
        console.log(`\x1b[31m[SLASHING PENALTY]\x1b[0m ${profile.name} slashed ${penaltyPoints} pts (Remaining Rep: ${profile.reputation}) - Reason: ${reason}`);
        return slashRecord;
    }

    rehabilitateMember(orgId) {
        const profile = this.orgReputation.get(parseInt(orgId, 10));
        if (!profile) return null;
        profile.reputation = Math.max(profile.reputation, 750);
        profile.status = 'ACTIVE_HONORABLE';
        return profile;
    }

    exportState() {
        return {
            profiles: Array.from(this.orgReputation.values()),
            rewards: this.rewardAuditLog.slice(-200),
            slashes: this.slashingAuditLog.slice(-200)
        };
    }

    importState(data = {}) {
        if (Array.isArray(data.profiles)) {
            for (const p of data.profiles) {
                const id = parseInt(p.orgId, 10);
                if (!Number.isInteger(id)) continue;
                this.orgReputation.set(id, {
                    orgId: id,
                    name: p.name || `Org-${id}`,
                    reputation: Number(p.reputation ?? 1000),
                    stake: Number(p.stake ?? 0),
                    verifiedThreatsPublished: Number(p.verifiedThreatsPublished || 0),
                    slashedCount: Number(p.slashedCount || 0),
                    status: p.status || 'ACTIVE_HONORABLE'
                });
            }
        }
        if (Array.isArray(data.rewards)) {
            this.rewardAuditLog = data.rewards.slice(-200);
            for (const r of this.rewardAuditLog) {
                if (r.threatId) this.rewardedThreatIds.add(String(r.threatId));
            }
        }
        if (Array.isArray(data.slashes)) {
            this.slashingAuditLog = data.slashes.slice(-200);
        }
    }

    getLeaderboard() {
        return Array.from(this.orgReputation.values()).sort((a, b) => b.reputation - a.reputation);
    }

    getAuditTrails() {
        return {
            rewards: this.rewardAuditLog.slice().reverse(),
            slashes: this.slashingAuditLog.slice().reverse()
        };
    }
}

module.exports = { ReputationEngine };
