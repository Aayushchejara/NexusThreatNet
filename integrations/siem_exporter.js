/**
 * NexusThreatNet SIEM & Detection-as-Code Exporter
 * Sanitizes all fields strictly to prevent YAML/Rule/JSON injection
 * and compiles real SigmaHQ, Suricata, and Wazuh rules from verified threats.
 */

const crypto = require('crypto');
const { MITRE_TACTIC_NAMES } = require('./stix_bridge');
const { SecurityManager } = require('../core/security_manager');

function safeRuleText(str, maxLen = 128) {
    return String(str || '').replace(/[\r\n"'\\`$|;]/g, ' ').trim().slice(0, maxLen);
}

function isSafeWebhookUrl(rawUrl) {
    return SecurityManager.isSafeOutboundUrl(rawUrl, {
        allowPrivate: process.env.ALLOW_LOCAL_WEBHOOKS === 'true'
    });
}

class SIEMExporter {
    static exportSigmaRule(verifiedThreat) {
        const tacticId = parseInt(verifiedThreat.tacticId, 10) || 11;
        const tacticName = safeRuleText(MITRE_TACTIC_NAMES[tacticId] || 'Command and Control', 64);
        const severity = parseInt(verifiedThreat.severity, 10) || 3;
        const severityStr = severity >= 4 ? 'critical' : severity === 3 ? 'high' : 'medium';
        const safeId = safeRuleText(verifiedThreat.id, 48).replace(/[^a-zA-Z0-9_-]/g, '');
        const ruleId = 'zk-' + safeId.toLowerCase();
        const nullifierHex = String(verifiedThreat.nullifier || '').replace(/[^a-zA-Z0-9]/g, '').slice(0, 64);
        const commitmentHex = String(verifiedThreat.threatCommitment || '').replace(/[^a-zA-Z0-9]/g, '').slice(0, 64);
        const attackLabel = safeRuleText(
            verifiedThreat.metadata?.attackName || verifiedThreat.metadata?.technique || tacticName,
            100
        );
        const dstIp = verifiedThreat.metadata?.dstIp ? safeRuleText(verifiedThreat.metadata.dstIp, 48) : null;

        const detectionBlock = dstIp
            ? `logsource:\n    category: network_connection\ndetection:\n    selection:\n        DestinationIp: '${dstIp}'\n    condition: selection`
            : `logsource:\n    category: threat_intelligence\ndetection:\n    selection:\n        zk_threat_commitment: '${commitmentHex}'\n    condition: selection`;

        return `title: NexusThreatNet Verified Threat - ${attackLabel}
id: ${ruleId}
status: production
description: Generated from mathematically verified Groth16 threat ledger entry (${safeId})
author: NexusThreatNet Node
references:
    - zk-nullifier:${nullifierHex}
    - zk-commitment:${commitmentHex}
date: ${new Date().toISOString().split('T')[0]}
tags:
    - attack.${tacticName.toLowerCase().replace(/ /g, '_')}
    - security.zk_verified
${detectionBlock}
falsepositives:
    - Authorized vulnerability scanners
level: ${severityStr}
`;
    }

    static exportSuricataRule(verifiedThreat) {
        const tacticId = parseInt(verifiedThreat.tacticId, 10) || 11;
        const idDigest = crypto.createHash('sha256').update(String(verifiedThreat.id || '1')).digest();
        const sid = 9000000 + (idDigest.readUInt32BE(0) % 900000);
        const nullifierPrefix = String(verifiedThreat.nullifier || '').replace(/[^a-zA-Z0-9]/g, '').slice(0, 16);
        const tacticName = safeRuleText(MITRE_TACTIC_NAMES[tacticId] || 'Anomaly', 48);
        const dstIp = verifiedThreat.metadata?.dstIp && SecurityManager.isValidIp(verifiedThreat.metadata.dstIp)
            ? verifiedThreat.metadata.dstIp.trim()
            : '$EXTERNAL_NET';
        const domain = verifiedThreat.metadata?.domain ? safeRuleText(verifiedThreat.metadata.domain, 80) : null;
        const contentMatch = domain ? ` dns.query; content:"${domain}"; nocase;` : '';

        return `# NexusThreatNet Verified Rule (Nullifier: ${nullifierPrefix}...)
alert tcp $HOME_NET any -> ${dstIp} any (msg:"NEXUSTHREATNET ${tacticName} Verified Indicator"; flow:to_server,established;${contentMatch} threshold:type limit,track by_src,count 1,seconds 3600; classtype:trojan-activity; sid:${sid}; rev:1;)`;
    }

    static exportWazuhAlert(verifiedThreat) {
        const tacticId = parseInt(verifiedThreat.tacticId, 10) || 11;
        const severity = parseInt(verifiedThreat.severity, 10) || 3;
        return {
            timestamp: new Date().toISOString(),
            rule: {
                id: '100' + tacticId,
                level: severity * 2,
                description: `NexusThreatNet Verified Threat: ${MITRE_TACTIC_NAMES[tacticId] || 'Anomaly'}`,
                groups: ['nexusthreatnet', 'mitre_attack', 'threat_intel']
            },
            data: {
                zk_threat_id: safeRuleText(verifiedThreat.id, 48),
                nullifier: String(verifiedThreat.nullifier || '').replace(/[^a-zA-Z0-9]/g, ''),
                threat_commitment: String(verifiedThreat.threatCommitment || '').replace(/[^a-zA-Z0-9]/g, ''),
                severity,
                mitre_tactic: MITRE_TACTIC_NAMES[tacticId] || 'Unknown',
                cryptographic_status: 'MATHEMATICALLY_VERIFIED_GROTH16',
                consortium_root: String(verifiedThreat.consortiumRoot || '').replace(/[^a-zA-Z0-9]/g, '')
            }
        };
    }

    /**
     * Format a verified threat or security audit event into ArcSight Common Event Format (CEF).
     */
    static formatCEF({ eventId, name, severity = 5, extension = {} }) {
        const cleanId = safeRuleText(eventId, 48).replace(/\|/g, '_');
        const cleanName = safeRuleText(name, 80).replace(/\|/g, '_');
        const sev = Math.min(10, Math.max(1, parseInt(severity, 10) || 5));
        const extStr = Object.entries(extension)
            .filter(([, v]) => v !== undefined && v !== null)
            .map(([k, v]) => `${safeRuleText(k, 24).replace(/[= ]/g, '')}=${safeRuleText(v, 96).replace(/=/g, '\\=')}`)
            .join(' ');
        return `CEF:0|NexusThreatNet|EnterpriseNode|3.0|${cleanId}|${cleanName}|${sev}|${extStr}`;
    }
}

/**
 * Real-Time SIEM Push Streamer (Google SecOps / Splunk HEC / Webhook JSON + CEF)
 * Configured via SIEM_WEBHOOK_URL (and optional SIEM_WEBHOOK_TOKEN).
 */
class SIEMStreamer {
    constructor(options = {}) {
        const rawUrl = options.webhookUrl || process.env.SIEM_WEBHOOK_URL || null;
        this.webhookUrl = isSafeWebhookUrl(rawUrl) ? rawUrl : null;
        this.bearerToken = options.bearerToken || process.env.SIEM_WEBHOOK_TOKEN || null;
        this.hmacSecret = options.secret || process.env.ZK_SESSION_SECRET || 'nexusthreatnet-siem-stream';
        this.metrics = {
            enabled: Boolean(this.webhookUrl),
            dispatchedTotal: 0,
            failedTotal: 0,
            lastDispatchAt: null
        };
    }

    async _dispatch(envelope) {
        if (!this.webhookUrl || typeof fetch !== 'function') return { skipped: true };
        const body = JSON.stringify(envelope);
        const signature = crypto.createHmac('sha256', this.hmacSecret).update(body).digest('hex');
        const headers = {
            'Content-Type': 'application/json',
            'X-NexusThreatNet-Signature': `sha256=${signature}`
        };
        if (this.bearerToken) {
            headers['Authorization'] = `Bearer ${this.bearerToken}`;
        }

        let lastRes = null;
        for (let attempt = 0; attempt < 2; attempt++) {
            try {
                const res = await fetch(this.webhookUrl, {
                    method: 'POST',
                    headers,
                    body,
                    signal: AbortSignal.timeout(2500)
                });
                this.metrics.lastDispatchAt = new Date().toISOString();
                if (res.ok) {
                    this.metrics.dispatchedTotal++;
                    return { delivered: true, status: res.status };
                }
                lastRes = { delivered: false, status: res.status };
                if (res.status < 500) break;
            } catch (err) {
                lastRes = { delivered: false, error: err.message };
            }
            if (attempt === 0) await new Promise(r => setTimeout(r, 200));
        }
        this.metrics.failedTotal++;
        return lastRes;
    }

    emitThreatEvent(verifiedThreat, requestId = null) {
        const tactic = MITRE_TACTIC_NAMES[verifiedThreat.tacticId] || 'Anomaly';
        const cef = SIEMExporter.formatCEF({
            eventId: verifiedThreat.id,
            name: `NexusThreatNet Verified Threat - ${tactic}`,
            severity: (verifiedThreat.severity || 3) * 2,
            extension: {
                externalId: verifiedThreat.id,
                cs1Label: 'Nullifier',
                cs1: String(verifiedThreat.nullifier || '').slice(0, 32),
                cs2Label: 'Tactic',
                cs2: tactic,
                dst: verifiedThreat.metadata?.dstIp
            }
        });
        return this._dispatch({
            source: 'NexusThreatNet',
            category: 'THREAT_INTELLIGENCE',
            timestamp: new Date().toISOString(),
            requestId,
            cef,
            event: SIEMExporter.exportWazuhAlert(verifiedThreat)
        });
    }

    emitSecurityEvent(auditEntry) {
        const cef = SIEMExporter.formatCEF({
            eventId: auditEntry.eventType,
            name: `NexusThreatNet Security Audit - ${auditEntry.eventType}`,
            severity: auditEntry.eventType.includes('FAILED') || auditEntry.eventType.includes('TAMPER') ? 8 : 5,
            extension: {
                externalId: auditEntry.id,
                src: auditEntry.ip,
                suser: auditEntry.actorKeyId || auditEntry.keyId
            }
        });
        return this._dispatch({
            source: 'NexusThreatNet',
            category: 'SECURITY_AUDIT',
            timestamp: auditEntry.timestamp,
            cef,
            event: auditEntry
        });
    }
}

module.exports = { SIEMExporter, SIEMStreamer };
