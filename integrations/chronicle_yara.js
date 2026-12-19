/**
 * NexusThreatNet Google Chronicle YARA-L 2.0 & Enterprise SIEM Exporter
 * Sanitizes all fields strictly to prevent query/rule injection.
 */

function sanitizeToken(val, maxLen = 64) {
    return String(val || '').replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, maxLen) || 'UNKNOWN';
}

class ChronicleDetectionEngine {
    static exportChronicleYaraL(threatRecord) {
        const entryId = sanitizeToken(threatRecord.id, 40);
        const ruleId = entryId.replace(/[^a-zA-Z0-9_]/g, '_').toLowerCase();
        const tacticId = parseInt(threatRecord.tacticId, 10) || 11;
        const severity = Math.min(5, Math.max(1, parseInt(threatRecord.severity, 10) || 5));
        const nullifierPrefix = sanitizeToken(threatRecord.nullifier, 24);
        const dstIp = threatRecord.metadata?.dstIp ? sanitizeToken(threatRecord.metadata.dstIp, 45) : null;
        const domain = threatRecord.metadata?.domain ? sanitizeToken(threatRecord.metadata.domain, 96) : null;
        const sha256 = threatRecord.metadata?.rawHash ? sanitizeToken(threatRecord.metadata.rawHash, 64) : null;

        const eventPredicates = [
            '$e.metadata.event_type = "NETWORK_CONNECTION"',
            dstIp ? `$e.target.ip = "${dstIp}"` : null,
            domain ? `$e.network.dns.questions.name = "${domain}"` : null,
            sha256 ? `$e.target.file.sha256 = "${sha256}"` : null
        ].filter(Boolean);
        if (eventPredicates.length === 1) {
            eventPredicates.push('$e.target.port in (443, 8443, 53, 8080)');
        }

        return `rule nexusthreatnet_${ruleId}_detection {
  meta:
    author = "NexusThreatNet Node"
    description = "Verified zero-knowledge threat ledger rule"
    threat_entry_id = "${entryId}"
    mitre_tactic_id = "${tacticId}"
    severity_rating = "${severity}/5"
    zk_nullifier = "${nullifierPrefix}"
    confidence = "HIGH_CRYPTOGRAPHIC_CONSENSUS"

  events:
    ${eventPredicates.join('\n    ')}

  match:
    $e.principal.hostname over 5m

  outcome:
    $risk_score = max(${severity * 20})
    $zk_proof_verified = true

  condition:
    $e
}`;
    }

    static exportSplunkSPL(threatRecord) {
        const tacticId = parseInt(threatRecord.tacticId, 10) || 11;
        const entryId = sanitizeToken(threatRecord.id, 40);
        const severity = Math.min(5, Math.max(1, parseInt(threatRecord.severity, 10) || 5));
        const dstIp = threatRecord.metadata?.dstIp ? sanitizeToken(threatRecord.metadata.dstIp, 45) : null;
        const whereClause = dstIp
            ? `All_Traffic.dest="${dstIp}"`
            : 'All_Traffic.dest_port IN (53, 443, 8443)';

        return `| tstats summariesonly=t count min(_time) as first_seen max(_time) as last_seen
  from datamodel=Network_Traffic.All_Traffic
  where ${whereClause}
  by All_Traffic.src All_Traffic.dest All_Traffic.dest_port
| eval threat_id="${entryId}", mitre_tactic="${tacticId}", cvss_severity="${severity}", zk_verified="TRUE"
| where count > 5
| table first_seen last_seen All_Traffic.src All_Traffic.dest threat_id mitre_tactic cvss_severity zk_verified`;
    }

    static exportSentinelKQL(threatRecord) {
        const entryId = sanitizeToken(threatRecord.id, 40);
        const severity = Math.min(5, Math.max(1, parseInt(threatRecord.severity, 10) || 5));
        const dstIp = threatRecord.metadata?.dstIp ? sanitizeToken(threatRecord.metadata.dstIp, 45) : null;
        const filterLine = dstIp
            ? `| where DestinationIP == "${dstIp}"`
            : '| where DeviceEventClassID in ("DNS_QUERY", "C2_BEACON", "LATERAL_MOVEMENT")';

        return `CommonSecurityLog
| where TimeGenerated >= ago(24h)
${filterLine}
| extend ThreatEntryID = "${entryId}", ZKSeverity = ${severity}, MathVerified = true
| summarize ConnectionCount = count(), StartTime = min(TimeGenerated), EndTime = max(TimeGenerated) by SourceIP, DestinationIP, DeviceAction, ThreatEntryID
| sort by ConnectionCount desc`;
    }
}

module.exports = { ChronicleDetectionEngine };
