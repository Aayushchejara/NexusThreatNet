/**
 * NexusThreatNet MITRE ATT&CK Enterprise Matrix v15 Navigator Engine
 * Computes 100% real-time hit counts and heat intensity strictly from verified ZK threats,
 * live network detections, and canary triggers — zero static/simulated baseline numbers.
 */

const MITRE_TACTICS_ENTERPRISE_V15 = [
    {
        id: 'TA0043',
        code: 14,
        name: 'Reconnaissance',
        techniques: [
            { id: 'T1595', name: 'Active Scanning', severity: 2 },
            { id: 'T1590', name: 'Gather Victim Network Info', severity: 3 }
        ]
    },
    {
        id: 'TA0042',
        code: 13,
        name: 'Resource Development',
        techniques: [
            { id: 'T1583', name: 'Acquire Infrastructure', severity: 3 },
            { id: 'T1588', name: 'Obtain Capabilities', severity: 4 }
        ]
    },
    {
        id: 'TA0001',
        code: 1,
        name: 'Initial Access',
        techniques: [
            { id: 'T1190', name: 'Exploit Public-Facing App', severity: 5 },
            { id: 'T1078', name: 'Valid Accounts (Cloud / AD)', severity: 4 }
        ]
    },
    {
        id: 'TA0002',
        code: 2,
        name: 'Execution',
        techniques: [
            { id: 'T1059', name: 'Command & Scripting Interpreter', severity: 4 },
            { id: 'T1204', name: 'User Execution', severity: 3 }
        ]
    },
    {
        id: 'TA0003',
        code: 3,
        name: 'Persistence',
        techniques: [
            { id: 'T1547', name: 'Boot or Logon Autostart', severity: 4 },
            { id: 'T1053', name: 'Scheduled Task/Job', severity: 3 }
        ]
    },
    {
        id: 'TA0004',
        code: 4,
        name: 'Privilege Escalation',
        techniques: [
            { id: 'T1068', name: 'Exploitation for Privilege Escalation', severity: 5 },
            { id: 'T1548', name: 'Abuse Elevation Control Mechanism', severity: 4 }
        ]
    },
    {
        id: 'TA0005',
        code: 5,
        name: 'Defense Evasion',
        techniques: [
            { id: 'T1027', name: 'Obfuscated Files or Information', severity: 4 },
            { id: 'T1070', name: 'Indicator Removal on Host', severity: 3 }
        ]
    },
    {
        id: 'TA0006',
        code: 6,
        name: 'Credential Access',
        techniques: [
            { id: 'T1003', name: 'OS Credential Dumping (LSASS)', severity: 5 },
            { id: 'T1110', name: 'Brute Force / Kerberoasting', severity: 4 }
        ]
    },
    {
        id: 'TA0007',
        code: 7,
        name: 'Discovery',
        techniques: [
            { id: 'T1087', name: 'Account Discovery', severity: 3 },
            { id: 'T1082', name: 'System Information Discovery', severity: 2 }
        ]
    },
    {
        id: 'TA0008',
        code: 8,
        name: 'Lateral Movement',
        techniques: [
            { id: 'T1021', name: 'Remote Services (RDP/SSH/WMI)', severity: 4 },
            { id: 'T1570', name: 'Lateral Tool Transfer', severity: 4 }
        ]
    },
    {
        id: 'TA0009',
        code: 9,
        name: 'Collection',
        techniques: [
            { id: 'T1005', name: 'Data from Local System', severity: 3 },
            { id: 'T1560', name: 'Archive Collected Data', severity: 3 }
        ]
    },
    {
        id: 'TA0011',
        code: 11,
        name: 'Command and Control',
        techniques: [
            { id: 'T1071', name: 'Application Layer Protocol (DNS/HTTP)', severity: 5 },
            { id: 'T1573', name: 'Encrypted Channel', severity: 4 }
        ]
    },
    {
        id: 'TA0010',
        code: 10,
        name: 'Exfiltration',
        techniques: [
            { id: 'T1048', name: 'Exfiltration Over Alternative Protocol', severity: 5 },
            { id: 'T1041', name: 'Exfiltration Over C2 Channel', severity: 5 }
        ]
    },
    {
        id: 'TA0040',
        code: 12,
        name: 'Impact',
        techniques: [
            { id: 'T1486', name: 'Data Encrypted for Impact (Ransomware)', severity: 5 },
            { id: 'T1489', name: 'Service Stop / Wiper', severity: 5 }
        ]
    }
];

class MitreNavigatorEngine {
    static getMatrixOverview(activeThreats = []) {
        return MITRE_TACTICS_ENTERPRISE_V15.map(tactic => {
            const matches = activeThreats.filter(t => Number(t.tactic) === tactic.code || Number(t.tacticId) === tactic.code);
            const totalHits = matches.length;
            const maxSeverity = matches.length > 0 ? Math.max(...matches.map(m => Number(m.severity) || 1)) : 0;

            let heatLevel = 'NOMINAL';
            let heatColor = '#716182'; // Dusty Purple
            if (maxSeverity >= 5 || totalHits >= 5) {
                heatLevel = 'CRITICAL';
                heatColor = '#f9c04b'; // Gold
            } else if (totalHits > 0) {
                heatLevel = 'ELEVATED';
                heatColor = '#9685a8'; // Bright Dusty Purple
            }

            return {
                id: tactic.id,
                tacticCode: tactic.code,
                name: tactic.name,
                techniquesCount: tactic.techniques.length,
                totalHits,
                maxSeverity,
                heatLevel,
                heatColor,
                activeNexusThreats: matches.map(m => m.id),
                techniques: tactic.techniques
            };
        });
    }
}

module.exports = { MitreNavigatorEngine, MITRE_TACTICS_ENTERPRISE_V15 };
