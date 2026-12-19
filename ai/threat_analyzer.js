/**
 * NexusThreatNet AI Threat Narrative & Adversary Attribution Engine
 * Correlates zero-knowledge public signals against MITRE ATT&CK patterns,
 * predicts likely state-sponsored threat actors, and computes probabilistic next-stage kill chains.
 */

const { MITRE_TACTIC_NAMES } = require('../integrations/stix_bridge');

// Probabilistic Transition Matrix between MITRE ATT&CK Stages
const KILL_CHAIN_TRANSITIONS = {
    1:  [{ tacticId: 2, name: 'Execution', probability: 0.88 }, { tacticId: 3, name: 'Persistence', probability: 0.74 }],
    2:  [{ tacticId: 5, name: 'Defense Evasion', probability: 0.85 }, { tacticId: 6, name: 'Credential Access', probability: 0.79 }],
    3:  [{ tacticId: 4, name: 'Privilege Escalation', probability: 0.82 }, { tacticId: 5, name: 'Defense Evasion', probability: 0.75 }],
    4:  [{ tacticId: 6, name: 'Credential Access', probability: 0.91 }, { tacticId: 7, name: 'Discovery', probability: 0.80 }],
    5:  [{ tacticId: 6, name: 'Credential Access', probability: 0.84 }, { tacticId: 11, name: 'Command and Control', probability: 0.77 }],
    6:  [{ tacticId: 8, name: 'Lateral Movement', probability: 0.93 }, { tacticId: 7, name: 'Discovery', probability: 0.86 }],
    7:  [{ tacticId: 8, name: 'Lateral Movement', probability: 0.88 }, { tacticId: 9, name: 'Collection', probability: 0.81 }],
    8:  [{ tacticId: 9, name: 'Collection', probability: 0.89 }, { tacticId: 11, name: 'Command and Control', probability: 0.85 }],
    9:  [{ tacticId: 10, name: 'Exfiltration', probability: 0.94 }, { tacticId: 12, name: 'Impact', probability: 0.72 }],
    10: [{ tacticId: 12, name: 'Impact (Ransomware / Destructive Wipe)', probability: 0.86 }],
    11: [{ tacticId: 10, name: 'Exfiltration', probability: 0.87 }, { tacticId: 8, name: 'Lateral Movement', probability: 0.78 }],
    12: [{ tacticId: 10, name: 'Secondary Data Leak Extortion', probability: 0.65 }]
};

// Known Threat Actor Signatures & Profiles
const ADVERSARY_PROFILES = [
    {
        name: 'APT29 / Cozy Bear (Foreign Intelligence)',
        targetSectors: ['Government', 'Cloud Infrastructure', 'Financial'],
        favoriteTactics: [1, 2, 5, 11],
        signatureCharacteristics: 'Stealth memory manipulation, supply chain trojans, minimal disk footprint'
    },
    {
        name: 'Lazarus Group (State-Sponsored Cybercrime)',
        targetSectors: ['Banking', 'Cryptocurrency', 'Defense Aerospace'],
        favoriteTactics: [2, 6, 11, 12],
        signatureCharacteristics: 'Custom C2 beaconing, multi-stage loaders, high-consequence wiper payloads'
    },
    {
        name: 'Volt Typhoon (Critical Infrastructure Infiltration)',
        targetSectors: ['Telecommunications', 'Energy', 'Transportation'],
        favoriteTactics: [1, 3, 5, 7],
        signatureCharacteristics: 'Living-off-the-land binaries (LOLBins), pre-positioning, zero malware binaries'
    },
    {
        name: 'FIN7 / Carbanak (Syndicate Cyber Extortion)',
        targetSectors: ['Retail', 'Hospitality', 'E-Commerce'],
        favoriteTactics: [1, 6, 8, 10],
        signatureCharacteristics: 'Point-of-sale memory scrapers, PowerShell obfuscation, lateral token forging'
    }
];

class AIThreatAnalyzer {
    /**
     * Conducts autonomous AI threat correlation on a verified ZK threat
     */
    static analyzeThreat(verifiedThreat) {
        const tacticId = verifiedThreat.tacticId;
        const tacticName = MITRE_TACTIC_NAMES[tacticId] || 'Tactical Anomaly';
        const severity = verifiedThreat.severity;

        // 1. Predict Next Kill-Chain Invasions
        const predictedNextStages = KILL_CHAIN_TRANSITIONS[tacticId] || [
            { tacticId: 11, name: 'Command and Control', probability: 0.70 }
        ];

        // 2. Compute Adversary Attribution Score
        const attributionScores = ADVERSARY_PROFILES.map(actor => {
            const matchesTactic = actor.favoriteTactics.includes(tacticId);
            const score = matchesTactic ? (0.65 + (severity * 0.06)) : (0.25 + (severity * 0.03));
            return {
                actorName: actor.name,
                confidenceScore: Math.min(0.96, parseFloat(score.toFixed(2))),
                targetSectors: actor.targetSectors,
                signatureCharacteristics: actor.signatureCharacteristics
            };
        }).sort((a, b) => b.confidenceScore - a.confidenceScore);

        const primaryActor = attributionScores[0];

        // 3. Synthesize Executive CISO Summary
        const executiveBrief = `ALERT SUMMARY: Threat entry [${verifiedThreat.id}] confirmed via Zero-Knowledge consensus. ` +
            `Adversary activity matches MITRE Tactic '${tacticName}' (Severity ${severity}/5). ` +
            `Pattern heuristics indicate high alignment with ${primaryActor.actorName} (${Math.round(primaryActor.confidenceScore * 100)}% match). ` +
            `Autonomous defense posture mandates immediate pre-emptive monitoring of '${predictedNextStages[0].name}' vectors.`;

        return {
            threatId: verifiedThreat.id,
            tacticId,
            tacticName,
            severity,
            attribution: {
                primaryAttribution: primaryActor.actorName,
                confidence: primaryActor.confidenceScore,
                allRankedActors: attributionScores
            },
            killChainPrediction: {
                currentStage: tacticName,
                predictedNextStages
            },
            executiveBrief,
            timestamp: new Date().toISOString()
        };
    }
}

module.exports = { AIThreatAnalyzer };
