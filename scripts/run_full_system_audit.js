/**
 * NexusThreatNet Verification Suite Runner
 * Executes all 11 verification suites covering Groth16 circuits, P2P gossip,
 * Solidity verifier calldata, fleet compliance, sensors, IAM/TAXII/SOAR,
 * honeytoken deception, forensics/MPC/HSM, PoE escrow, ML-DSA-87, and threat graph.
 */

const { execSync } = require('child_process');

const SUITES = [
    { name: 'Core ZK Engine & Tamper Tests', script: 'node scripts/test_engine.js' },
    { name: 'Multi-Node P2P Gossip Cluster', script: 'node scripts/launch_p2p_cluster.js' },
    { name: 'Solidity Verifier & Calldata Export', script: 'node scripts/test_contracts.js' },
    { name: 'Fleet Patch Compliance Attestation', script: 'node scripts/test_fleet_patch.js' },
    { name: 'Autonomous Sensor & P2P Ingestion', script: 'node scripts/test_autonomous_sensor.js' },
    { name: 'IAM, RBAC, TAXII 2.1, SOAR, Probes & OIDC', script: 'node scripts/test_enterprise_modules.js' },
    { name: 'Honeytoken Deception & Slashing', script: 'node scripts/test_honeytoken_deception.js' },
    { name: 'Sniffer, Binary Analyzer, MPC, HSM & Vault', script: 'node scripts/test_mastermind_suite.js' },
    { name: 'Proof-of-Exploit Escrow Circuit', script: 'node scripts/test_exploit_poc.js' },
    { name: 'ML-DSA-87 Post-Quantum Attestation', script: 'node scripts/test_pqc_hybrid.js' },
    { name: 'Knowledge Graph & MITRE ATT&CK v15', script: 'node scripts/test_threat_graph.js' }
];

async function runAudit() {
    console.log('======================================================================');
    console.log('  NexusThreatNet v3.0.0 - Verification Suite Runner (11 Suites)');
    console.log('======================================================================\n');

    const results = [];
    const overallStart = Date.now();

    for (let i = 0; i < SUITES.length; i++) {
        const suite = SUITES[i];
        console.log(`\n----------------------------------------------------------------------`);
        console.log(`[${i + 1}/${SUITES.length}] ${suite.name}`);
        console.log(`----------------------------------------------------------------------\n`);

        const start = Date.now();
        try {
            execSync(suite.script, { stdio: 'inherit' });
            const duration = Date.now() - start;
            results.push({ name: suite.name, status: 'PASS', durationMs: duration });
        } catch (err) {
            const duration = Date.now() - start;
            results.push({ name: suite.name, status: 'FAIL', durationMs: duration, error: err.message });
            console.error(`\n[FAIL] Suite ${i + 1} failed: ${suite.name}`);
            process.exit(1);
        }
    }

    const totalDuration = ((Date.now() - overallStart) / 1000).toFixed(2);
    const passed = results.filter((r) => r.status === 'PASS').length;

    console.log('\n======================================================================');
    console.log('  Verification Summary');
    console.log('======================================================================');
    results.forEach((r, idx) => {
        console.log(` [${r.status}] ${String(idx + 1).padStart(2, ' ')}. ${r.name.padEnd(46)} ${r.durationMs}ms`);
    });
    console.log('----------------------------------------------------------------------');
    console.log(` Result: ${passed}/${SUITES.length} suites passed in ${totalDuration}s`);
    console.log('======================================================================\n');
}

runAudit();
