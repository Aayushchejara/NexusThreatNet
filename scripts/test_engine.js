/**
 * NexusThreatNet End-to-End Cryptographic Test Suite
 * Tests actual zk-SNARK proof generation, verification, and tamper detection.
 */

const { NexusThreatEngine } = require('../core/zk_engine');
const { PoseidonMerkleTree } = require('../core/merkle_tree');

async function runTestSuite() {
    console.log('===============================================================');
    console.log('       🛡️  NexusThreatNet: End-to-End Cryptographic Test Suite     ');
    console.log('===============================================================\n');

    const engine = await NexusThreatEngine.init();
    console.log('[✓] Poseidon cryptographic engine initialized on BN128 curve.');

    // -------------------------------------------------------------
    // TEST 1: CONSORTIUM SETUP & ANONYMOUS THREAT REPORTING
    // -------------------------------------------------------------
    console.log('\n--- [TEST 1: Anonymous Threat Reporting with Zero-Knowledge Proof] ---');

    const consortiumTree = await PoseidonMerkleTree.create(10); // 1024 members capacity
    
    // Create 5 member enterprises with secret keys
    const enterprises = [
        { name: 'JPMorgan Chase (Node-1)', sk: 123456789101112n, id: 101n },
        { name: 'Bank of America (Node-2)', sk: 223456789101112n, id: 102n },
        { name: 'Google Cloud SOC (Node-3)', sk: 323456789101112n, id: 103n },
        { name: 'CrowdStrike Intelligence (Node-4)', sk: 423456789101112n, id: 104n },
        { name: 'CISA National Cyber (Node-5)', sk: 523456789101112n, id: 105n }
    ];

    console.log(`[+] Enrolling ${enterprises.length} enterprises into Consortium Merkle Tree...`);
    for (let i = 0; i < enterprises.length; i++) {
        const ent = enterprises[i];
        const commitment = engine.generateOrgCommitment(ent.sk, ent.id);
        const idx = consortiumTree.insert(commitment);
        console.log(`    ├── Enrolled ${ent.name} at leaf index [${idx}] | Commitment: ${commitment.toString().substring(0, 16)}...`);
    }

    const consortiumRoot = consortiumTree.getRoot();
    console.log(`[✓] Consortium Merkle Root computed: ${consortiumRoot}`);

    // Enterprise 3 (Google Cloud SOC) anonymously reports an APT zero-day
    const reportingOrg = enterprises[2];
    const orgIndex = 2;
    const merkleProof = consortiumTree.getProof(orgIndex);

    // Private Threat Details
    const threatSignature = 98765432109876543210n; // Raw sha256/fingerprint of the C2 implant
    const salt = 112233445566778899n;             // Blinding salt
    const tactic = 11;                             // Command and Control (MITRE Tactic 11)
    const severity = 5;                           // Critical Severity
    const epoch = 20261104n;                       // Discrete time window

    console.log(`\n[+] Prover (${reportingOrg.name}) generating Groth16 zk-SNARK proof...`);
    console.log('    • Private: Secret Key, Org ID, Raw Threat Signature, Salt');
    console.log('    • Public Signals: Consortium Root, Nullifier, Threat Commitment, Tactic=11, Severity=5, Epoch');

    const reportProof = await engine.generateAnonymousThreatProof({
        orgSecretKey: reportingOrg.sk,
        orgId: reportingOrg.id,
        merkleProof,
        threatSignature,
        salt,
        tactic,
        severity,
        epoch
    });

    console.log(`[✓] ZK-Proof generated successfully in ${reportProof.metadata.proofTimeMs}ms!`);
    console.log(`    ├── Nullifier: ${reportProof.metadata.nullifier}`);
    console.log(`    └── Threat Commitment: ${reportProof.metadata.threatCommitment}`);

    // VERIFICATION
    console.log('\n[+] Verifying proof on Consortium Verifier Node (ZERO private data revealed)...');
    const verifyResult = await engine.verifyAnonymousThreatProof(reportProof.proof, reportProof.publicSignals);
    
    console.log(`[✓] Verification Result: ${verifyResult.isValid ? '✅ VALID (MATCHED)' : '❌ INVALID'}`);
    console.log(`    • Verification Time: ${verifyResult.verifyTimeMs}ms`);

    if (!verifyResult.isValid) {
        throw new Error('Test 1 failed: Valid proof was rejected!');
    }

    // TAMPER TEST: Modify public signal (e.g. attacker tries to change Severity from 5 to 1)
    console.log('\n[+] Tamper-Resistance Test: Modifying public severity signal in transit...');
    const tamperedSignals = [...reportProof.publicSignals];
    tamperedSignals[4] = "1"; // Change severity 5 to 1
    const tamperedResult = await engine.verifyAnonymousThreatProof(reportProof.proof, tamperedSignals);
    console.log(`    • Tampered Proof Accepted?: ${tamperedResult.isValid ? '❌ FAILED SECURITY (TAMPER NOT DETECTED)' : '✅ REJECTED (CRYPTOGRAPHIC TAMPER DETECTED!)'}`);

    if (tamperedResult.isValid) {
        throw new Error('Security failure: Tampered proof was accepted!');
    }

    // -------------------------------------------------------------
    // TEST 2: BLIND IOC INTERSECTION (QUERY WITHOUT REVEALING)
    // -------------------------------------------------------------
    console.log('\n\n--- [TEST 2: Blind IOC Matching in Threat Cluster] ---');

    const threatClusterTree = await PoseidonMerkleTree.create(10);
    const knownMaliciousHashes = [
        1111111111111111n,
        2222222222222222n,
        3333333333333333n, // Target malware hash
        4444444444444444n,
        5555555555555555n
    ];

    console.log(`[+] Inserting ${knownMaliciousHashes.length} known zero-day hashes into Threat Cluster Tree...`);
    for (const h of knownMaliciousHashes) {
        threatClusterTree.insert(h);
    }

    // A bank's SOC finds a suspicious binary on an executive laptop with hash 3333333333333333n
    const observedSuspiciousHash = 3333333333333333n;
    const matchIndex = 2;
    const iocMerkleProof = threatClusterTree.getProof(matchIndex);
    const queryNonce = 998877665544332211n;
    const querySessionId = 42n;

    console.log('\n[+] SOC generating Blind IOC Match Proof...');
    console.log('    • Bank proves their observed hash matches the cluster WITHOUT sending the hash to anyone!');

    const blindMatchProof = await engine.generateBlindIOCProof({
        observedIOC: observedSuspiciousHash,
        merkleProof: iocMerkleProof,
        queryNonce,
        querySessionId
    });

    console.log(`[✓] Blind Match Proof generated in ${blindMatchProof.metadata.proofTimeMs}ms!`);

    console.log('\n[+] Consortium Verifier validating Blind Match Proof...');
    const blindVerifyResult = await engine.verifyBlindIOCProof(blindMatchProof.proof, blindMatchProof.publicSignals);
    console.log(`[✓] Blind Match Verification: ${blindVerifyResult.isValid ? '✅ VERIFIED MATCH (ZERO DATA LEAKED)' : '❌ INVALID'}`);

    if (!blindVerifyResult.isValid) {
        throw new Error('Test 2 failed: Valid blind match proof was rejected!');
    }

    // Security check 1: Zero-leaf Blind IOC bypass must be rejected
    let zeroLeafBlocked = false;
    try {
        await engine.generateBlindIOCProof({
            observedIOC: 0n,
            merkleProof: threatClusterTree.getProof(0),
            queryNonce,
            querySessionId
        });
    } catch {
        zeroLeafBlocked = true;
    }
    if (!zeroLeafBlocked) {
        throw new Error('Security failure: Zero-leaf Blind IOC proof was not blocked!');
    }
    console.log('[✓] Zero-Leaf Padding Attack: ✅ REJECTED (observedIOC = 0 blocked)');

    // Security check 2: Varying salt for identical threatSignature in same epoch yields identical nullifier
    const altSaltProof = await engine.generateAnonymousThreatProof({
        orgSecretKey: reportingOrg.sk,
        orgId: reportingOrg.id,
        merkleProof,
        threatSignature,
        salt: 999999999999n,
        tactic,
        severity,
        epoch
    });
    if (altSaltProof.metadata.nullifier !== reportProof.metadata.nullifier) {
        throw new Error('Security failure: Varying salt produced a different nullifier!');
    }
    console.log('[✓] Anti-Salt-Spam Nullifier Binding: ✅ VERIFIED (identical nullifier enforced)');

    console.log('\n===============================================================');
    console.log('   🎉 ALL TESTS PASSED! ZERO-KNOWLEDGE ENGINE IS 100% OPERATIONAL');
    console.log('===============================================================\n');
}

runTestSuite().then(() => {
    process.exit(0);
}).catch(err => {
    console.error('[!] Test suite failed:', err);
    process.exit(1);
});
