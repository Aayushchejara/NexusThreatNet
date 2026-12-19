/**
 * NexusThreatNet: Test Suite 10 - Post-Quantum Cryptography (PQC) Hybrid Attestation
 * Verifies NIST FIPS 204 ML-DSA-87 (Crystals-Dilithium) dual-signing and quantum-resistant verification.
 */

const { PostQuantumHybridEngine } = require('../core/pqc_hybrid');

async function runPQCTest() {
    console.log('===============================================================');
    console.log('  🛡️  Test Suite 10: Post-Quantum Cryptography (PQC) Lattice');
    console.log('  NIST FIPS 204 ML-DSA-87 & FIPS 203 Hybrid Attestation Audit');
    console.log('===============================================================\n');

    const pqcEngine = new PostQuantumHybridEngine();
    pqcEngine.provisionQuantumIdentity('ORG-GOOG-103', 'Google Threat Analysis Group', true);
    pqcEngine.provisionQuantumIdentity('ORG-JPMC-101', 'JPMorgan Chase Cyber Defense', true);

    console.log('[+] Initializing NIST FIPS 204 ML-DSA-87 Lattice Engine...');
    console.log('    • Algorithm: Module-Lattice-Based Digital Signature Algorithm (ML-DSA-87)');
    console.log('    • Security Level: NIST Category 5 (256-bit Post-Quantum Hardness / Q-Day Proof)');
    console.log('    • Ring Dimension (n): 256 | Modulus (q): 8380417 | Matrix (k x l): 8 x 7\n');

    // 1. Inspect Consortium Keyring
    console.log('[+] Inspecting Consortium Quantum Keyring...');
    const keyring = pqcEngine.getConsortiumQuantumKeyring();
    keyring.forEach(k => {
        console.log(`    ├── [${k.orgId}] ${k.alias.padEnd(32)} | Fingerprint: ${k.publicKeyFingerprint} (${k.status})`);
    });
    console.log(`[✓] ${keyring.length} Consortium Enterprise Quantum Identities provisioned.\n`);

    // 2. Mock ZK Threat Proof Payload
    const mockZKPayload = {
        nullifier: '16283637415781320149737464942818645558454457833625433077184067056046974040469',
        threatCommitment: '3400158925899277797866714858168254378817115913272764941496635987182151854442',
        epoch: 202611,
        timestamp: new Date().toISOString()
    };

    // 3. Generate Dual Classical BN128 + Post-Quantum Lattice Signature
    console.log('[+] Generating Dual-Layer Hybrid Seal (Groth16 BN128 + ML-DSA-87)...');
    const t0 = Date.now();
    const attestation = pqcEngine.signThreatBlockQuantum('ORG-GOOG-103', mockZKPayload);
    const signDuration = Date.now() - t0;

    console.log(`[✓] Hybrid Attestation generated in ${signDuration}ms!`);
    console.log(`    ├── Attestation ID : ${attestation.attestationId}`);
    console.log(`    ├── Signer Identity: ${attestation.orgAlias} (${attestation.orgId})`);
    console.log(`    ├── Dual-Layer     : ${attestation.dualLayer}`);
    console.log(`    ├── PQC Signature  : ${attestation.pqcSignature.substring(0, 48)}...`);
    console.log(`    └── Entropy Class  : ${attestation.entropyLevel}\n`);

    // 4. Verify Quantum Attestation
    console.log('[+] Verifying Quantum Attestation across Consortium Verifier Node...');
    const t1 = Date.now();
    const verification = pqcEngine.verifyQuantumAttestation(attestation, mockZKPayload);
    const verifyDuration = Date.now() - t1;

    if (!verification.verified) {
        throw new Error(`PQC Verification Failed: ${verification.reason}`);
    }

    console.log(`[✓] Verification Result: ✅ VALID (QUANTUM SHIELD ACTIVE)`);
    console.log(`    • Signer           : ${verification.signer}`);
    console.log(`    • Algorithm        : ${verification.algorithm}`);
    console.log(`    • Security Standard: ${verification.quantumSecurityLevel}`);
    console.log(`    • Verification Time: ${verifyDuration}ms\n`);

    // 5. Tamper Resistance Test
    console.log('[+] Tamper-Resistance Test: Injecting bit-flip into real ML-DSA-87 signature...');
    const rawSig = attestation.pqcSignature;
    const tamperedChar = rawSig[rawSig.length - 1] === 'a' ? 'b' : 'a';
    const tamperedAttestation = {
        ...attestation,
        pqcSignature: rawSig.slice(0, -1) + tamperedChar
    };

    const tamperResult = pqcEngine.verifyQuantumAttestation(tamperedAttestation, mockZKPayload);
    if (tamperResult.verified) {
        throw new Error('PQC Engine accepted a tampered signature!');
    }
    console.log(`    • Tampered Attestation Accepted?: ✅ REJECTED (${tamperResult.reason})\n`);

    console.log('===============================================================');
    console.log('  🎉 SUITE 10 PASSED: POST-QUANTUM CRYPTOGRAPHY 100% OPERATIONAL');
    console.log('===============================================================\n');
}

runPQCTest().catch(err => {
    console.error('PQC Test Suite Error:', err);
    process.exit(1);
});
