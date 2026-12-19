/**
 * NexusThreatNet Cryptographic Ceremony & Key Generation Script
 * Automates the Phase 1 Powers of Tau setup (Power 14) and Phase 2 Groth16 circuit-specific keys.
 */

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT_DIR = path.join(__dirname, '..');
const CIRCUITS_DIR = path.join(ROOT_DIR, 'circuits');
const BUILD_DIR = path.join(ROOT_DIR, 'build');
const CIRCOM_EXE = path.join(ROOT_DIR, 'bin', process.platform === 'win32' ? 'circom.exe' : 'circom');

if (!fs.existsSync(BUILD_DIR)) {
    fs.mkdirSync(BUILD_DIR, { recursive: true });
}

function run(cmd) {
    console.log(`\x1b[36m[CEREMONY]\x1b[0m ${cmd}`);
    execSync(cmd, { stdio: 'inherit', cwd: ROOT_DIR });
}

async function main() {
    console.log('====================================================');
    console.log('   NexusThreatNet: Circom Compile & Groth16 Ceremony   ');
    console.log('====================================================');

    const ptau14 = path.join(BUILD_DIR, 'pot14_final.ptau');

    if (!fs.existsSync(ptau14)) {
        console.log('\n[+] Phase 1: Generating Powers of Tau (2^14 constraints)...');
        const ptau0 = path.join(BUILD_DIR, 'pot14_0000.ptau');
        const ptau1 = path.join(BUILD_DIR, 'pot14_0001.ptau');
        const randHex = crypto.randomBytes(32).toString('hex');

        run(`npx snarkjs powersoftau new bn128 14 "${ptau0}" -v`);
        run(`npx snarkjs powersoftau contribute "${ptau0}" "${ptau1}" --name="NexusThreatNet Genesis Entropy" -v -e="${randHex}"`);
        run(`npx snarkjs powersoftau prepare phase2 "${ptau1}" "${ptau14}" -v`);

        if (fs.existsSync(ptau0)) fs.unlinkSync(ptau0);
        if (fs.existsSync(ptau1)) fs.unlinkSync(ptau1);
        console.log('[OK] Phase 1 Powers of Tau completed successfully.');
    } else {
        console.log('[OK] Using existing Powers of Tau file (pot14_final.ptau).');
    }

    const circuits = [
        'anonymous_reporter',
        'blind_ioc_match',
        'fleet_patch_attestation',
        'honeytoken_deception',
        'exploit_poc_attestation'
    ];

    for (const circuit of circuits) {
        console.log(`\n[+] Compiling & Keying Circuit: [${circuit}]...`);
        const circomPath = path.join(CIRCUITS_DIR, `${circuit}.circom`);
        if (fs.existsSync(CIRCOM_EXE) && fs.existsSync(circomPath)) {
            run(`"${CIRCOM_EXE}" "${circomPath}" --r1cs --wasm --sym -o "${BUILD_DIR}"`);
        }

        const r1csPath = path.join(BUILD_DIR, `${circuit}.r1cs`);
        const zkey0 = path.join(BUILD_DIR, `${circuit}_0000.zkey`);
        const zkeyFinal = path.join(BUILD_DIR, `${circuit}_final.zkey`);
        const vKeyPath = path.join(BUILD_DIR, `${circuit}_vkey.json`);

        if (!fs.existsSync(r1csPath)) {
            console.error(`[!] R1CS file not found for ${circuit}. Compile circuit first!`);
            continue;
        }

        const entropy = crypto.randomBytes(32).toString('hex');
        run(`npx snarkjs groth16 setup "${r1csPath}" "${ptau14}" "${zkey0}"`);
        run(`npx snarkjs zkey contribute "${zkey0}" "${zkeyFinal}" --name="NexusThreatNet Node Contributor" -v -e="${entropy}"`);
        run(`npx snarkjs zkey export verificationkey "${zkeyFinal}" "${vKeyPath}"`);

        if (fs.existsSync(zkey0)) fs.unlinkSync(zkey0);
        console.log(`[OK] Key generation complete for [${circuit}]. Verification key: ${vKeyPath}`);
    }

    const anonZkey = path.join(BUILD_DIR, 'anonymous_reporter_final.zkey');
    const verifierSol = path.join(ROOT_DIR, 'contracts', 'Verifier.sol');
    if (fs.existsSync(anonZkey)) {
        run(`npx snarkjs zkey export solidityverifier "${anonZkey}" "${verifierSol}"`);
        console.log(`[OK] Regenerated Solidity Groth16Verifier -> ${verifierSol}`);
    }

    console.log('\n====================================================');
    console.log('   OK Cryptographic Ceremony Completed Successfully! ');
    console.log('====================================================');
}

main().catch(err => {
    console.error('[!] Ceremony failed:', err);
    process.exit(1);
});
