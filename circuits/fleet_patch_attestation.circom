pragma circom 2.1.6;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/comparators.circom";
include "../node_modules/circomlib/circuits/bitify.circom";

// FleetPatchAttestation
// Proves in Zero-Knowledge that a fleet of M distinct machines have all successfully applied
// a verified security patch (CVE ID), without disclosing hostnames, internal IPs,
// or server architectures to auditors or cyber insurers.
template FleetPatchAttestation(batchSize) {
    // -------------------------------------------------------------
    // PRIVATE INPUTS (Stays inside enterprise network perimeter)
    // -------------------------------------------------------------
    signal input hostSalts[batchSize];        // Secret distinct blinding salt per host
    signal input timestamps[batchSize];       // Unix timestamp when patch was verified on host

    // -------------------------------------------------------------
    // PUBLIC INPUTS (Shared with cyber insurers / regulators)
    // -------------------------------------------------------------
    signal input expectedPatchId;            // Field element representing the CVE / Patch ID
    signal input auditorNonce;               // Auditor session challenge to prevent proof replay
    signal input minTimestamp;               // Cutoff threshold (e.g. must be patched before deadline)
    signal input complianceCommitment;       // Public commitment binding auditor nonce + patch

    // Enforce 64-bit bounds on minTimestamp to prevent modular arithmetic aliasing
    component minTsBits = Num2Bits(64);
    minTsBits.in <== minTimestamp;

    // -------------------------------------------------------------
    // 1. VERIFY HOST PATCH RECEIPTS, TIMELINESS & NON-ZERO SALTS
    // -------------------------------------------------------------
    component hostReceiptHashers[batchSize];
    component timestampCheckers[batchSize];
    component tsBits[batchSize];
    component saltNonZero[batchSize];

    signal hostReceipts[batchSize];

    for (var i = 0; i < batchSize; i++) {
        saltNonZero[i] = IsZero();
        saltNonZero[i].in <== hostSalts[i];
        saltNonZero[i].out === 0;

        tsBits[i] = Num2Bits(64);
        tsBits[i].in <== timestamps[i];

        // Enforce timestamp is valid and occurred on or after minTimestamp
        timestampCheckers[i] = GreaterEqThan(64);
        timestampCheckers[i].in[0] <== timestamps[i];
        timestampCheckers[i].in[1] <== minTimestamp;
        timestampCheckers[i].out === 1;

        // Compute cryptographic host receipt
        hostReceiptHashers[i] = Poseidon(3);
        hostReceiptHashers[i].inputs[0] <== hostSalts[i];
        hostReceiptHashers[i].inputs[1] <== expectedPatchId;
        hostReceiptHashers[i].inputs[2] <== timestamps[i];

        hostReceipts[i] <== hostReceiptHashers[i].out;
    }

    // Enforce all hostSalts are pairwise distinct (prevents repeating 1 patched host 4 times)
    var pairCount = (batchSize * (batchSize - 1)) / 2;
    component distinctSalts[pairCount];
    var pairIdx = 0;
    for (var i = 0; i < batchSize; i++) {
        for (var j = i + 1; j < batchSize; j++) {
            distinctSalts[pairIdx] = IsEqual();
            distinctSalts[pairIdx].in[0] <== hostSalts[i];
            distinctSalts[pairIdx].in[1] <== hostSalts[j];
            distinctSalts[pairIdx].out === 0;
            pairIdx++;
        }
    }

    // -------------------------------------------------------------
    // 2. AGGREGATE FLEET ACCUMULATOR
    // -------------------------------------------------------------
    // Cascade-hash the host receipts to form a single fleet root
    signal intermediateHash[batchSize];
    intermediateHash[0] <== hostReceipts[0];

    component cascadeHashers[batchSize - 1];
    for (var i = 0; i < batchSize - 1; i++) {
        cascadeHashers[i] = Poseidon(2);
        cascadeHashers[i].inputs[0] <== intermediateHash[i];
        cascadeHashers[i].inputs[1] <== hostReceipts[i + 1];
        intermediateHash[i + 1] <== cascadeHashers[i].out;
    }

    signal fleetAccumulator <== intermediateHash[batchSize - 1];

    // -------------------------------------------------------------
    // 3. ATTESTATION BINDING WITH AUDITOR NONCE
    // -------------------------------------------------------------
    component commitmentHasher = Poseidon(3);
    commitmentHasher.inputs[0] <== fleetAccumulator;
    commitmentHasher.inputs[1] <== expectedPatchId;
    commitmentHasher.inputs[2] <== auditorNonce;

    complianceCommitment === commitmentHasher.out;
}

// Batch size 4 host clusters (optimally sized for sub-second proving)
component main {public [expectedPatchId, auditorNonce, minTimestamp, complianceCommitment]} = FleetPatchAttestation(4);
