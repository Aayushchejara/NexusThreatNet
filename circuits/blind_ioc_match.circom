pragma circom 2.1.6;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/comparators.circom";
include "./templates/merkle_verifier.circom";

// BlindIOCMatcher
// Allows an enterprise SOC to mathematically prove that an observed internal indicator
// (e.g. SHA256/Poseidon hash of a suspicious payload) exists in the global verified
// threat cluster Merkle tree, WITHOUT revealing what file or IP they observed.
template BlindIOCMatcher(treeLevels) {
    // -------------------------------------------------------------
    // PRIVATE INPUTS (Stays 100% inside the enterprise enclave)
    // -------------------------------------------------------------
    signal input observedIOC;                // The secret indicator observed in internal telemetry
    signal input pathElements[treeLevels];   // Merkle proof sibling hashes
    signal input pathIndices[treeLevels];    // Merkle proof direction bits (0/1)
    signal input queryNonce;                 // Random blinding nonce for session isolation

    // -------------------------------------------------------------
    // PUBLIC INPUTS (Shared with consortium / verifiers)
    // -------------------------------------------------------------
    signal input threatSetRoot;              // Public Merkle root of the verified threat cluster
    signal input querySessionId;             // Public query session identifier
    signal input matchAttestationHash;       // Poseidon(observedIOC, queryNonce, querySessionId)

    // -------------------------------------------------------------
    // 0. PREVENT ZERO-LEAF MERKLE PADDING FORGERY
    // -------------------------------------------------------------
    component iocNonZero = IsZero();
    iocNonZero.in <== observedIOC;
    iocNonZero.out === 0;

    // -------------------------------------------------------------
    // 1. VERIFY INDICATOR INCLUSION IN THREAT CLUSTER
    // -------------------------------------------------------------
    component inclusionVerifier = MerkleVerifier(treeLevels);
    inclusionVerifier.leaf <== observedIOC;
    inclusionVerifier.root <== threatSetRoot;
    for (var i = 0; i < treeLevels; i++) {
        inclusionVerifier.pathElements[i] <== pathElements[i];
        inclusionVerifier.pathIndices[i] <== pathIndices[i];
    }

    // -------------------------------------------------------------
    // 2. CRYPTOGRAPHIC ATTESTATION BINDING
    // -------------------------------------------------------------
    // Bind the proof to the specific query session and blinding nonce
    component attestationHasher = Poseidon(3);
    attestationHasher.inputs[0] <== observedIOC;
    attestationHasher.inputs[1] <== queryNonce;
    attestationHasher.inputs[2] <== querySessionId;
    matchAttestationHash === attestationHasher.out;
}

// Tree depth 10 supports up to 1,024 indicators per threat cluster
component main {public [threatSetRoot, querySessionId, matchAttestationHash]} = BlindIOCMatcher(10);
