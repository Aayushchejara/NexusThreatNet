pragma circom 2.1.6;

include "../../node_modules/circomlib/circuits/poseidon.circom";
include "../../node_modules/circomlib/circuits/switcher.circom";

// MerkleVerifier verifies an inclusion proof for a Merkle Tree of depth `levels`
// using the ZK-friendly Poseidon sponge hash function.
template MerkleVerifier(levels) {
    signal input leaf;
    signal input root;
    signal input pathElements[levels];
    signal input pathIndices[levels];

    signal currentHashes[levels + 1];
    currentHashes[0] <== leaf;

    component switchers[levels];
    component hashers[levels];

    for (var i = 0; i < levels; i++) {
        // Enforce pathIndices[i] is binary (0 or 1)
        pathIndices[i] * (1 - pathIndices[i]) === 0;

        switchers[i] = Switcher();
        switchers[i].sel <== pathIndices[i];
        switchers[i].L <== currentHashes[i];
        switchers[i].R <== pathElements[i];

        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== switchers[i].outL;
        hashers[i].inputs[1] <== switchers[i].outR;

        currentHashes[i + 1] <== hashers[i].out;
    }

    // Verify computed root matches expected root
    root === currentHashes[levels];
}
