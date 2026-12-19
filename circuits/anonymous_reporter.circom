pragma circom 2.1.6;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/comparators.circom";
include "./templates/merkle_verifier.circom";

// AnonymousThreatReporter
// Allows a verified consortium member to anonymously publish an authenticated
// threat alert without exposing organizational identity, server IPs, or internal topology.
template AnonymousThreatReporter(treeLevels) {
    // -------------------------------------------------------------
    // PRIVATE INPUTS (Known ONLY to the reporting organization)
    // -------------------------------------------------------------
    signal input orgSecretKey;               // Private key of the organization
    signal input orgId;                      // Assigned Consortium Organization ID
    signal input pathElements[treeLevels];   // Merkle tree proof path elements
    signal input pathIndices[treeLevels];    // Merkle tree proof direction bits (0=left, 1=right)
    signal input threatSignature;            // Raw threat indicator (e.g. malware hash, C2 signature)
    signal input salt;                       // Blinding factor for threat commitment

    // -------------------------------------------------------------
    // PUBLIC INPUTS (Visible on the public decentralized network)
    // -------------------------------------------------------------
    signal input consortiumRoot;             // Merkle root of all certified consortium members
    signal input nullifier;                  // Unique anti-spam token (Poseidon(orgSecretKey, epoch, threatCommitment))
    signal input threatCommitment;           // Public cryptographic commitment to the threat
    signal input tactic;                     // MITRE ATT&CK tactic category (1 - 14)
    signal input severity;                   // Severity score (1 = Low, 5 = Critical)
    signal input epoch;                      // Discrete time epoch window

    // -------------------------------------------------------------
    // 1. VERIFY ORGANIZATION IDENTITY & CONSORTIUM MEMBERSHIP
    // -------------------------------------------------------------
    component orgHasher = Poseidon(2);
    orgHasher.inputs[0] <== orgSecretKey;
    orgHasher.inputs[1] <== orgId;
    signal orgCommitment <== orgHasher.out;

    component membershipVerifier = MerkleVerifier(treeLevels);
    membershipVerifier.leaf <== orgCommitment;
    membershipVerifier.root <== consortiumRoot;
    for (var i = 0; i < treeLevels; i++) {
        membershipVerifier.pathElements[i] <== pathElements[i];
        membershipVerifier.pathIndices[i] <== pathIndices[i];
    }

    // -------------------------------------------------------------
    // 2. VERIFY THREAT COMMITMENT INTEGRITY & NON-ZERO SIGNATURE
    // -------------------------------------------------------------
    component sigNonZero = IsZero();
    sigNonZero.in <== threatSignature;
    sigNonZero.out === 0;

    component epochNonZero = IsZero();
    epochNonZero.in <== epoch;
    epochNonZero.out === 0;

    component threatHasher = Poseidon(2);
    threatHasher.inputs[0] <== threatSignature;
    threatHasher.inputs[1] <== salt;
    threatCommitment === threatHasher.out;

    // -------------------------------------------------------------
    // 3. VERIFY DETERMINISTIC NULLIFIER (ANTI-SYBIL / ANTI-SALT-SPAM)
    //    Bound to threatSignature (not blinded commitment) so varying salt
    //    cannot re-report the same indicator within the same epoch.
    // -------------------------------------------------------------
    component nullifierHasher = Poseidon(3);
    nullifierHasher.inputs[0] <== orgSecretKey;
    nullifierHasher.inputs[1] <== epoch;
    nullifierHasher.inputs[2] <== threatSignature;
    nullifier === nullifierHasher.out;

    // -------------------------------------------------------------
    // 4. RANGE VALIDATIONS (SEVERITY & TACTIC)
    // -------------------------------------------------------------
    // Severity must be between 1 and 5 (inclusive)
    component severityCheckLower = GreaterEqThan(4);
    severityCheckLower.in[0] <== severity;
    severityCheckLower.in[1] <== 1;
    severityCheckLower.out === 1;

    component severityCheckUpper = LessEqThan(4);
    severityCheckUpper.in[0] <== severity;
    severityCheckUpper.in[1] <== 5;
    severityCheckUpper.out === 1;

    // MITRE ATT&CK Tactic must be between 1 and 14 (inclusive)
    component tacticCheckLower = GreaterEqThan(5);
    tacticCheckLower.in[0] <== tactic;
    tacticCheckLower.in[1] <== 1;
    tacticCheckLower.out === 1;

    component tacticCheckUpper = LessEqThan(5);
    tacticCheckUpper.in[0] <== tactic;
    tacticCheckUpper.in[1] <== 14;
    tacticCheckUpper.out === 1;
}

// Tree depth 10 supports up to 1,024 member organizations (Enterprise Consortium scale)
component main {public [consortiumRoot, nullifier, threatCommitment, tactic, severity, epoch]} = AnonymousThreatReporter(10);
