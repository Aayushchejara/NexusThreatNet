pragma circom 2.1.6;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/comparators.circom";
include "./templates/merkle_verifier.circom";

// HoneytokenDeceptionAttestation
// Proves that an adversary triggered an internal active deception canary / honeytoken
// WITHOUT revealing internal server names, IP addresses, or the decoy credential payload.
template HoneytokenDeceptionAttestation(treeLevels) {
    // -------------------------------------------------------------
    // PRIVATE INPUTS (Known ONLY to the victim defender)
    // -------------------------------------------------------------
    signal input orgSecretKey;               // Private key of the enterprise defender
    signal input orgId;                      // Assigned Consortium Organization ID
    signal input pathElements[treeLevels];   // Merkle tree proof path elements
    signal input pathIndices[treeLevels];    // Merkle tree proof direction bits (0=left, 1=right)
    signal input honeytokenId;               // Secret decoy token identifier (e.g. hash of decoy IAM key)
    signal input tokenSalt;                  // Blinding entropy factor
    signal input adversaryIpHash;            // Private hash of attacker's ingress IP / proxy / JA3
    signal input trapType;                   // Trap category: 1=Cloud IAM, 2=Kerberos SPN, 3=Database, 4=SSH, 5=Web Canary

    // -------------------------------------------------------------
    // PUBLIC INPUTS (Broadcast to decentralized threat mesh)
    // -------------------------------------------------------------
    signal input consortiumRoot;             // Merkle root of verified enterprise consortium
    signal input trapCommitment;             // Public trap commitment: Poseidon(honeytokenId, trapType, tokenSalt)
    signal input adversarySignature;         // Public adversary binding: Poseidon(adversaryIpHash, trapCommitment)
    signal input deceptionNullifier;         // Anti-replay nullifier: Poseidon(orgSecretKey, honeytokenId, epoch)
    signal input trapTypePublic;             // Publicly announced trap category
    signal input epoch;                      // Discrete time epoch window

    // -------------------------------------------------------------
    // 1. VERIFY ENTERPRISE CONSORTIUM MEMBERSHIP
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
    // 2. VERIFY HONEYTOKEN TRAP COMMITMENT & NON-ZERO IDS
    // -------------------------------------------------------------
    component tokenNonZero = IsZero();
    tokenNonZero.in <== honeytokenId;
    tokenNonZero.out === 0;

    component epochNonZero = IsZero();
    epochNonZero.in <== epoch;
    epochNonZero.out === 0;

    component trapHasher = Poseidon(3);
    trapHasher.inputs[0] <== honeytokenId;
    trapHasher.inputs[1] <== trapType;
    trapHasher.inputs[2] <== tokenSalt;
    trapCommitment === trapHasher.out;

    // -------------------------------------------------------------
    // 3. VERIFY ADVERSARY SIGNATURE BINDING
    // -------------------------------------------------------------
    component advHasher = Poseidon(2);
    advHasher.inputs[0] <== adversaryIpHash;
    advHasher.inputs[1] <== trapCommitment;
    adversarySignature === advHasher.out;

    // -------------------------------------------------------------
    // 4. VERIFY REPLAY PROTECTION (DECEPTION NULLIFIER)
    // -------------------------------------------------------------
    component nullifierHasher = Poseidon(3);
    nullifierHasher.inputs[0] <== orgSecretKey;
    nullifierHasher.inputs[1] <== honeytokenId;
    nullifierHasher.inputs[2] <== epoch;
    deceptionNullifier === nullifierHasher.out;

    // -------------------------------------------------------------
    // 5. VALIDATE TRAP TYPE CATEGORY (1 - 5)
    // -------------------------------------------------------------
    trapTypePublic === trapType;

    component trapLowerBound = GreaterEqThan(8);
    trapLowerBound.in[0] <== trapType;
    trapLowerBound.in[1] <== 1;
    trapLowerBound.out === 1;

    component trapUpperBound = LessEqThan(8);
    trapUpperBound.in[0] <== trapType;
    trapUpperBound.in[1] <== 5;
    trapUpperBound.out === 1;
}

// Instantiate with Merkle tree depth of 10 (supports 1,024 consortium organizations)
component main { public [consortiumRoot, trapCommitment, adversarySignature, deceptionNullifier, trapTypePublic, epoch] } = HoneytokenDeceptionAttestation(10);
