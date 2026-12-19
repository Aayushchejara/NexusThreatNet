// SPDX-License-Identifier: Apache-2.0
pragma solidity >=0.7.0 <0.9.0;

import "./Verifier.sol";

/**
 * @title NexusThreatLedger
 * @notice Decentralized, on-chain threat intelligence ledger powered by Groth16 zk-SNARKs.
 * @dev Guarantees anonymous submitter privacy while enforcing zero-knowledge consortium validation
 * and anti-Sybil nullifier uniqueness directly through Ethereum / EVM pairing precompiles.
 */
contract NexusThreatLedger {
    Groth16Verifier public verifier;
    uint256 public consortiumRoot;
    address public governanceAdmin;
    address public pendingAdmin;
    bool public paused;
    uint256 public minAllowedEpoch;

    struct ThreatEntry {
        uint256 nullifier;
        uint256 threatCommitment;
        uint8 tacticId;
        uint8 severity;
        uint256 epoch;
        uint256 timestamp;
        address relayer;
    }

    // Valid historical/active consortium roots (allows safe member onboarding without breaking in-flight proofs)
    mapping(uint256 => bool) public validConsortiumRoots;

    // Multi-circuit verifier registry (e.g., keccak256("blind_ioc_match") => verifier address)
    mapping(bytes32 => address) public circuitVerifiers;

    // Mapping from nullifier hash to spent status (Anti-Replay / Anti-Sybil)
    mapping(uint256 => bool) public isNullifierSpent;
    mapping(uint256 => uint256) public nullifierToIndexPlusOne;

    // Array of all verified threats committed on-chain
    ThreatEntry[] public verifiedThreats;

    // Events
    event ThreatVerifiedAndCommitted(
        bytes32 indexed threatId,
        uint256 indexed nullifier,
        uint256 threatCommitment,
        uint8 tacticId,
        uint8 severity,
        uint256 timestamp,
        address indexed relayer
    );

    event GovernanceTransferInitiated(address indexed currentAdmin, address indexed pendingAdmin);
    event GovernanceTransferred(address indexed previousAdmin, address indexed newAdmin);
    event ConsortiumRootUpdated(uint256 indexed oldRoot, uint256 indexed newRoot, bool keepPreviousValid);
    event ConsortiumRootRevoked(uint256 indexed revokedRoot);
    event VerifierUpdated(address indexed previousVerifier, address indexed newVerifier);
    event CircuitVerifierRegistered(bytes32 indexed circuitId, address indexed verifierAddress);
    event EmergencyPauseUpdated(bool paused);
    event EpochFloorUpdated(uint256 minAllowedEpoch);

    modifier onlyAdmin() {
        require(msg.sender == governanceAdmin, "NexusThreatLedger: Caller is not governance admin");
        _;
    }

    modifier whenNotPaused() {
        require(!paused, "NexusThreatLedger: Contract is paused");
        _;
    }

    constructor(address _verifierAddress, uint256 _consortiumRoot) {
        require(_verifierAddress != address(0), "Invalid verifier address");
        require(_consortiumRoot > 0, "Invalid consortium root");
        verifier = Groth16Verifier(_verifierAddress);
        consortiumRoot = _consortiumRoot;
        validConsortiumRoots[_consortiumRoot] = true;
        governanceAdmin = msg.sender;
        circuitVerifiers[keccak256("anonymous_reporter")] = _verifierAddress;
    }

    function initiateGovernanceTransfer(address _newAdmin) external onlyAdmin {
        require(_newAdmin != address(0), "NexusThreatLedger: Invalid admin address");
        pendingAdmin = _newAdmin;
        emit GovernanceTransferInitiated(governanceAdmin, _newAdmin);
    }

    function acceptGovernance() external {
        require(msg.sender == pendingAdmin, "NexusThreatLedger: Caller is not pending admin");
        address prev = governanceAdmin;
        governanceAdmin = pendingAdmin;
        pendingAdmin = address(0);
        emit GovernanceTransferred(prev, governanceAdmin);
    }

    function updateConsortiumRoot(uint256 _newRoot, bool keepPreviousValid) external onlyAdmin {
        require(_newRoot > 0, "NexusThreatLedger: Invalid consortium root");
        uint256 oldRoot = consortiumRoot;
        if (!keepPreviousValid && oldRoot != _newRoot) {
            validConsortiumRoots[oldRoot] = false;
        }
        consortiumRoot = _newRoot;
        validConsortiumRoots[_newRoot] = true;
        emit ConsortiumRootUpdated(oldRoot, _newRoot, keepPreviousValid);
    }

    function revokeConsortiumRoot(uint256 _root) external onlyAdmin {
        require(_root != consortiumRoot, "NexusThreatLedger: Cannot revoke active root directly");
        validConsortiumRoots[_root] = false;
        emit ConsortiumRootRevoked(_root);
    }

    function updateVerifier(address _newVerifier) external onlyAdmin {
        require(_newVerifier != address(0), "NexusThreatLedger: Invalid verifier address");
        address prev = address(verifier);
        verifier = Groth16Verifier(_newVerifier);
        circuitVerifiers[keccak256("anonymous_reporter")] = _newVerifier;
        emit VerifierUpdated(prev, _newVerifier);
    }

    function registerCircuitVerifier(bytes32 circuitId, address verifierAddress) external onlyAdmin {
        require(verifierAddress != address(0), "NexusThreatLedger: Invalid verifier address");
        circuitVerifiers[circuitId] = verifierAddress;
        emit CircuitVerifierRegistered(circuitId, verifierAddress);
    }

    function setPaused(bool _paused) external onlyAdmin {
        paused = _paused;
        emit EmergencyPauseUpdated(_paused);
    }

    function setEpochFloor(uint256 _minAllowedEpoch) external onlyAdmin {
        minAllowedEpoch = _minAllowedEpoch;
        emit EpochFloorUpdated(_minAllowedEpoch);
    }

    /**
     * @notice Submits and mathematically validates an anonymous threat proof on-chain
     * @param a Groth16 proof point A
     * @param b Groth16 proof point B
     * @param c Groth16 proof point C
     * @param input Public signals: [0]=consortiumRoot, [1]=nullifier, [2]=threatCommitment, [3]=tactic, [4]=severity, [5]=epoch
     */
    function submitThreatProof(
        uint[2] calldata a,
        uint[2][2] calldata b,
        uint[2] calldata c,
        uint[6] calldata input
    ) external whenNotPaused returns (bytes32 threatId) {
        // 1. Verify that the proof was generated against an active/certified consortium root
        require(validConsortiumRoots[input[0]], "NexusThreatLedger: Invalid or untrusted consortium root");
        require(input[5] >= minAllowedEpoch && input[5] > 0, "NexusThreatLedger: Stale or invalid epoch");
        require(input[3] >= 1 && input[3] <= 14, "NexusThreatLedger: Invalid tactic range");
        require(input[4] >= 1 && input[4] <= 5, "NexusThreatLedger: Invalid severity range");

        // 2. Anti-Replay: Verify that the nullifier has not been spent
        uint256 nullifier = input[1];
        require(!isNullifierSpent[nullifier], "NexusThreatLedger: Double-report attack detected (Nullifier already spent)");

        // 3. Cryptographic Proof Verification via Groth16 Verifier (Pairing Check)
        bool isValid = verifier.verifyProof(a, b, c, input);
        require(isValid, "NexusThreatLedger: Invalid zero-knowledge proof");

        // 4. Mark nullifier as spent
        isNullifierSpent[nullifier] = true;

        // 5. Commit record to on-chain ledger state
        ThreatEntry memory newEntry = ThreatEntry({
            nullifier: nullifier,
            threatCommitment: input[2],
            tacticId: uint8(input[3]),
            severity: uint8(input[4]),
            epoch: input[5],
            timestamp: block.timestamp,
            relayer: msg.sender
        });
        verifiedThreats.push(newEntry);
        nullifierToIndexPlusOne[nullifier] = verifiedThreats.length;

        threatId = keccak256(abi.encodePacked(nullifier, input[2], block.timestamp));

        emit ThreatVerifiedAndCommitted(
            threatId,
            nullifier,
            input[2],
            uint8(input[3]),
            uint8(input[4]),
            block.timestamp,
            msg.sender
        );

        return threatId;
    }

    /**
     * @notice Returns total number of verified threats committed on-chain
     */
    function getTotalThreats() external view returns (uint256) {
        return verifiedThreats.length;
    }

    /**
     * @notice Returns a threat entry by index
     */
    function getThreat(uint256 index) external view returns (
        uint256 nullifier,
        uint256 threatCommitment,
        uint8 tacticId,
        uint8 severity,
        uint256 epoch,
        uint256 timestamp,
        address relayer
    ) {
        require(index < verifiedThreats.length, "Index out of bounds");
        ThreatEntry memory e = verifiedThreats[index];
        return (e.nullifier, e.threatCommitment, e.tacticId, e.severity, e.epoch, e.timestamp, e.relayer);
    }

    /**
     * @notice Lookup a verified threat directly by nullifier
     */
    function getThreatByNullifier(uint256 nullifier) external view returns (
        bool exists,
        uint256 threatCommitment,
        uint8 tacticId,
        uint8 severity,
        uint256 epoch,
        uint256 timestamp,
        address relayer
    ) {
        uint256 idxPlus = nullifierToIndexPlusOne[nullifier];
        if (idxPlus == 0) {
            return (false, 0, 0, 0, 0, 0, address(0));
        }
        ThreatEntry memory e = verifiedThreats[idxPlus - 1];
        return (true, e.threatCommitment, e.tacticId, e.severity, e.epoch, e.timestamp, e.relayer);
    }
}
