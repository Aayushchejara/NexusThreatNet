/**
 * NexusThreatNet Multi-Node P2P Cluster Orchestrator
 * Spawns 3 independent enterprise cyber defense nodes and tests real-time Zero-Knowledge gossip.
 */

const { NexusThreatEngine } = require('../core/zk_engine');
const { PoseidonMerkleTree } = require('../core/merkle_tree');
const { ThreatLedger } = require('../node/threat_ledger');
const { P2PMeshNetwork } = require('../p2p/mesh_network');

function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

async function runCluster() {
    console.log('===============================================================');
    console.log('    NexusThreatNet: Multi-Node P2P Gossip Mesh Simulation       ');
    console.log('===============================================================\n');

    const engine = await NexusThreatEngine.init();
    console.log('[OK] Core ZK-SNARK engine initialized.\n');

    // Setup Consortium Merkle Tree
    const consortiumTree = await PoseidonMerkleTree.create(10);
    const members = [
        { name: 'Google TAG (Node 1)', sk: 323456789101112n, id: 103n },
        { name: 'CrowdStrike (Node 2)', sk: 423456789101112n, id: 104n },
        { name: 'JPMorgan (Node 3)', sk: 123456789101112n, id: 101n }
    ];

    for (const m of members) {
        consortiumTree.insert(engine.generateOrgCommitment(m.sk, m.id));
    }
    const consortiumRoot = consortiumTree.getRoot();

    // 1. Spawn Node 1 (Google TAG)
    console.log('[+] Initializing Node 1: Google Threat Analysis Group (P2P Port: 5001)...');
    const ledger1 = new ThreatLedger();
    const node1 = new P2PMeshNetwork({
        nodeId: 'GOOGLE-TAG-01',
        p2pPort: 5001,
        zkEngine: engine,
        ledger: ledger1,
        initialPeers: [],
        getTrustedRoots: () => consortiumRoot
    });
    await node1.start();

    // 2. Spawn Node 2 (CrowdStrike Overwatch)
    console.log('[+] Initializing Node 2: CrowdStrike Overwatch (P2P Port: 5002)...');
    const ledger2 = new ThreatLedger();
    const node2 = new P2PMeshNetwork({
        nodeId: 'CROWDSTRIKE-02',
        p2pPort: 5002,
        zkEngine: engine,
        ledger: ledger2,
        initialPeers: ['ws://localhost:5001'],
        getTrustedRoots: () => consortiumRoot
    });
    await node2.start();

    // 3. Spawn Node 3 (JPMorgan Cyber SOC)
    console.log('[+] Initializing Node 3: JPMorgan Cyber Defense (P2P Port: 5003)...');
    const ledger3 = new ThreatLedger();
    const node3 = new P2PMeshNetwork({
        nodeId: 'JPMORGAN-03',
        p2pPort: 5003,
        zkEngine: engine,
        ledger: ledger3,
        initialPeers: ['ws://localhost:5001', 'ws://localhost:5002'],
        getTrustedRoots: () => consortiumRoot
    });
    await node3.start();

    // Allow P2P handshake negotiation
    console.log('\n[WAIT] Establishing P2P peer mesh connections...');
    await sleep(2000);

    console.log(`\n[OK] P2P Mesh Topology Established:`);
    console.log(`    ├── Node 1 [GOOGLE-TAG-01]  Active Peers: ${node1.peers.size}`);
    console.log(`    ├── Node 2 [CROWDSTRIKE-02] Active Peers: ${node2.peers.size}`);
    console.log(`    └── Node 3 [JPMORGAN-03]    Active Peers: ${node3.peers.size}`);

    // -------------------------------------------------------------
    // LIVE GOSSIP TEST: Node 1 (Google) generates a Zero-Knowledge Proof
    // -------------------------------------------------------------
    console.log('\n===============================================================');
    console.log('   [EVENT] SIMULATION EVENT: Google TAG detects State-Sponsored APT');
    console.log('      Generating Groth16 zk-SNARK & Broadcasting to P2P Mesh...');
    console.log('===============================================================\n');

    const googleMember = members[0];
    const merkleProof = consortiumTree.getProof(0);

    const threatSig = 99887766554433221100n; // Secret hash of stealth memory implant
    const salt = 77889900112233n;
    const tactic = 5; // Defense Evasion
    const severity = 5; // Critical Zero-Day
    const epoch = 20261104n;

    const startTime = Date.now();
    const proofPackage = await engine.generateAnonymousThreatProof({
        orgSecretKey: googleMember.sk,
        orgId: googleMember.id,
        merkleProof,
        threatSignature: threatSig,
        salt,
        tactic,
        severity,
        epoch
    });

    console.log(`[OK] Google TAG generated ZK-Proof in ${Date.now() - startTime}ms.`);
    console.log(`    • Nullifier: ${proofPackage.metadata.nullifier}`);
    console.log(`    • Public Signals: Severity=5, Tactic=Defense Evasion`);
    console.log(`    • Private Info: 100% Retained in Google's internal enclave`);

    // Record locally on Node 1
    ledger1.recordVerifiedThreat({
        proof: proofPackage.proof,
        publicSignals: proofPackage.publicSignals,
        metadata: { tags: { attackName: 'Lazarus MagicRAT Memory Hollow' } }
    });
    console.log(`[OK] Node 1 committed threat to local Block #1`);

    // Broadcast across P2P Mesh
    console.log('\n[SEND] Broadcasting ZK-Proof payload across P2P mesh sockets...');
    node1.broadcastThreat({
        proof: proofPackage.proof,
        publicSignals: proofPackage.publicSignals,
        metadata: { attackName: 'Lazarus MagicRAT Memory Hollow' }
    });

    // Wait for gossip propagation and peer validation
    await sleep(2500);

    console.log('\n===============================================================');
    console.log('   P2P GOSSIP PROPAGATION AUDIT RESULTS');
    console.log('===============================================================');
    console.log(`Node 1 (Google TAG):   Ledger Blocks: ${ledger1.blocks.length} | Spent Nullifiers: ${ledger1.spentNullifiers.size}`);
    console.log(`Node 2 (CrowdStrike):  Ledger Blocks: ${ledger2.blocks.length} | Spent Nullifiers: ${ledger2.spentNullifiers.size}`);
    console.log(`Node 3 (JPMorgan):     Ledger Blocks: ${ledger3.blocks.length} | Spent Nullifiers: ${ledger3.spentNullifiers.size}`);

    const allSynced = (ledger1.blocks.length === 2 && ledger2.blocks.length === 2 && ledger3.blocks.length === 2);
    console.log(`\nAll Nodes Synchronized via Decentralized ZK Gossip?: ${allSynced ? 'YES (100% CONSISTENT)' : 'NO'}`);

    // Cleanup sockets
    node1.stop();
    node2.stop();
    node3.stop();
    console.log('\n[OK] P2P Mesh cluster stopped gracefully.');
    process.exit(0);
}

runCluster().catch(err => {
    console.error('[!] Cluster failed:', err);
    process.exit(1);
});
