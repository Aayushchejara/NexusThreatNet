#!/usr/bin/env node
/**
 * NexusThreatNet 2-Bank Live P2P Consortium Launcher
 * Starts two completely isolated enterprise nodes (Bank Alpha + Bank Beta) with:
 *   - Separate data directories, private vaults, private secret keys, and independent ledgers
 *   - Identical public Consortium Merkle Root (Poseidon commitments only)
 *   - Bidirectional Ed25519 Signed P2P Gossip over WebSocket (ws://127.0.0.1:6001 <-> 6002)
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const http = require('http');
const { spawn } = require('child_process');

const { NexusThreatEngine } = require('../core/zk_engine');
const { SecurityManager } = require('../core/security_manager');
const { StateStore } = require('../core/state_store');

const ROOT_DIR = path.join(__dirname, '..');
const DEMO_BASE_DIR = path.join(ROOT_DIR, 'data_demo_consortium');
const DIR_ALPHA = path.join(DEMO_BASE_DIR, 'bank_alpha');
const DIR_BETA = path.join(DEMO_BASE_DIR, 'bank_beta');
const SESSION_FILE = path.join(DEMO_BASE_DIR, 'session_info.json');

const ARGS = new Set(process.argv.slice(2));
const SHOULD_RESET = ARGS.has('--reset');
const SHOULD_OPEN = ARGS.has('--open');

function httpGetJson(url, headers = {}) {
    return new Promise((resolve, reject) => {
        const req = http.get(url, { headers }, (res) => {
            let body = '';
            res.on('data', (c) => (body += c));
            res.on('end', () => {
                try {
                    resolve({ status: res.statusCode, data: JSON.parse(body) });
                } catch {
                    resolve({ status: res.statusCode, data: body });
                }
            });
        });
        req.on('error', reject);
        req.setTimeout(3000, () => req.destroy(new Error('HTTP timeout')));
    });
}

async function waitForReady(baseUrl, timeoutMs = 45000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
        try {
            const res = await httpGetJson(`${baseUrl}/readyz`);
            if (res.status === 200) return true;
        } catch {}
        await new Promise((r) => setTimeout(r, 400));
    }
    throw new Error(`Timed out waiting for ${baseUrl}/readyz`);
}

function buildCleanChildEnv(overrides) {
    const cleanEnv = { ...process.env };
    for (const k of [
        'PORT',
        'P2P_PORT',
        'P2P_PEERS',
        'NODE_NAME',
        'ZK_ORG_ID',
        'ZK_ORG_NAME',
        'ZK_ADMIN_API_KEY',
        'ZK_ANALYST_API_KEY',
        'ZK_SENSOR_API_KEY',
        'ZK_AUDITOR_API_KEY',
        'ZK_SESSION_SECRET',
        'ZK_STORAGE_MASTER_KEY',
        'ZK_HSM_MASTER_KEY',
        'NEXUSTHREATNET_DATA_DIR',
        'TRUSTED_CONSORTIUM_ROOTS'
    ]) {
        delete cleanEnv[k];
    }
    return { ...cleanEnv, ...overrides };
}

async function provisionDualConsortium() {
    if (SHOULD_RESET && fs.existsSync(DEMO_BASE_DIR)) {
        fs.rmSync(DEMO_BASE_DIR, { recursive: true, force: true });
    }

    const alreadyProvisioned =
        fs.existsSync(SESSION_FILE) &&
        fs.existsSync(path.join(DIR_ALPHA, 'vault_config.json')) &&
        fs.existsSync(path.join(DIR_BETA, 'vault_config.json'));

    if (alreadyProvisioned) {
        return JSON.parse(fs.readFileSync(SESSION_FILE, 'utf8'));
    }

    fs.mkdirSync(DIR_ALPHA, { recursive: true, mode: 0o700 });
    fs.mkdirSync(DIR_BETA, { recursive: true, mode: 0o700 });

    const engine = await NexusThreatEngine.init();

    // Provision independent Bank Alpha vault (sk stays private inside bank_alpha)
    process.env.ZK_ORG_ID = '101';
    process.env.ZK_ORG_NAME = 'Bank Alpha SOC';
    const alphaKey = 'nexus_demo_alpha_' + crypto.randomBytes(16).toString('hex');
    process.env.ZK_ADMIN_API_KEY = alphaKey;
    const secA = new SecurityManager({ dataDir: DIR_ALPHA });

    // Provision independent Bank Beta vault (sk stays private inside bank_beta)
    process.env.ZK_ORG_ID = '102';
    process.env.ZK_ORG_NAME = 'Bank Beta SOC';
    const betaKey = 'nexus_demo_beta_' + crypto.randomBytes(16).toString('hex');
    process.env.ZK_ADMIN_API_KEY = betaKey;
    const secB = new SecurityManager({ dataDir: DIR_BETA });

    delete process.env.ZK_ORG_ID;
    delete process.env.ZK_ORG_NAME;
    delete process.env.ZK_ADMIN_API_KEY;

    const commA = engine.generateOrgCommitment(
        BigInt(secA.vault.localOrg.secretKey),
        BigInt(secA.vault.localOrg.orgId)
    );
    const commB = engine.generateOrgCommitment(
        BigInt(secB.vault.localOrg.secretKey),
        BigInt(secB.vault.localOrg.orgId)
    );

    const sharedConsortiumMembers = [
        {
            orgId: String(secA.vault.localOrg.orgId),
            name: secA.vault.localOrg.name,
            commitment: commA.toString(),
            enrolledAt: new Date().toISOString()
        },
        {
            orgId: String(secB.vault.localOrg.orgId),
            name: secB.vault.localOrg.name,
            commitment: commB.toString(),
            enrolledAt: new Date().toISOString()
        }
    ];

    // Sample pre-registered malicious IOC on both consortium threat clusters for Blind Query testing
    const sampleBadIoc = '185.220.101.47';
    const sampleBadField =
        BigInt('0x' + crypto.createHash('sha256').update(sampleBadIoc).digest('hex')) % engine.F.p;
    const initialIocRecord = [
        {
            rawLabel: sampleBadIoc,
            fieldElement: sampleBadField.toString(),
            addedAt: new Date().toISOString(),
            addedBy: 'consortium-seed'
        }
    ];

    const stateA = new StateStore(DIR_ALPHA);
    stateA.state.consortiumMembers = sharedConsortiumMembers;
    stateA.state.iocCluster = initialIocRecord;
    stateA.save();

    const stateB = new StateStore(DIR_BETA);
    stateB.state.consortiumMembers = sharedConsortiumMembers;
    stateB.state.iocCluster = initialIocRecord;
    stateB.save();

    const sessionInfo = {
        createdAt: new Date().toISOString(),
        bankAlpha: {
            name: 'Bank Alpha SOC (Sender)',
            orgId: '101',
            httpUrl: 'http://localhost:4001',
            p2pUrl: 'ws://127.0.0.1:6001',
            apiKey: alphaKey,
            dataDir: DIR_ALPHA
        },
        bankBeta: {
            name: 'Bank Beta SOC (Receiver / Other Side)',
            orgId: '102',
            httpUrl: 'http://127.0.0.1:4002',
            p2pUrl: 'ws://127.0.0.1:6002',
            apiKey: betaKey,
            dataDir: DIR_BETA
        },
        sampleBlindQueryIndicator: sampleBadIoc
    };

    fs.writeFileSync(SESSION_FILE, JSON.stringify(sessionInfo, null, 2), { encoding: 'utf8', mode: 0o600 });
    return sessionInfo;
}

function openUrlInWindowsBrowser(url) {
    try {
        spawn('cmd.exe', ['/c', 'start', '', url], { detached: true, stdio: 'ignore' }).unref();
    } catch {}
}

async function main() {
    console.log('\n====================================================================');
    console.log('   NexusThreatNet 2-Bank Live P2P Consortium (Dual Real Nodes)');
    console.log('====================================================================\n');

    const session = await provisionDualConsortium();

    const childA = spawn('node', [path.join(ROOT_DIR, 'node', 'threat_node.js')], {
        cwd: ROOT_DIR,
        env: buildCleanChildEnv({
            PORT: '4001',
            P2P_PORT: '6001',
            P2P_PEERS: 'ws://127.0.0.1:6002',
            NODE_NAME: 'BANK-ALPHA-SOC',
            ZK_ORG_ID: '101',
            ZK_ORG_NAME: 'Bank Alpha SOC',
            ZK_ADMIN_API_KEY: session.bankAlpha.apiKey,
            NEXUSTHREATNET_DATA_DIR: session.bankAlpha.dataDir
        }),
        stdio: ['ignore', 'pipe', 'pipe']
    });

    const childB = spawn('node', [path.join(ROOT_DIR, 'node', 'threat_node.js')], {
        cwd: ROOT_DIR,
        env: buildCleanChildEnv({
            PORT: '4002',
            P2P_PORT: '6002',
            P2P_PEERS: 'ws://127.0.0.1:6001',
            NODE_NAME: 'BANK-BETA-SOC',
            ZK_ORG_ID: '102',
            ZK_ORG_NAME: 'Bank Beta SOC',
            ZK_ADMIN_API_KEY: session.bankBeta.apiKey,
            NEXUSTHREATNET_DATA_DIR: session.bankBeta.dataDir
        }),
        stdio: ['ignore', 'pipe', 'pipe']
    });

    const pipeLog = (prefix, proc) => {
        proc.stdout.on('data', (d) => {
            for (const line of d.toString().split(/\r?\n/)) {
                if (line.trim()) console.log(`[${prefix}] ${line}`);
            }
        });
        proc.stderr.on('data', (d) => {
            for (const line of d.toString().split(/\r?\n/)) {
                if (line.trim()) console.error(`[${prefix} ERR] ${line}`);
            }
        });
    };
    pipeLog('ALPHA :4001', childA);
    pipeLog('BETA  :4002', childB);

    const cleanup = () => {
        console.log('\n[!] Stopping Bank Alpha & Bank Beta nodes...');
        try { childA.kill('SIGTERM'); } catch {}
        try { childB.kill('SIGTERM'); } catch {}
        setTimeout(() => process.exit(0), 600);
    };
    process.on('SIGINT', cleanup);
    process.on('SIGTERM', cleanup);

    await Promise.all([
        waitForReady(session.bankAlpha.httpUrl),
        waitForReady(session.bankBeta.httpUrl)
    ]);

    // Give P2P WebSocket handshake 1.5s to complete
    await new Promise((r) => setTimeout(r, 1500));

    const statusA = await httpGetJson(`${session.bankAlpha.httpUrl}/api/status`, {
        'x-api-key': session.bankAlpha.apiKey
    });
    const statusB = await httpGetJson(`${session.bankBeta.httpUrl}/api/status`, {
        'x-api-key': session.bankBeta.apiKey
    });

    console.log('\n====================================================================');
    console.log('   DONO REAL NODES LIVE HAIN! (BOTH SIDES CONNECTED VIA P2P MESH)');
    console.log('====================================================================');
    console.log(`1) SENDER   (Bank Alpha): ${session.bankAlpha.httpUrl}/`);
    console.log(`   API Key (Copy-Paste):  ${session.bankAlpha.apiKey}`);
    console.log(`   Merkle Root:           ${statusA.data?.consortiumRoot}`);
    console.log('');
    console.log(`2) RECEIVER (Bank Beta):  ${session.bankBeta.httpUrl}/`);
    console.log(`   API Key (Copy-Paste):  ${session.bankBeta.apiKey}`);
    console.log(`   Merkle Root:           ${statusB.data?.consortiumRoot}`);
    console.log('');
    console.log('IMPORTANT TIP: Bank Alpha ke liye "http://localhost:4001/" aur Bank Beta');
    console.log('ke liye "http://127.0.0.1:4002/" use karein taaki dono logins ek hi Chrome mein');
    console.log('alag-alag sessions rakhein!');
    console.log('');
    console.log('TEST KAISE KAREIN:');
    console.log('  Step 1: Dono URLs browser mein side-by-side khol kar upar diye API Keys se Sign In karein.');
    console.log('  Step 2: Bank Alpha (:4001) par Threat Indicator daal kar "Mint & Commit ZK Proof" dabayein.');
    console.log('  Step 3: Bank Beta (:4002) ko bina Refresh kiye dekhein -- Alert LIVE aayega, bina Bank Alpha ka naam dikhe!');
    console.log(`  Step 4: Blind Query box mein "${session.sampleBlindQueryIndicator}" daal kar "Blind Query" test karein.`);
    console.log('====================================================================\n');
    console.log('[OK] Press Ctrl+C anytime to cleanly stop both nodes.');

    if (SHOULD_OPEN) {
        openUrlInWindowsBrowser(session.bankAlpha.httpUrl);
        openUrlInWindowsBrowser(session.bankBeta.httpUrl);
    }
}

main().catch((err) => {
    console.error('[FATAL]', err);
    process.exit(1);
});
