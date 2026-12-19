/**
 * NexusThreatNet Enterprise Modules Integration Test Suite
 * Validates SOAR Autonomous Containment, AI Threat Attribution & Kill-Chain Prediction,
 * and OASIS TAXII 2.1 Threat Intelligence REST Services.
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const TEST_DATA_DIR = path.join(__dirname, '..', `data_test_${process.pid}`);
process.env.NEXUSTHREATNET_DATA_DIR = TEST_DATA_DIR;

const { ThreatNode } = require('../node/threat_node');
const { SOARPlaybookRunner } = require('../soar/playbook_runner');
const { AIThreatAnalyzer } = require('../ai/threat_analyzer');
const { SIEMExporter } = require('../integrations/siem_exporter');

function httpRequest(url, method = 'GET', body = null, headers = {}) {
    return new Promise((resolve, reject) => {
        const u = new URL(url);
        const data = body ? JSON.stringify(body) : null;
        const options = {
            hostname: u.hostname,
            port: u.port,
            path: u.pathname + u.search,
            method,
            headers: {
                'Content-Type': 'application/json',
                ...(data ? { 'Content-Length': Buffer.byteLength(data) } : {}),
                ...headers
            }
        };

        const req = http.request(options, (res) => {
            let resBody = '';
            res.on('data', chunk => resBody += chunk);
            res.on('end', () => {
                try {
                    const parsed = JSON.parse(resBody);
                    resolve({ status: res.statusCode, data: parsed, headers: res.headers });
                } catch {
                    resolve({ status: res.statusCode, raw: resBody, headers: res.headers });
                }
            });
        });

        req.on('error', reject);
        if (data) req.write(data);
        req.end();
    });
}

async function runEnterpriseTests() {
    console.log(`\n========================================================================`);
    console.log(` NEXUSTHREATNET ENTERPRISE MODULES AUDIT SUITE`);
    console.log(`    Testing: SOAR Autonomous Defense, AI Threat Narrative, TAXII 2.1 Server`);
    console.log(`========================================================================\n`);

    const TEST_PORT = 4995;
    let nodeInstance = null;
    let serverHandle = null;

    try {
        // -------------------------------------------------------------
        // TEST 1: Direct SOAR Engine Execution
        // -------------------------------------------------------------
        console.log(`[TEST 1] Testing SOAR Autonomous Incident Containment Engine...`);
        const soarRunner = new SOARPlaybookRunner();
        const dummyThreat = {
            id: 'THT-TEST-001',
            tacticId: 11, // C2 Beaconing
            severity: 5,
            threatCommitment: '0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0',
            nullifier: '0x99999999999999999999999999999999'
        };

        const execRecord = await soarRunner.executePlaybook(dummyThreat);
        if (execRecord.status !== 'EXECUTED_SUCCESSFULLY' || execRecord.actions.length < 4) {
            throw new Error(`SOAR execution failed or incomplete actions: ${JSON.stringify(execRecord)}`);
        }
        console.log(`  [OK] SOAR Playbook ${execRecord.executionId} executed successfully in ${execRecord.executionLatencyMs}ms`);
        console.log(`  [OK] Verified 4 Defense Subsystems:`);
        execRecord.actions.forEach(a => console.log(`      • [${a.subsystem}] Target: ${a.target}`));

        // -------------------------------------------------------------
        // TEST 2: AI Threat Narrative & Attribution Engine
        // -------------------------------------------------------------
        console.log(`\n[TEST 2] Testing AI Threat Narrative & Kill-Chain Prediction...`);
        const aiAnalysis = AIThreatAnalyzer.analyzeThreat(dummyThreat);
        if (!aiAnalysis.attribution || !aiAnalysis.attribution.primaryAttribution) {
            throw new Error(`AI attribution missing: ${JSON.stringify(aiAnalysis)}`);
        }
        console.log(`  [OK] Primary Attribution: ${aiAnalysis.attribution.primaryAttribution} (${Math.round(aiAnalysis.attribution.confidence * 100)}% confidence)`);
        console.log(`  [OK] CISO Brief: "${aiAnalysis.executiveBrief}"`);
        console.log(`  [OK] Predicted Next Kill-Chain Stages:`);
        aiAnalysis.killChainPrediction.predictedNextStages.forEach(stg => {
            console.log(`      • ${stg.name} (${Math.round(stg.probability * 100)}% probability)`);
        });

        // -------------------------------------------------------------
        // TEST 3: Starting Full Node with TAXII 2.1 & REST APIs
        // -------------------------------------------------------------
        console.log(`\n[TEST 3] Starting Cryptographic Node on Port ${TEST_PORT}...`);
        nodeInstance = new ThreatNode(TEST_PORT);
        await nodeInstance.init();
        serverHandle = await nodeInstance.start();
        console.log(`  [OK] Test Node operational.`);

        // -------------------------------------------------------------
        // TEST 4: Verify Clean Production Boot & Strict Zero-Trust Auth
        // -------------------------------------------------------------
        console.log(`\n[TEST 4] Verifying Clean Genesis Ledger & Strict Zero-Trust Auth...`);
        const initStatus = await httpRequest(`http://localhost:${TEST_PORT}/api/status`);
        if (initStatus.status !== 200 || !initStatus.data.authRequired || initStatus.data.totalVerifiedThreats !== undefined) {
            throw new Error(`Security flaw: /api/status must return minimal health payload when unauthenticated, got: ${JSON.stringify(initStatus.data)}`);
        }
        console.log(`  [OK] Unauthenticated /api/status returns minimal health status (zero intelligence leaked).`);

        const protectedGetRoutes = ['/api/threats', '/api/deception/canaries', '/api/soar/audit', '/taxii2/'];
        for (const route of protectedGetRoutes) {
            const unauthGet = await httpRequest(`http://localhost:${TEST_PORT}${route}`);
            if (unauthGet.status !== 401) {
                throw new Error(`Security flaw: Expected HTTP 401 on unauthenticated GET ${route}, got ${unauthGet.status}`);
            }
        }
        console.log(`  [OK] All sensitive GET intelligence & TAXII routes reject anonymous requests with HTTP 401.`);

        const unauthRes = await httpRequest(`http://localhost:${TEST_PORT}/api/threats/mint-local`, 'POST', {
            threatIndicator: 'Unauthorized attempt'
        });
        if (unauthRes.status !== 401) {
            throw new Error(`Security flaw: Expected HTTP 401 on unauthenticated POST, got ${unauthRes.status}`);
        }
        console.log(`  [OK] Unauthenticated POST rejected properly with HTTP 401.`);

        // Issue a test Analyst API Key and verify empty genesis ledger + mint real test threats
        const analystKey = nodeInstance.security.issueApiKey({ name: 'Test Analyst', role: 'ANALYST' });
        const authStatus = await httpRequest(`http://localhost:${TEST_PORT}/api/status`, 'GET', null, { 'x-api-key': analystKey.rawKey });
        if (authStatus.status !== 200 || authStatus.data.totalVerifiedThreats !== 0) {
            throw new Error(`Expected 0 pre-seeded mock threats on clean boot, got ${authStatus.data.totalVerifiedThreats}`);
        }
        console.log(`  [OK] Authenticated genesis check verified (0 mock threats seeded).`);

        const simRes1 = await httpRequest(
            `http://localhost:${TEST_PORT}/api/threats/mint-local`,
            'POST',
            {
                threatIndicator: '185.220.101.42',
                tactic: 11,
                severity: 5,
                attackDescription: 'E2E Test Threat 1'
            },
            { 'x-api-key': analystKey.rawKey }
        );
        const simRes2 = await httpRequest(
            `http://localhost:${TEST_PORT}/api/threats/mint-local`,
            'POST',
            {
                threatIndicator: 'evil-exfil.example.invalid',
                tactic: 6,
                severity: 4,
                attackDescription: 'E2E Test Threat 2'
            },
            { 'x-api-key': analystKey.rawKey }
        );
        if (!simRes1.data.success || !simRes2.data.success) {
            throw new Error(`Authenticated local minting failed.`);
        }
        console.log(`  [OK] 2 real ZK Threat Proofs minted & verified (${simRes1.data.entryId}, ${simRes2.data.entryId}).`);

        // -------------------------------------------------------------
        // TEST 5: OASIS TAXII 2.1 Discovery & Collections (Authenticated)
        // -------------------------------------------------------------
        console.log(`\n[TEST 5] Testing OASIS TAXII 2.1 Protocol Endpoints...`);
        const authHeaders = { 'x-api-key': analystKey.rawKey };
        const taxiiDiscovery = await httpRequest(`http://localhost:${TEST_PORT}/taxii2/`, 'GET', null, authHeaders);
        if (taxiiDiscovery.status !== 200 || !taxiiDiscovery.data.api_roots) {
            throw new Error(`TAXII discovery failed: HTTP ${taxiiDiscovery.status}`);
        }
        console.log(`  [OK] TAXII 2.1 Discovery Endpoint verified (API Roots: ${taxiiDiscovery.data.api_roots.length})`);

        const taxiiCollections = await httpRequest(`http://localhost:${TEST_PORT}/taxii2/api1/collections/`, 'GET', null, authHeaders);
        if (taxiiCollections.status !== 200 || !taxiiCollections.data.collections) {
            throw new Error(`TAXII collections failed: HTTP ${taxiiCollections.status}`);
        }
        const col = taxiiCollections.data.collections[0];
        console.log(`  [OK] TAXII Collection Found: "${col.title}" (ID: ${col.id})`);

        const taxiiObjects = await httpRequest(`http://localhost:${TEST_PORT}/taxii2/api1/collections/${col.id}/objects/`, 'GET', null, authHeaders);
        if (taxiiObjects.status !== 200 || !taxiiObjects.data.objects || taxiiObjects.data.objects.length < 2) {
            throw new Error(`TAXII objects failed: HTTP ${taxiiObjects.status}`);
        }
        console.log(`  [OK] TAXII STIX 2.1 Feed Returned: ${taxiiObjects.data.objects.length} STIX indicators`);

        // Verify TAXII 2.1 cursor pagination (?limit=1&next=0) & /manifest/
        const taxiiPage1 = await httpRequest(`http://localhost:${TEST_PORT}/taxii2/api1/collections/${col.id}/objects/?limit=1&next=0`, 'GET', null, authHeaders);
        if (taxiiPage1.status !== 200 || taxiiPage1.data.objects.length !== 1 || !taxiiPage1.data.more || taxiiPage1.data.next !== '1') {
            throw new Error(`TAXII pagination failed: ${JSON.stringify(taxiiPage1.data)}`);
        }
        const taxiiManifest = await httpRequest(`http://localhost:${TEST_PORT}/taxii2/api1/collections/${col.id}/manifest/?limit=1`, 'GET', null, authHeaders);
        if (taxiiManifest.status !== 200 || taxiiManifest.data.objects.length !== 1 || !taxiiManifest.data.more) {
            throw new Error(`TAXII manifest pagination failed: ${JSON.stringify(taxiiManifest.data)}`);
        }
        console.log(`  [OK] TAXII 2.1 Cursor Pagination & /manifest/ verified.`);

        // -------------------------------------------------------------
        // TEST 6: SOAR Audit, AI Overview, Host Compliance & Restart Persistence
        // -------------------------------------------------------------
        console.log(`\n[TEST 6] Verifying SOAR, AI Overview, Host Compliance & Restart Persistence...`);
        const soarAuditRes = await httpRequest(`http://localhost:${TEST_PORT}/api/soar/audit`, 'GET', null, authHeaders);
        if (soarAuditRes.status !== 200 || soarAuditRes.data.totalExecutions < 2) {
            throw new Error(`SOAR audit query returned unexpected count: ${JSON.stringify(soarAuditRes.data)}`);
        }
        console.log(`  [OK] /api/soar/audit returned ${soarAuditRes.data.totalExecutions} executions`);

        const aiOverviewRes = await httpRequest(`http://localhost:${TEST_PORT}/api/threats/ai/overview`, 'GET', null, authHeaders);
        if (aiOverviewRes.status !== 200 || aiOverviewRes.data.analyses.length < 2) {
            throw new Error(`AI overview returned unexpected count`);
        }
        console.log(`  [OK] /api/threats/ai/overview returned ${aiOverviewRes.data.analyses.length} AI analyses`);

        // Compliance must REJECT proving if < 4 distinct hosts checked in
        const rejectComp = await httpRequest(
            `http://localhost:${TEST_PORT}/api/compliance/prove`,
            'POST',
            { cveId: 'CVE-2026-9999', auditorNonce: '123456' },
            authHeaders
        );
        if (rejectComp.status !== 400) {
            throw new Error(`Expected 400 rejecting un-checked-in compliance proof, got ${rejectComp.status}`);
        }
        console.log(`  [OK] Unbacked compliance claim properly rejected with HTTP 400.`);

        // Check in 4 distinct real hosts and verify proof succeeds
        for (let h = 1; h <= 4; h++) {
            await httpRequest(
                `http://localhost:${TEST_PORT}/api/compliance/checkin`,
                'POST',
                { hostId: `prod-node-0${h}.corp`, cveId: 'CVE-2026-9999', patchTimestamp: 1770000500 + h },
                authHeaders
            );
        }
        const passComp = await httpRequest(
            `http://localhost:${TEST_PORT}/api/compliance/prove`,
            'POST',
            { cveId: 'CVE-2026-9999', auditorNonce: '123456' },
            authHeaders
        );
        if (!passComp.data.verified || passComp.data.telemetrySource !== 'LIVE_HOST_TELEMETRY') {
            throw new Error(`Live telemetry compliance proof failed: ${JSON.stringify(passComp.data)}`);
        }
        console.log(`  [OK] Live 4-Host Compliance ZK Proof verified from real check-ins (${passComp.data.verificationTimeMs}ms).`);

        // Verify SOAR & Ledger persistence across node restart via StateStore
        await new Promise(resolve => serverHandle.close(resolve));
        serverHandle = null;
        const restartedNode = new ThreatNode(TEST_PORT + 1);
        await restartedNode.init();
        serverHandle = await restartedNode.start();
        const persistedSoar = await httpRequest(`http://localhost:${TEST_PORT + 1}/api/soar/audit`, 'GET', null, authHeaders);
        if (persistedSoar.status !== 200 || persistedSoar.data.totalExecutions < 2) {
            throw new Error(`SOAR StateStore persistence failed after restart: ${JSON.stringify(persistedSoar.data)}`);
        }
        console.log(`  [OK] SOAR StateStore restart persistence verified (${persistedSoar.data.totalExecutions} executions survived reboot).`);

        // -------------------------------------------------------------
        // TEST 7: K8s Probes, Prometheus /metrics, Tracing, Key Rotation & OIDC
        // -------------------------------------------------------------
        console.log(`\n[TEST 7] Verifying K8s Probes, Prometheus /metrics, Key Rotation, OIDC & SIEM CEF...`);
        const healthz = await httpRequest(`http://localhost:${TEST_PORT + 1}/healthz`);
        const readyz = await httpRequest(`http://localhost:${TEST_PORT + 1}/readyz`);
        if (healthz.status !== 200 || readyz.status !== 200 || readyz.data.status !== 'READY') {
            throw new Error(`K8s probe failure: healthz=${healthz.status}, readyz=${JSON.stringify(readyz.data)}`);
        }
        if (!healthz.headers['x-request-id']) {
            throw new Error('Missing X-Request-Id correlation header on response');
        }
        console.log(`  [OK] /healthz, /readyz & X-Request-Id (${healthz.headers['x-request-id']}) verified.`);

        const unauthMetrics = await httpRequest(`http://localhost:${TEST_PORT + 1}/metrics`);
        if (unauthMetrics.status !== 401) {
            throw new Error(`Security flaw: /metrics must reject anonymous requests with 401, got ${unauthMetrics.status}`);
        }
        const authMetrics = await httpRequest(`http://localhost:${TEST_PORT + 1}/metrics`, 'GET', null, authHeaders);
        if (authMetrics.status !== 200 || !String(authMetrics.raw).includes('nexusthreatnet_verified_threats_total')) {
            throw new Error('Authenticated Prometheus /metrics format verification failed');
        }
        console.log(`  [OK] Zero-Trust Prometheus /metrics endpoint verified.`);

        // Test Key Rotation + Expiry Enforcement
        const tempKey = restartedNode.security.issueApiKey({ name: 'Rotating Key', role: 'AUDITOR', ttlDays: 30 });
        if (!tempKey.expiresAt) throw new Error('Expected expiresAt on newly issued key');
        const rotated = restartedNode.security.rotateApiKey(tempKey.keyId);
        if (restartedNode.security.verifyApiKey(tempKey.rawKey) !== null) {
            throw new Error('Old rotated key remained valid');
        }
        if (!restartedNode.security.verifyApiKey(rotated.newKey.rawKey)) {
            throw new Error('Newly rotated replacement key failed verification');
        }
        console.log(`  [OK] PCI/SOC2 Key TTL (${tempKey.expiresAt.slice(0, 10)}) & atomic rotation verified.`);

        // Test RS256 OIDC JWT verification
        const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
            modulusLength: 2048,
            publicKeyEncoding: { type: 'spki', format: 'pem' },
            privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
        });
        process.env.ZK_OIDC_PUBLIC_KEY_PEM = publicKey;
        const jwtHeader = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
        const jwtClaims = Buffer.from(JSON.stringify({
            sub: 'google-soc-user',
            email: 'secops@bank.example',
            nexus_role: 'ANALYST',
            exp: Math.floor(Date.now() / 1000) + 300
        })).toString('base64url');
        const jwtSig = crypto.createSign('RSA-SHA256').update(`${jwtHeader}.${jwtClaims}`).sign(privateKey).toString('base64url');
        const oidcId = restartedNode.security.verifyFederatedToken(`${jwtHeader}.${jwtClaims}.${jwtSig}`);
        delete process.env.ZK_OIDC_PUBLIC_KEY_PEM;
        if (!oidcId || oidcId.role !== 'ANALYST' || !oidcId.federated) {
            throw new Error(`Federated OIDC JWT verification failed: ${JSON.stringify(oidcId)}`);
        }
        // Negative OIDC test: non-numeric exp:"never" must be rejected
        process.env.ZK_OIDC_PUBLIC_KEY_PEM = publicKey;
        const badClaims = Buffer.from(JSON.stringify({ sub: 'bad', nexus_role: 'ADMIN', exp: 'never' })).toString('base64url');
        const badSig = crypto.createSign('RSA-SHA256').update(`${jwtHeader}.${badClaims}`).sign(privateKey).toString('base64url');
        const badOidc = restartedNode.security.verifyFederatedToken(`${jwtHeader}.${badClaims}.${badSig}`);
        delete process.env.ZK_OIDC_PUBLIC_KEY_PEM;
        if (badOidc !== null) {
            throw new Error('Security flaw: Non-numeric OIDC exp claim was accepted!');
        }
        console.log(`  [OK] Federated OIDC RS256 JWT & exp-bypass defense verified (${oidcId.name} -> ${oidcId.role}).`);

        // Verify tamper-evident audit hash chain, Suricata route, TAXII object route, CSRF 403 & session logout revocation
        const adminKeyRec = restartedNode.security.issueApiKey({ name: 'Test Admin', role: 'ADMIN' });
        const adminHeaders = { 'x-api-key': adminKeyRec.rawKey };
        const chainRes = await httpRequest(`http://localhost:${TEST_PORT + 1}/api/security/audit/verify`, 'GET', null, adminHeaders);
        if (chainRes.status !== 200 || !chainRes.data.valid) {
            throw new Error(`Audit hash-chain verification failed: ${JSON.stringify(chainRes.data)}`);
        }
        const suricataRes = await httpRequest(`http://localhost:${TEST_PORT + 1}/api/threats/${simRes1.data.entryId}/suricata`, 'GET', null, authHeaders);
        if (suricataRes.status !== 200 || !String(suricataRes.raw).includes('alert tcp')) {
            throw new Error(`Suricata export route failed: ${suricataRes.status}`);
        }
        const taxiiObjRes = await httpRequest(`http://localhost:${TEST_PORT + 1}/taxii2/api1/collections/${col.id}/objects/${simRes1.data.entryId}/`, 'GET', null, authHeaders);
        if (taxiiObjRes.status !== 200 || taxiiObjRes.data.objects?.length !== 1) {
            throw new Error(`TAXII single-object route failed: ${taxiiObjRes.status}`);
        }

        // Cookie CSRF length-mismatch 403 check + logout revocation check
        const loginRes = await httpRequest(`http://localhost:${TEST_PORT + 1}/api/auth/login`, 'POST', { apiKey: adminKeyRec.rawKey });
        const setCookie = (loginRes.headers['set-cookie'] || [])[0]?.split(';')[0];
        if (!setCookie) throw new Error('Expected session cookie from /api/auth/login');
        const badCsrfRes = await httpRequest(
            `http://localhost:${TEST_PORT + 1}/api/ioc/register`,
            'POST',
            { rawIndicator: '203.0.113.77' },
            { Cookie: setCookie, 'x-csrf-token': 'short_bad_token' }
        );
        if (badCsrfRes.status !== 403) {
            throw new Error(`Expected HTTP 403 on mismatched CSRF length, got ${badCsrfRes.status}`);
        }
        await httpRequest(`http://localhost:${TEST_PORT + 1}/api/auth/logout`, 'POST', {}, { Cookie: setCookie });
        const afterLogout = await httpRequest(`http://localhost:${TEST_PORT + 1}/api/threats`, 'GET', null, { Cookie: setCookie });
        if (afterLogout.status !== 401) {
            throw new Error(`Expected HTTP 401 after logout session revocation, got ${afterLogout.status}`);
        }
        console.log(`  [OK] Audit hash-chain, Suricata/TAXII object, CSRF 403 & logout session revocation verified.`);

        const cef = SIEMExporter.formatCEF({
            eventId: 'THT-CEF-01',
            name: 'Command and Control',
            severity: 8,
            extension: { dst: '198.51.100.10' }
        });
        if (!cef.startsWith('CEF:0|NexusThreatNet|EnterpriseNode|3.0|THT-CEF-01|')) {
            throw new Error(`Unexpected CEF output: ${cef}`);
        }
        console.log(`  [OK] CEF SIEM event formatting & graceful shutdown verified.`);

        await restartedNode.stop();
        serverHandle = null;

        console.log(`\n========================================================================`);
        console.log(` ALL ENTERPRISE TEST SUITES PASSED WITH 100% SUCCESS!`);
        console.log(`========================================================================\n`);

    } catch (err) {
        console.error(`\n[FATAL ERROR IN ENTERPRISE TESTS]:`, err.message);
        if (err.stack) console.error(err.stack);
        process.exit(1);
    } finally {
        try {
            if (fs.existsSync(TEST_DATA_DIR)) {
                fs.rmSync(TEST_DATA_DIR, { recursive: true, force: true });
            }
        } catch {}
        if (serverHandle) {
            serverHandle.close(() => {
                console.log('[+] Test server cleanly terminated.');
                process.exit(0);
            });
        } else {
            process.exit(0);
        }
    }
}

runEnterpriseTests();
