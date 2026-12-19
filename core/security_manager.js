/**
 * NexusThreatNet Enterprise Security Manager
 * Provides cryptographic secret provisioning (zero hardcoded secrets),
 * Role-Based API Key & Signed Session Authentication, CSRF protection,
 * Sliding-Window Rate Limiting, Strict CORS & Security Headers,
 * Input Validation, and Immutable Security Audit Logging.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const net = require('net');

const BN128_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

const ROLES = {
    ADMIN: 'ADMIN',
    ANALYST: 'ANALYST',
    SENSOR: 'SENSOR',
    AUDITOR: 'AUDITOR'
};

class SecurityManager {
    constructor(options = {}) {
        this.dataDir = options.dataDir || process.env.NEXUSTHREATNET_DATA_DIR || path.join(__dirname, '..', 'data');
        this.vaultPath = path.join(this.dataDir, 'vault_config.json');
        this.keysPath = path.join(this.dataDir, 'api_keys.json');
        this.bootstrapKeyPath = path.join(this.dataDir, 'bootstrap_admin_key.txt');
        this.auditLogPath = path.join(this.dataDir, 'security_audit.jsonl');

        this.vault = null;
        this.apiKeys = [];
        this.auditEvents = [];
        this.lastAuditHash = '0'.repeat(64);
        this.revokedKeyIds = new Set();
        this.revokedSessionIds = new Map(); // sid -> expMs
        this.jwksKeys = new Map();          // kid -> KeyObject / PEM
        this.jwksLastFetchMs = 0;
        this.rateBuckets = new Map();
        this.activeProverCount = 0;
        this.maxConcurrentProofs = parseInt(process.env.ZK_MAX_CONCURRENT_PROOFS || '4', 10);
        this.onAuditEvent = typeof options.onAuditEvent === 'function' ? options.onAuditEvent : null;

        this._ensureDataDir();
        this._loadOrProvisionVault();
        this._loadOrProvisionKeys();
        this._loadRecentAuditEvents();
        this._loadStaticJwksFromEnv();
    }

    _loadStaticJwksFromEnv() {
        if (!process.env.ZK_OIDC_JWKS_JSON) return;
        try {
            const parsed = JSON.parse(process.env.ZK_OIDC_JWKS_JSON);
            this._ingestJwks(parsed);
        } catch {
            // Invalid static JWKS ignored cleanly
        }
    }

    _ingestJwks(jwksPayload) {
        if (!jwksPayload || !Array.isArray(jwksPayload.keys)) return;
        for (const jwk of jwksPayload.keys) {
            if (!jwk || jwk.kty !== 'RSA' || !jwk.kid) continue;
            try {
                const keyObj = crypto.createPublicKey({ key: jwk, format: 'jwk' });
                this.jwksKeys.set(String(jwk.kid), keyObj);
            } catch {
                // Ignore malformed JWK entry
            }
        }
        this.jwksLastFetchMs = Date.now();
    }

    async refreshOidcJwks(force = false) {
        const jwksUrl = process.env.ZK_OIDC_JWKS_URL;
        if (!jwksUrl || typeof fetch !== 'function') return false;
        if (!force && (Date.now() - this.jwksLastFetchMs) < 5 * 60 * 1000 && this.jwksKeys.size > 0) {
            return true;
        }
        if (!SecurityManager.isSafeOutboundUrl(jwksUrl, { allowPrivate: process.env.ZK_ALLOW_PRIVATE_OIDC === 'true' })) {
            return false;
        }
        try {
            const res = await fetch(jwksUrl, { signal: AbortSignal.timeout(3000) });
            if (!res.ok) return false;
            const data = await res.json();
            this._ingestJwks(data);
            return this.jwksKeys.size > 0;
        } catch {
            return false;
        }
    }

    _ensureDataDir() {
        if (!fs.existsSync(this.dataDir)) {
            fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
        }
    }

    _atomicWriteJson(filePath, data) {
        const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
        fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), { encoding: 'utf8', mode: 0o600 });
        fs.renameSync(tmpPath, filePath);
    }

    _randomFieldElement() {
        // 31 bytes (248 bits) is always strictly less than the 254-bit BN128 scalar prime, non-zero
        let val = 0n;
        while (val === 0n) {
            val = BigInt('0x' + crypto.randomBytes(31).toString('hex')) % BN128_PRIME;
        }
        return val;
    }

    _loadOrProvisionVault() {
        if (fs.existsSync(this.vaultPath)) {
            try {
                const raw = JSON.parse(fs.readFileSync(this.vaultPath, 'utf8'));
                this.vault = raw;
            } catch (e) {
                throw new Error(`[SECURITY FATAL] Failed to parse vault_config.json: ${e.message}`);
            }
        } else {
            this.vault = {
                version: 1,
                createdAt: new Date().toISOString(),
                sessionSecret: crypto.randomBytes(32).toString('hex'),
                storageMasterKey: crypto.randomBytes(32).toString('hex'),
                hsmMasterKey: crypto.randomBytes(32).toString('hex'),
                localOrg: {
                    orgId: process.env.ZK_ORG_ID ? parseInt(process.env.ZK_ORG_ID, 10) : 101,
                    name: process.env.ZK_ORG_NAME || 'Primary Enterprise SOC Node',
                    secretKey: this._randomFieldElement().toString()
                },
                whitehatResearcher: {
                    researcherId: 777,
                    secretKey: this._randomFieldElement().toString()
                },
                mpcGovernanceSecret: this._randomFieldElement().toString()
            };
            this._atomicWriteJson(this.vaultPath, this.vault);
        }

        if (!this.vault.whitehatResearcher) {
            this.vault.whitehatResearcher = {
                researcherId: 777,
                secretKey: this._randomFieldElement().toString()
            };
            this._atomicWriteJson(this.vaultPath, this.vault);
        }

        // Allow environment overrides for production KMS/Secret Manager injection
        if (process.env.ZK_SESSION_SECRET) this.vault.sessionSecret = process.env.ZK_SESSION_SECRET;
        if (process.env.ZK_STORAGE_MASTER_KEY) this.vault.storageMasterKey = process.env.ZK_STORAGE_MASTER_KEY;
        if (process.env.ZK_HSM_MASTER_KEY) this.vault.hsmMasterKey = process.env.ZK_HSM_MASTER_KEY;
    }

    _hashApiKey(rawKey) {
        return crypto.createHash('sha256').update(String(rawKey)).digest('hex');
    }

    _loadOrProvisionKeys() {
        if (fs.existsSync(this.keysPath)) {
            try {
                this.apiKeys = JSON.parse(fs.readFileSync(this.keysPath, 'utf8'));
            } catch (e) {
                throw new Error(`[SECURITY FATAL] Failed to parse api_keys.json: ${e.message}`);
            }
        }
        if (!Array.isArray(this.apiKeys)) {
            this.apiKeys = [];
        }

        const managedEnvKeys = [
            { envVar: 'ZK_ADMIN_API_KEY', role: ROLES.ADMIN, label: 'Managed Enterprise KMS Administrator' },
            { envVar: 'ZK_ANALYST_API_KEY', role: ROLES.ANALYST, label: 'Managed SOC Analyst' },
            { envVar: 'ZK_SENSOR_API_KEY', role: ROLES.SENSOR, label: 'Managed EDR & Network Sensor' },
            { envVar: 'ZK_AUDITOR_API_KEY', role: ROLES.AUDITOR, label: 'Managed Compliance Auditor' }
        ];

        let hasManagedAdmin = false;
        let keysMutated = false;

        for (const spec of managedEnvKeys) {
            const rawKey = process.env[spec.envVar] ? process.env[spec.envVar].trim() : '';
            if (!rawKey) continue;
            if (rawKey.length < 16) {
                throw new Error(`[SECURITY FATAL] ${spec.envVar} must be at least 16 characters.`);
            }
            const hash = this._hashApiKey(rawKey);
            // Deactivate outdated managed env keys for the same role when rotated in environment
            for (const existingRec of this.apiKeys) {
                if (existingRec.active && existingRec.managedEnvVar === spec.envVar && existingRec.hash !== hash) {
                    existingRec.active = false;
                    existingRec.revokedAt = new Date().toISOString();
                    this.revokedKeyIds.add(existingRec.keyId);
                    keysMutated = true;
                }
            }
            const exists = this.apiKeys.some(k => k.active && k.role === spec.role && k.hash === hash);
            if (!exists) {
                this.apiKeys.push({
                    keyId: 'KEY-' + crypto.randomBytes(6).toString('hex').toUpperCase(),
                    name: spec.label,
                    orgId: this.vault.localOrg.orgId,
                    role: spec.role,
                    managedEnvVar: spec.envVar,
                    hash,
                    active: true,
                    createdAt: new Date().toISOString()
                });
                keysMutated = true;
            }
            if (spec.role === ROLES.ADMIN) hasManagedAdmin = true;
        }

        if (keysMutated) {
            this._atomicWriteJson(this.keysPath, this.apiKeys);
        }

        if (hasManagedAdmin) {
            // Automatically remove any plaintext bootstrap file when KMS/Env Admin key is active
            if (fs.existsSync(this.bootstrapKeyPath)) {
                try { fs.unlinkSync(this.bootstrapKeyPath); } catch {}
            }
            return;
        }

        if (this.apiKeys.length === 0) {
            const rawAdminKey = 'nexus_admin_' + crypto.randomBytes(24).toString('hex');
            const keyRecord = {
                keyId: 'KEY-' + crypto.randomBytes(6).toString('hex').toUpperCase(),
                name: 'Bootstrap Organization Administrator',
                orgId: this.vault.localOrg.orgId,
                role: ROLES.ADMIN,
                hash: this._hashApiKey(rawAdminKey),
                active: true,
                createdAt: new Date().toISOString()
            };
            this.apiKeys = [keyRecord];
            this._atomicWriteJson(this.keysPath, this.apiKeys);

            fs.writeFileSync(
                this.bootstrapKeyPath,
                `NexusThreatNet Initial Admin API Key (secure and remove this file after storing in your KMS/vault):\n${rawAdminKey}\n`,
                { encoding: 'utf8', mode: 0o600 }
            );
            console.log(`[SECURITY] Initial Admin API Key provisioned -> ${this.bootstrapKeyPath}`);
        }
    }

    _computeAuditEntryHash(entryWithoutHash) {
        return crypto.createHash('sha256').update(JSON.stringify(entryWithoutHash)).digest('hex');
    }

    _loadRecentAuditEvents() {
        if (!fs.existsSync(this.auditLogPath)) return;
        try {
            const lines = fs.readFileSync(this.auditLogPath, 'utf8').trim().split('\n').filter(Boolean);
            this.auditEvents = lines.slice(-200).map(l => JSON.parse(l));
            for (let i = this.auditEvents.length - 1; i >= 0; i--) {
                if (this.auditEvents[i].entryHash) {
                    this.lastAuditHash = this.auditEvents[i].entryHash;
                    break;
                }
            }
        } catch {
            this.auditEvents = [];
        }
    }

    verifyAuditChain() {
        if (!fs.existsSync(this.auditLogPath)) {
            return { valid: true, totalEvents: 0, chainedEvents: 0 };
        }
        const lines = fs.readFileSync(this.auditLogPath, 'utf8').trim().split('\n').filter(Boolean);
        let expectedPrev = null;
        let chainedEvents = 0;
        for (let i = 0; i < lines.length; i++) {
            let parsed;
            try {
                parsed = JSON.parse(lines[i]);
            } catch {
                return { valid: false, brokenAtLine: i + 1, reason: 'Malformed JSON audit record' };
            }
            if (!parsed.entryHash) continue; // Legacy pre-chain entries
            chainedEvents++;
            if (expectedPrev !== null && parsed.prevHash !== expectedPrev) {
                return { valid: false, brokenAtLine: i + 1, reason: 'Broken prevHash link in audit chain' };
            }
            const { entryHash, ...rest } = parsed;
            const recomputed = this._computeAuditEntryHash(rest);
            if (recomputed !== entryHash) {
                return { valid: false, brokenAtLine: i + 1, reason: 'Tampered audit record hash mismatch' };
            }
            expectedPrev = entryHash;
        }
        return { valid: true, totalEvents: lines.length, chainedEvents, headHash: this.lastAuditHash };
    }

    logAuditEvent(eventType, details = {}) {
        const coreEntry = {
            id: 'AUD-' + crypto.randomBytes(6).toString('hex').toUpperCase(),
            timestamp: new Date().toISOString(),
            eventType,
            prevHash: this.lastAuditHash,
            ...details
        };
        const entryHash = this._computeAuditEntryHash(coreEntry);
        const entry = { ...coreEntry, entryHash };
        this.lastAuditHash = entryHash;
        this.auditEvents.push(entry);
        if (this.auditEvents.length > 500) this.auditEvents.shift();

        try {
            fs.appendFileSync(this.auditLogPath, JSON.stringify(entry) + '\n', { encoding: 'utf8', mode: 0o600 });
        } catch {
            // Non-fatal in constrained test environments
        }

        const highPriorityEvents = new Set([
            'AUTH_LOGIN_FAILED', 'AUTH_FAILED_API_KEY', 'API_KEY_EXPIRED_ATTEMPT',
            'AUTH_FORBIDDEN', 'CSRF_VALIDATION_FAILED', 'RATE_LIMIT_EXCEEDED',
            'ZK_PROOF_VERIFY_FAILED', 'THREAT_COMMITTED_TO_LEDGER',
            'LOCAL_THREAT_PROOF_MINTED', 'DECEPTION_CANARY_TRIPPED',
            'API_KEY_ROTATED', 'API_KEY_REVOKED', 'NODE_GRACEFUL_SHUTDOWN'
        ]);
        if (this.onAuditEvent && highPriorityEvents.has(eventType)) {
            setImmediate(() => {
                try {
                    this.onAuditEvent(entry);
                } catch {}
            });
        }
        return entry;
    }

    setAuditHook(fn) {
        this.onAuditEvent = typeof fn === 'function' ? fn : null;
    }

    getAuditEvents(limit = 100) {
        return this.auditEvents.slice(-limit).reverse();
    }

    verifyApiKey(rawKey) {
        if (!rawKey || typeof rawKey !== 'string' || rawKey.length < 16 || rawKey.length > 256) {
            return null;
        }
        const incomingHashBuf = Buffer.from(this._hashApiKey(rawKey), 'hex');
        for (const record of this.apiKeys) {
            if (!record.active || !record.hash) continue;
            const storedBuf = Buffer.from(record.hash, 'hex');
            if (storedBuf.length === incomingHashBuf.length && crypto.timingSafeEqual(storedBuf, incomingHashBuf)) {
                if (record.expiresAt && Date.now() > Date.parse(record.expiresAt)) {
                    this.logAuditEvent('API_KEY_EXPIRED_ATTEMPT', { keyId: record.keyId, role: record.role });
                    return null;
                }
                return {
                    keyId: record.keyId,
                    name: record.name,
                    orgId: record.orgId,
                    role: record.role,
                    expiresAt: record.expiresAt || null
                };
            }
        }
        return null;
    }

    /**
     * Verify external Enterprise OIDC/SSO RS256 Bearer JWT via ZK_OIDC_PUBLIC_KEY_PEM or JWKS (kid).
     */
    verifyFederatedToken(rawJwt) {
        const pubPem = process.env.ZK_OIDC_PUBLIC_KEY_PEM;
        if ((!pubPem && this.jwksKeys.size === 0) || !rawJwt || typeof rawJwt !== 'string') return null;
        const parts = rawJwt.split('.');
        if (parts.length !== 3) return null;

        try {
            const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
            if (header.alg !== 'RS256') return null;

            let verifyKey = null;
            if (header.kid && this.jwksKeys.has(String(header.kid))) {
                verifyKey = this.jwksKeys.get(String(header.kid));
            } else if (pubPem) {
                verifyKey = pubPem.replace(/\\n/g, '\n');
            }
            if (!verifyKey) return null;

            const verifier = crypto.createVerify('RSA-SHA256');
            verifier.update(`${parts[0]}.${parts[1]}`);
            if (!verifier.verify(verifyKey, Buffer.from(parts[2], 'base64url'))) {
                return null;
            }

            const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
            const nowSec = Math.floor(Date.now() / 1000);
            const expNum = Number(claims.exp);
            if (!Number.isFinite(expNum) || expNum <= 0 || nowSec >= expNum) return null;

            if (claims.nbf !== undefined) {
                const nbfNum = Number(claims.nbf);
                if (!Number.isFinite(nbfNum) || nowSec < nbfNum) return null;
            }

            if (process.env.ZK_OIDC_ISSUER && claims.iss !== process.env.ZK_OIDC_ISSUER) return null;
            if (process.env.ZK_OIDC_AUDIENCE) {
                const expectedAud = process.env.ZK_OIDC_AUDIENCE;
                const audMatch = Array.isArray(claims.aud) ? claims.aud.includes(expectedAud) : claims.aud === expectedAud;
                if (!audMatch) return null;
            }

            const rawRole = String(claims.nexus_role || claims.role || '').trim().toUpperCase();
            let mappedRole;
            if (rawRole) {
                if (!Object.values(ROLES).includes(rawRole)) return null;
                mappedRole = rawRole;
            } else {
                const fallbackRole = String(process.env.ZK_OIDC_DEFAULT_ROLE || ROLES.AUDITOR).toUpperCase();
                mappedRole = Object.values(ROLES).includes(fallbackRole) ? fallbackRole : ROLES.AUDITOR;
            }

            return {
                keyId: 'OIDC-' + String(claims.sub || 'FEDERATED').slice(0, 32),
                name: SecurityManager.sanitizeString(claims.email || claims.name || claims.sub || 'Federated SSO User', 80),
                orgId: this.vault.localOrg.orgId,
                role: mappedRole,
                federated: true
            };
        } catch {
            return null;
        }
    }

    _buildKeyRecord({ name, role, orgId, ttlDays }) {
        if (!Object.values(ROLES).includes(role)) {
            throw new Error(`Invalid role. Must be one of: ${Object.values(ROLES).join(', ')}`);
        }
        const cleanName = SecurityManager.sanitizeString(name || 'Scoped Service Key', 80);
        const rawKey = `nexus_${role.toLowerCase()}_${crypto.randomBytes(24).toString('hex')}`;
        const defaultTtl = process.env.ZK_DEFAULT_KEY_TTL_DAYS !== undefined ? process.env.ZK_DEFAULT_KEY_TTL_DAYS : '90';
        const rawTtl = ttlDays !== undefined ? ttlDays : defaultTtl;
        const resolvedTtl = (rawTtl === 0 || rawTtl === '0' || rawTtl === null)
            ? 0
            : Math.min(3650, Math.max(1, parseInt(rawTtl, 10) || 90));
        const expiresAt = resolvedTtl > 0 ? new Date(Date.now() + resolvedTtl * 86400000).toISOString() : null;

        return {
            rawKey,
            record: {
                keyId: 'KEY-' + crypto.randomBytes(6).toString('hex').toUpperCase(),
                name: cleanName,
                orgId: parseInt(orgId || this.vault.localOrg.orgId, 10),
                role,
                hash: this._hashApiKey(rawKey),
                active: true,
                createdAt: new Date().toISOString(),
                expiresAt
            }
        };
    }

    issueApiKey({ name, role = ROLES.ANALYST, orgId, ttlDays }) {
        const { rawKey, record } = this._buildKeyRecord({ name, role, orgId, ttlDays });
        this.apiKeys.push(record);
        this._atomicWriteJson(this.keysPath, this.apiKeys);
        this.logAuditEvent('API_KEY_ISSUED', { keyId: record.keyId, role: record.role, orgId: record.orgId, expiresAt: record.expiresAt });

        return {
            keyId: record.keyId,
            name: record.name,
            role: record.role,
            orgId: record.orgId,
            rawKey,
            createdAt: record.createdAt,
            expiresAt: record.expiresAt
        };
    }

    rotateApiKey(keyId, { ttlDays } = {}) {
        const oldRecord = this.apiKeys.find(k => k.keyId === keyId && k.active);
        if (!oldRecord) throw new Error(`Active Key ID ${keyId} not found.`);

        const { rawKey, record: newRecord } = this._buildKeyRecord({
            name: oldRecord.name,
            role: oldRecord.role,
            orgId: oldRecord.orgId,
            ttlDays
        });

        oldRecord.active = false;
        oldRecord.revokedAt = new Date().toISOString();
        oldRecord.replacedBy = newRecord.keyId;
        this.revokedKeyIds.add(keyId);
        this.apiKeys.push(newRecord);
        this._atomicWriteJson(this.keysPath, this.apiKeys);
        this.logAuditEvent('API_KEY_ROTATED', { oldKeyId: keyId, newKeyId: newRecord.keyId, role: newRecord.role });

        return {
            oldKeyId: keyId,
            newKey: {
                keyId: newRecord.keyId,
                name: newRecord.name,
                role: newRecord.role,
                orgId: newRecord.orgId,
                rawKey,
                createdAt: newRecord.createdAt,
                expiresAt: newRecord.expiresAt
            }
        };
    }

    revokeApiKey(keyId) {
        const record = this.apiKeys.find(k => k.keyId === keyId);
        if (!record) throw new Error(`Key ID ${keyId} not found.`);
        record.active = false;
        record.revokedAt = new Date().toISOString();
        this.revokedKeyIds.add(keyId);
        this._atomicWriteJson(this.keysPath, this.apiKeys);
        this.logAuditEvent('API_KEY_REVOKED', { keyId });
        return { keyId, active: false };
    }

    revokeSession(sid, expMs = Date.now() + 8 * 60 * 60 * 1000) {
        if (!sid) return;
        this.revokedSessionIds.set(String(sid), expMs);
        if (this.revokedSessionIds.size > 5000) {
            const now = Date.now();
            for (const [k, exp] of this.revokedSessionIds.entries()) {
                if (now > exp) this.revokedSessionIds.delete(k);
            }
        }
    }

    listApiKeys() {
        return this.apiKeys.map(({ hash, ...safeFields }) => safeFields);
    }

    createSessionToken(identity, ttlMs = 8 * 60 * 60 * 1000) {
        const payload = {
            sid: crypto.randomBytes(12).toString('hex'),
            keyId: identity.keyId,
            name: identity.name,
            orgId: identity.orgId,
            role: identity.role,
            csrf: crypto.randomBytes(16).toString('hex'),
            exp: Date.now() + ttlMs
        };
        const dataB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
        const sig = crypto.createHmac('sha256', this.vault.sessionSecret).update(dataB64).digest('base64url');
        return { token: `${dataB64}.${sig}`, payload };
    }

    verifySessionToken(token) {
        if (!token || typeof token !== 'string' || !token.includes('.')) return null;
        const parts = token.split('.');
        if (parts.length !== 2) return null;
        const [dataB64, sig] = parts;

        const expectedSig = crypto.createHmac('sha256', this.vault.sessionSecret).update(dataB64).digest('base64url');
        const sigBuf = Buffer.from(sig);
        const expBuf = Buffer.from(expectedSig);
        if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
            return null;
        }

        try {
            const payload = JSON.parse(Buffer.from(dataB64, 'base64url').toString('utf8'));
            if (!payload.exp || Date.now() > payload.exp) return null;
            if (payload.sid && this.revokedSessionIds.has(payload.sid)) return null;
            if (payload.keyId && this.revokedKeyIds.has(payload.keyId)) return null;
            if (payload.keyId && !String(payload.keyId).startsWith('OIDC-')) {
                const keyRec = this.apiKeys.find(k => k.keyId === payload.keyId);
                if (keyRec && (!keyRec.active || (keyRec.expiresAt && Date.now() > Date.parse(keyRec.expiresAt)))) {
                    return null;
                }
            }
            return payload;
        } catch {
            return null;
        }
    }

    parseCookies(req) {
        const header = req.headers.cookie;
        const cookies = {};
        if (!header) return cookies;
        for (const pair of header.split(';')) {
            const idx = pair.indexOf('=');
            if (idx > -1) {
                const k = pair.slice(0, idx).trim();
                const v = pair.slice(idx + 1).trim();
                try {
                    cookies[k] = decodeURIComponent(v);
                } catch {
                    cookies[k] = v;
                }
            }
        }
        return cookies;
    }

    /**
     * Express Security Headers Middleware
     */
    securityHeadersMiddleware() {
        return (req, res, next) => {
            res.setHeader('X-Content-Type-Options', 'nosniff');
            res.setHeader('X-Frame-Options', 'DENY');
            res.setHeader('Referrer-Policy', 'no-referrer');
            res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
            res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
            if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
                res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
            }
            res.setHeader(
                'Content-Security-Policy',
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';"
            );
            if (req.path.startsWith('/api/') || req.path.startsWith('/taxii2/')) {
                res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
            }
            next();
        };
    }

    /**
     * Strict Origin / CORS Policy
     */
    corsOptions() {
        const envOrigins = process.env.ALLOWED_ORIGINS ? process.env.ALLOWED_ORIGINS.split(',').map(s => s.trim()) : [];
        return {
            origin: (origin, callback) => {
                // Same-origin / CLI / curl requests have no Origin header
                if (!origin) return callback(null, true);
                if (envOrigins.includes(origin)) return callback(null, true);
                // Allow localhost origins on standard dev/node ports only if explicitly matching host
                if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) {
                    return callback(null, true);
                }
                return callback(null, false);
            },
            credentials: true
        };
    }

    /**
     * Prototype Pollution Guard Middleware
     */
    sanitizeBodyMiddleware() {
        return (req, res, next) => {
            if (req.body && typeof req.body === 'object') {
                req.body = SecurityManager.stripProtoKeys(req.body);
            }
            next();
        };
    }

    /**
     * Sliding-Window Rate Limiter
     */
    rateLimit({ maxRequests = 120, windowMs = 60000, bucketPrefix = 'api' } = {}) {
        return (req, res, next) => {
            const ip = req.ip || req.socket?.remoteAddress || 'unknown';
            const key = `${bucketPrefix}:${ip}`;
            const now = Date.now();
            let bucket = this.rateBuckets.get(key);

            if (!bucket || now > bucket.resetAt) {
                bucket = { count: 0, resetAt: now + windowMs };
                this.rateBuckets.set(key, bucket);
                if (this.rateBuckets.size > 5000) {
                    const oldestKey = this.rateBuckets.keys().next().value;
                    this.rateBuckets.delete(oldestKey);
                }
            }

            bucket.count++;
            if (bucket.count > maxRequests) {
                this.logAuditEvent('RATE_LIMIT_EXCEEDED', { ip, bucketPrefix, path: req.path });
                return res.status(429).json({ error: 'Rate limit exceeded. Slow down requests.' });
            }
            next();
        };
    }

    /**
     * Concurrency Gate for expensive Groth16 Proving / Verification
     */
    async withProverSlot(fn) {
        if (this.activeProverCount >= this.maxConcurrentProofs) {
            const err = new Error('Cryptographic prover queue busy. Retry shortly.');
            err.statusCode = 503;
            throw err;
        }
        this.activeProverCount++;
        try {
            return await fn();
        } finally {
            this.activeProverCount--;
        }
    }

    /**
     * Authentication & RBAC Enforcement Middleware
     */
    requireAuth(allowedRoles = null) {
        return (req, res, next) => {
            // 1. Check Bearer / x-api-key header first (supports API Key or federated OIDC JWT)
            const authHeader = req.headers.authorization || '';
            const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
            const headerKey = req.headers['x-api-key'] || bearerToken;

            if (headerKey) {
                const keyIdentity = this.verifyApiKey(headerKey) || (bearerToken ? this.verifyFederatedToken(bearerToken) : null);
                if (!keyIdentity) {
                    this.logAuditEvent('AUTH_FAILED_API_KEY', { ip: req.ip, path: req.path });
                    return res.status(401).json({ error: 'Invalid, expired, or revoked credentials.' });
                }
                if (allowedRoles && !allowedRoles.includes(keyIdentity.role)) {
                    this.logAuditEvent('AUTH_FORBIDDEN', { keyId: keyIdentity.keyId, role: keyIdentity.role, path: req.path });
                    return res.status(403).json({ error: `Insufficient permissions. Required role: ${allowedRoles.join(' or ')}` });
                }
                req.auth = { ...keyIdentity, method: keyIdentity.federated ? 'OIDC_JWT' : 'API_KEY' };
                return next();
            }

            // 2. Check signed HttpOnly cookie + CSRF token for mutating requests
            const cookies = this.parseCookies(req);
            if (cookies.nexus_session) {
                const session = this.verifySessionToken(cookies.nexus_session);
                if (!session) {
                    return res.status(401).json({ error: 'Session expired or invalid.' });
                }

                // Enforce CSRF protection on all state-changing browser requests
                if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
                    const csrfHeader = req.headers['x-csrf-token'];
                    const csrfBuf = csrfHeader ? Buffer.from(String(csrfHeader)) : null;
                    const expectedCsrfBuf = Buffer.from(String(session.csrf));
                    if (!csrfBuf || csrfBuf.length !== expectedCsrfBuf.length || !crypto.timingSafeEqual(csrfBuf, expectedCsrfBuf)) {
                        this.logAuditEvent('CSRF_VALIDATION_FAILED', { ip: req.ip, path: req.path });
                        return res.status(403).json({ error: 'Invalid or missing CSRF token.' });
                    }
                }

                if (allowedRoles && !allowedRoles.includes(session.role)) {
                    this.logAuditEvent('AUTH_FORBIDDEN', { keyId: session.keyId, role: session.role, path: req.path });
                    return res.status(403).json({ error: `Insufficient permissions. Required role: ${allowedRoles.join(' or ')}` });
                }

                req.auth = { ...session, method: 'COOKIE_SESSION' };
                return next();
            }

            return res.status(401).json({ error: 'Authentication required. Sign in with an Organization API Key.' });
        };
    }

    static stripProtoKeys(obj) {
        if (Array.isArray(obj)) {
            return obj.map(item => SecurityManager.stripProtoKeys(item));
        }
        if (obj && typeof obj === 'object') {
            const clean = {};
            for (const key of Object.keys(obj)) {
                if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
                clean[key] = SecurityManager.stripProtoKeys(obj[key]);
            }
            return clean;
        }
        return obj;
    }

    static sanitizeString(val, maxLen = 256) {
        if (val === null || val === undefined) return '';
        return String(val).replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '').trim().slice(0, maxLen);
    }

    static isValidIp(ip) {
        return typeof ip === 'string' && net.isIP(ip.trim()) !== 0;
    }

    static isPrivateOrLoopbackHost(hostname) {
        const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
        if (!h) return true;
        if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) {
            return true;
        }
        const ipVer = net.isIP(h);
        if (ipVer === 4) {
            const parts = h.split('.').map(n => parseInt(n, 10));
            const [a, b] = parts;
            if (a === 0 || a === 10 || a === 127) return true;
            if (a === 169 && b === 254) return true;
            if (a === 172 && b >= 16 && b <= 31) return true;
            if (a === 192 && b === 168) return true;
            if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
            return false;
        }
        if (ipVer === 6) {
            if (h === '::1' || h === '::') return true;
            if (h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd')) return true;
            if (h.startsWith('::ffff:')) {
                return SecurityManager.isPrivateOrLoopbackHost(h.slice(7));
            }
        }
        return false;
    }

    static isSafeOutboundUrl(rawUrl, { protocols = ['http:', 'https:'], allowPrivate = false } = {}) {
        if (!rawUrl || typeof rawUrl !== 'string' || rawUrl.length > 512) return false;
        try {
            const u = new URL(rawUrl);
            if (!protocols.includes(u.protocol)) return false;
            const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
            if (!h) return false;
            if (h === '169.254.169.254' || h.startsWith('169.254.') || h === '0.0.0.0') return false;
            if (!allowPrivate && SecurityManager.isPrivateOrLoopbackHost(h)) return false;
            return true;
        } catch {
            return false;
        }
    }
}

module.exports = { SecurityManager, ROLES, BN128_PRIME };
