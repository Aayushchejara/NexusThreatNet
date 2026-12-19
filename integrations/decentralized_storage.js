/**
 * NexusThreatNet Encrypted Threat Intelligence Vault
 * AES-256-GCM authenticated encryption with per-bundle random salt + HKDF-SHA256 key derivation.
 * Zero hardcoded secrets: uses injected KMS/Vault master key or ephemeral CSPRNG key in isolated tests.
 */

const crypto = require('crypto');

class DecentralizedThreatStorage {
    constructor(options = {}) {
        this.storageVault = new Map();
        this.pinnedCIDs = new Set();
        this.masterKeyBuffer = options.masterKeyHex
            ? Buffer.from(options.masterKeyHex, 'hex')
            : crypto.randomBytes(32);

        if (Array.isArray(options.initialRecords)) {
            for (const rec of options.initialRecords) {
                this.storageVault.set(rec.cid, rec);
                this.pinnedCIDs.add(rec.cid);
            }
        }
    }

    _deriveBundleKey(saltBuffer) {
        return Buffer.from(crypto.hkdfSync('sha256', this.masterKeyBuffer, saltBuffer, 'NexusThreatNet-AES256-GCM-Vault-v2', 32));
    }

    pinEncryptedBundle(bundleObject, options = {}) {
        const jsonStr = JSON.stringify(bundleObject);
        const rawBuffer = Buffer.from(jsonStr, 'utf8');

        const sha256 = crypto.createHash('sha256').update(rawBuffer).digest('hex');
        const cid = 'Qm' + crypto.createHash('sha256').update(sha256).digest('base64')
            .replace(/\+/g, 'a')
            .replace(/\//g, 'b')
            .replace(/=/g, '')
            .substring(0, 44);

        const salt = crypto.randomBytes(16);
        const key = this._deriveBundleKey(salt);
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
        let encrypted = cipher.update(jsonStr, 'utf8', 'hex');
        encrypted += cipher.final('hex');
        const authTag = cipher.getAuthTag().toString('hex');

        const record = {
            cid,
            originalSizeBytes: rawBuffer.length,
            encryptedSizeBytes: encrypted.length / 2,
            encryptedPayload: encrypted,
            salt: salt.toString('hex'),
            iv: iv.toString('hex'),
            authTag,
            pinnedAt: new Date().toISOString(),
            contentTitle: options.title || 'Contextual Intelligence Payload',
            threatId: options.threatId || 'THT-GENERIC'
        };

        this.storageVault.set(cid, record);
        this.pinnedCIDs.add(cid);
        return record;
    }

    retrieveAndDecryptBundle(cid) {
        const record = this.storageVault.get(cid);
        if (!record) throw new Error(`Content Identifier ${cid} not found in encrypted storage.`);

        const key = this._deriveBundleKey(Buffer.from(record.salt, 'hex'));
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(record.iv, 'hex'));
        decipher.setAuthTag(Buffer.from(record.authTag, 'hex'));

        let decrypted = decipher.update(record.encryptedPayload, 'hex', 'utf8');
        decrypted += decipher.final('utf8');

        return {
            cid,
            pinnedAt: record.pinnedAt,
            data: JSON.parse(decrypted)
        };
    }

    exportRecords() {
        return Array.from(this.storageVault.values());
    }

    getPinnedList() {
        return Array.from(this.storageVault.values()).map(r => ({
            cid: r.cid,
            title: r.contentTitle,
            threatId: r.threatId,
            sizeBytes: r.originalSizeBytes,
            pinnedAt: r.pinnedAt
        }));
    }
}

module.exports = { DecentralizedThreatStorage };
