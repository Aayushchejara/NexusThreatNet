/**
 * NexusThreatNet OASIS TAXII 2.1 Threat Intelligence Server
 * Implements authenticated, Host-Header-Injection-safe TAXII 2.1 REST feeds.
 */

const crypto = require('crypto');
const { MITRE_TACTIC_NAMES } = require('./stix_bridge');

class TAXIIServer {
    constructor(threatLedger, options = {}) {
        this.ledger = threatLedger;
        this.apiRoot = '/taxii2/api1';
        this.collectionId = '91a48c94-1a22-4876-b51c-42a1b947a111';
        this.publicBaseUrl = options.publicBaseUrl || process.env.PUBLIC_BASE_URL || null;
    }

    _resolveBaseUrl(req) {
        if (this.publicBaseUrl) return this.publicBaseUrl.replace(/\/+$/, '');
        const rawHost = String(req.headers.host || 'localhost:4000');
        // Prevent Host Header Injection: strict hostname(:port) whitelist
        const safeHost = /^[a-zA-Z0-9.-]+(:\d{1,5})?$/.test(rawHost) ? rawHost : 'localhost:4000';
        const proto = (req.secure || req.headers['x-forwarded-proto'] === 'https') ? 'https' : 'http';
        return `${proto}://${safeHost}`;
    }

    /**
     * OASIS TAXII 2.1 delta filter (added_after) and deterministic cursor pagination (limit/next).
     */
    _paginateThreats(query = {}) {
        let items = this.ledger.getAllThreats()
            .slice()
            .sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());

        if (query.added_after) {
            const afterMs = Date.parse(String(query.added_after));
            if (Number.isNaN(afterMs)) {
                const err = new Error('Invalid added_after ISO-8601 timestamp.');
                err.statusCode = 400;
                throw err;
            }
            items = items.filter(t => new Date(t.timestamp).getTime() > afterMs);
        }

        if (query['match[type]']) {
            const types = String(query['match[type]']).split(',').map(s => s.trim().toLowerCase());
            if (!types.includes('indicator')) {
                items = [];
            }
        }

        if (query['match[id]']) {
            const ids = new Set(String(query['match[id]']).split(',').map(s => s.trim().toLowerCase()));
            items = items.filter(t => ids.has('indicator--' + t.id.toLowerCase().replace(/[^a-z0-9]/g, '-')) || ids.has(t.id.toLowerCase()));
        }

        const limit = Math.min(500, Math.max(1, parseInt(query.limit, 10) || 100));
        const offset = Math.max(0, parseInt(query.next, 10) || 0);
        const pageItems = items.slice(offset, offset + limit);
        const more = offset + limit < items.length;
        const nextCursor = more ? String(offset + limit) : undefined;

        return {
            pageItems,
            more,
            nextCursor,
            firstAdded: pageItems[0]?.timestamp || null,
            lastAdded: pageItems[pageItems.length - 1]?.timestamp || null
        };
    }

    mount(app, authMiddleware = null) {
        const guard = authMiddleware ? [authMiddleware] : [];

        app.get('/taxii2/', ...guard, (req, res) => {
            res.setHeader('Content-Type', 'application/taxii+json;version=2.1');
            const base = this._resolveBaseUrl(req);
            res.json({
                title: 'NexusThreatNet Enterprise TAXII 2.1 Server',
                description: 'Verified zero-knowledge threat intelligence feed powered by Groth16 zk-SNARKs',
                contact: 'security@nexusthreatnet.internal',
                default: `${base}${this.apiRoot}/`,
                api_roots: [`${base}${this.apiRoot}/`]
            });
        });

        app.get(`${this.apiRoot}/`, ...guard, (req, res) => {
            res.setHeader('Content-Type', 'application/taxii+json;version=2.1');
            res.json({
                title: 'NexusThreatNet Production Enterprise Feed',
                description: 'Zero-knowledge validated threat intelligence indicators',
                versions: ['application/taxii+json;version=2.1'],
                max_content_length: 10485760
            });
        });

        app.get(`${this.apiRoot}/collections/`, ...guard, (req, res) => {
            res.setHeader('Content-Type', 'application/taxii+json;version=2.1');
            res.json({
                collections: [
                    {
                        id: this.collectionId,
                        title: 'ZK-Verified Threat & IOC Intelligence',
                        description: 'Consortium-verified threat indicators passing Groth16 cryptographic validation',
                        can_read: true,
                        can_write: false,
                        media_types: ['application/stix+json;version=2.1']
                    }
                ]
            });
        });

        app.get(`${this.apiRoot}/collections/${this.collectionId}/`, ...guard, (req, res) => {
            res.setHeader('Content-Type', 'application/taxii+json;version=2.1');
            res.json({
                id: this.collectionId,
                title: 'ZK-Verified Threat & IOC Intelligence',
                description: 'Consortium-verified threat indicators passing Groth16 cryptographic validation',
                can_read: true,
                can_write: false,
                media_types: ['application/stix+json;version=2.1']
            });
        });

        app.get(`${this.apiRoot}/collections/${this.collectionId}/objects/`, ...guard, (req, res) => {
            try {
                res.setHeader('Content-Type', 'application/stix+json;version=2.1');
                const { pageItems, more, nextCursor, firstAdded, lastAdded } = this._paginateThreats(req.query);
                if (firstAdded) res.setHeader('X-TAXII-Date-Added-First', firstAdded);
                if (lastAdded) res.setHeader('X-TAXII-Date-Added-Last', lastAdded);

                const stixObjects = pageItems.map(t => {
                    const tacticName = MITRE_TACTIC_NAMES[t.tacticId] || 'command-and-control';
                    const attackName = t.metadata?.attackName || t.metadata?.technique || 'Verified Threat Indicator';
                    const stixPattern = t.metadata?.stixPattern || `[file:hashes.'SHA-256' = '${t.threatCommitment.substring(0, 64)}']`;

                    return {
                        type: 'indicator',
                        spec_version: '2.1',
                        id: 'indicator--' + t.id.toLowerCase().replace(/[^a-z0-9]/g, '-'),
                        created: t.timestamp,
                        modified: t.timestamp,
                        name: attackName,
                        description: `Validated via Groth16 zk-SNARK. Nullifier: ${t.nullifier.substring(0, 16)}...`,
                        pattern: stixPattern,
                        pattern_type: 'stix',
                        valid_from: t.timestamp,
                        confidence: (t.severity || 3) * 20,
                        labels: ['malicious-activity', 'zk-verified', tacticName.toLowerCase().replace(/ /g, '-')],
                        external_references: [
                            {
                                source_name: 'nexusthreatnet-consensus',
                                external_id: t.id,
                                description: `Committed on Block #${t.blockIndex} with hash ${t.blockHash}`
                            }
                        ]
                    };
                });

                res.json({
                    type: 'bundle',
                    id: 'bundle--' + crypto.randomUUID(),
                    more,
                    ...(more ? { next: nextCursor } : {}),
                    objects: stixObjects
                });
            } catch (err) {
                res.status(err.statusCode || 400).json({ title: 'TAXII Query Error', description: err.message });
            }
        });

        app.get(`${this.apiRoot}/collections/${this.collectionId}/objects/:objectId/`, ...guard, (req, res) => {
            res.setHeader('Content-Type', 'application/stix+json;version=2.1');
            const targetId = String(req.params.objectId || '').toLowerCase();
            const match = this.ledger.getAllThreats().find(t =>
                ('indicator--' + t.id.toLowerCase().replace(/[^a-z0-9]/g, '-')) === targetId || t.id.toLowerCase() === targetId
            );
            if (!match) {
                return res.status(404).json({ title: 'Object Not Found', description: `TAXII object ${req.params.objectId} not found.` });
            }
            const tacticName = MITRE_TACTIC_NAMES[match.tacticId] || 'command-and-control';
            const stixObj = {
                type: 'indicator',
                spec_version: '2.1',
                id: 'indicator--' + match.id.toLowerCase().replace(/[^a-z0-9]/g, '-'),
                created: match.timestamp,
                modified: match.timestamp,
                name: match.metadata?.attackName || match.metadata?.technique || 'Verified Threat Indicator',
                description: `Validated via Groth16 zk-SNARK. Nullifier: ${match.nullifier.substring(0, 16)}...`,
                pattern: match.metadata?.stixPattern || `[file:hashes.'SHA-256' = '${match.threatCommitment.substring(0, 64)}']`,
                pattern_type: 'stix',
                valid_from: match.timestamp,
                confidence: (match.severity || 3) * 20,
                labels: ['malicious-activity', 'zk-verified', tacticName.toLowerCase().replace(/ /g, '-')]
            };
            res.json({ type: 'bundle', id: 'bundle--' + crypto.randomUUID(), objects: [stixObj] });
        });

        app.get(`${this.apiRoot}/collections/${this.collectionId}/manifest/`, ...guard, (req, res) => {
            try {
                res.setHeader('Content-Type', 'application/taxii+json;version=2.1');
                const { pageItems, more, nextCursor, firstAdded, lastAdded } = this._paginateThreats(req.query);
                if (firstAdded) res.setHeader('X-TAXII-Date-Added-First', firstAdded);
                if (lastAdded) res.setHeader('X-TAXII-Date-Added-Last', lastAdded);

                res.json({
                    more,
                    ...(more ? { next: nextCursor } : {}),
                    objects: pageItems.map(t => ({
                        id: 'indicator--' + t.id.toLowerCase().replace(/[^a-z0-9]/g, '-'),
                        date_added: t.timestamp,
                        version: t.timestamp,
                        media_type: 'application/stix+json;version=2.1'
                    }))
                });
            } catch (err) {
                res.status(err.statusCode || 400).json({ title: 'TAXII Manifest Error', description: err.message });
            }
        });
    }
}

module.exports = { TAXIIServer };
