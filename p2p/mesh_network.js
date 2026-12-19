/**
 * NexusThreatNet P2P Decentralized Gossip Mesh Protocol
 * Fully autonomous, peer-to-peer network layer using WebSockets.
 * Handles peer discovery, handshake negotiation, proof gossip, and ledger synchronization.
 */

const WebSocket = require('ws');
const EventEmitter = require('events');
const crypto = require('crypto');
const { SecurityManager } = require('../core/security_manager');

const MESSAGE_TYPES = {
    HANDSHAKE: 'P2P_HANDSHAKE',
    HANDSHAKE_ACK: 'P2P_HANDSHAKE_ACK',
    GOSSIP_THREAT: 'P2P_GOSSIP_THREAT',
    SYNC_REQUEST: 'P2P_SYNC_REQUEST',
    SYNC_RESPONSE: 'P2P_SYNC_RESPONSE',
    HEARTBEAT: 'P2P_HEARTBEAT'
};

class P2PMeshNetwork extends EventEmitter {
    constructor({
        nodeId,
        p2pPort,
        zkEngine,
        ledger,
        initialPeers = [],
        getTrustedRoots = null,
        allowPrivatePeers = null
    }) {
        super();
        this.nodeId = nodeId || 'ZK-NODE-' + crypto.randomUUID().substring(0, 6).toUpperCase();
        this.p2pPort = p2pPort;
        this.zkEngine = zkEngine;
        this.ledger = ledger;
        this.initialPeers = initialPeers; // array of "ws://host:port"
        this.getTrustedRoots = typeof getTrustedRoots === 'function' ? getTrustedRoots : null;

        // If operator explicitly configures local/private seed peers (or env allows), permit local gossip mesh
        const hasPrivateSeed = Array.isArray(initialPeers) && initialPeers.some((u) => {
            try { return SecurityManager.isPrivateOrLoopbackHost(new URL(u).hostname); } catch { return false; }
        });
        this.allowPrivatePeers = allowPrivatePeers !== null
            ? Boolean(allowPrivatePeers)
            : (hasPrivateSeed || process.env.P2P_ALLOW_PRIVATE === 'true');

        // Ed25519 transport identity keypair for signed P2P envelopes
        const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
            publicKeyEncoding: { type: 'spki', format: 'pem' },
            privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
        });
        this.publicKeyPem = publicKey;
        this.privateKeyPem = privateKey;
        this.peerFingerprint = crypto.createHash('sha256').update(publicKey).digest('hex').slice(0, 24);

        this.server = null;
        this.peers = new Map();             // peerId -> WebSocket
        this.peerIdentities = new Map();    // peerId -> { publicKeyPem, fingerprint }
        this.socketBindings = new WeakMap();// socket -> { peerId, fingerprint, requestedSync, msgTimestamps }
        this.knownPeerAddresses = new Set(initialPeers);
        this.seenMessages = new Set();      // Cache for anti-flooding
        this.seenNonces = new Map();        // nonce -> timestamp
        this.pendingDialUrls = new Set();
        this.reconnectAttempts = new Map();
        this.reconnectTimers = new Set();
        this.allSockets = new Set();
        this.isClosing = false;
        this._heartbeatTimer = null;
    }

    /**
     * Validate WebSocket peer URLs strictly (mitigates SSRF & memory exhaustion)
     */
    _isValidPeerUrl(rawUrl) {
        return SecurityManager.isSafeOutboundUrl(rawUrl, {
            protocols: ['ws:', 'wss:'],
            allowPrivate: this.allowPrivatePeers
        });
    }

    _isSelfUrl(rawUrl) {
        try {
            const u = new URL(rawUrl);
            const urlPort = u.port ? parseInt(u.port, 10) : (u.protocol === 'wss:' ? 443 : 80);
            if (urlPort !== Number(this.p2pPort)) return false;
            const host = u.hostname.toLowerCase();
            return host === 'localhost' || host === '127.0.0.1' || host === '::1';
        } catch {
            return true;
        }
    }

    _isTrustedConsortiumRoot(rootStr) {
        if (!this.getTrustedRoots) return true;
        const roots = this.getTrustedRoots();
        const target = String(rootStr || '');
        if (roots instanceof Set) return roots.has(target);
        if (Array.isArray(roots)) return roots.map(String).includes(target);
        if (typeof roots === 'string') return roots === target;
        return false;
    }

    _signEnvelope(payloadObj) {
        const envelope = {
            ...payloadObj,
            senderId: this.nodeId,
            senderPubKey: this.publicKeyPem,
            nonce: crypto.randomBytes(12).toString('hex'),
            timestamp: Date.now()
        };
        const { signature: _omit, ...bodyToSign } = envelope;
        const canonical = Buffer.from(JSON.stringify(bodyToSign), 'utf8');
        envelope.signature = crypto.sign(null, canonical, crypto.createPrivateKey(this.privateKeyPem)).toString('base64');
        return envelope;
    }

    _verifyEnvelope(socket, message) {
        if (!message || typeof message !== 'object' || !message.type || !message.senderId || !message.senderPubKey || !message.signature || !message.nonce || !message.timestamp) {
            return { ok: false, reason: 'Missing signed P2P envelope fields' };
        }
        const now = Date.now();
        if (Math.abs(now - Number(message.timestamp)) > 5 * 60 * 1000) {
            return { ok: false, reason: 'Stale P2P message timestamp' };
        }
        if (this.seenNonces.has(message.nonce)) {
            return { ok: false, reason: 'Replayed P2P envelope nonce' };
        }

        let pubObj;
        try {
            pubObj = crypto.createPublicKey(message.senderPubKey);
            if (pubObj.asymmetricKeyType !== 'ed25519') {
                return { ok: false, reason: 'Invalid P2P peer key type (expected ed25519)' };
            }
        } catch {
            return { ok: false, reason: 'Malformed senderPubKey' };
        }

        const { signature, ...unsigned } = message;
        const canonical = Buffer.from(JSON.stringify(unsigned), 'utf8');
        let validSig = false;
        try {
            validSig = crypto.verify(null, canonical, pubObj, Buffer.from(String(signature), 'base64'));
        } catch {
            validSig = false;
        }
        if (!validSig) {
            return { ok: false, reason: 'Cryptographic Ed25519 envelope signature invalid' };
        }

        const fingerprint = crypto.createHash('sha256').update(String(message.senderPubKey)).digest('hex').slice(0, 24);
        const senderId = String(message.senderId).slice(0, 64);

        // Bind identity to socket and prevent peer impersonation across sockets
        const existingPeerId = this.peerIdentities.get(senderId);
        if (existingPeerId && existingPeerId.fingerprint !== fingerprint) {
            return { ok: false, reason: `Peer impersonation detected for senderId ${senderId}` };
        }
        const sockBinding = this.socketBindings.get(socket);
        if (sockBinding && sockBinding.fingerprint && sockBinding.fingerprint !== fingerprint) {
            return { ok: false, reason: 'Socket peer key mismatch' };
        }

        // Per-socket sliding-window rate limit (100 msgs / 10s)
        const binding = sockBinding || { peerId: senderId, fingerprint, requestedSync: false, msgTimestamps: [] };
        binding.peerId = senderId;
        binding.fingerprint = fingerprint;
        binding.msgTimestamps = binding.msgTimestamps.filter(t => now - t < 10000);
        if (binding.msgTimestamps.length >= 100) {
            return { ok: false, reason: 'Peer rate limit exceeded' };
        }
        binding.msgTimestamps.push(now);
        this.socketBindings.set(socket, binding);
        this.peerIdentities.set(senderId, { publicKeyPem: message.senderPubKey, fingerprint });

        this.seenNonces.set(message.nonce, now);
        if (this.seenNonces.size > 5000) {
            const firstNonce = this.seenNonces.keys().next().value;
            this.seenNonces.delete(firstNonce);
        }

        return { ok: true, senderId, fingerprint };
    }

    _recordSeenMessage(mId) {
        if (!mId) return;
        this.seenMessages.add(mId);
        if (this.seenMessages.size > 5000) {
            const first = this.seenMessages.values().next().value;
            this.seenMessages.delete(first);
        }
    }

    /**
     * Start the P2P server and initiate connections to seed peers
     */
    start() {
        return new Promise((resolve, reject) => {
            try {
                this.server = new WebSocket.Server({
                    port: this.p2pPort,
                    maxPayload: 2 * 1024 * 1024
                }, () => {
                    console.log(`\x1b[35m[P2P MESH]\x1b[0m Node [${this.nodeId}] listening on P2P port ${this.p2pPort}`);
                    this._connectToInitialPeers();
                    this._startHeartbeat();
                    resolve();
                });

                this.server.on('connection', (socket, req) => {
                    const remoteIp = req.socket.remoteAddress;
                    this._handleIncomingConnection(socket, remoteIp);
                });

                this.server.on('error', (err) => {
                    console.error(`\x1b[31m[P2P ERROR]\x1b[0m Server error on node ${this.nodeId}:`, err.message);
                    reject(err);
                });
            } catch (err) {
                reject(err);
            }
        });
    }

    /**
     * Handle incoming socket connection
     */
    _handleIncomingConnection(socket, remoteIp) {
        this.allSockets.add(socket);
        let peerId = null;

        socket.on('message', async (data) => {
            try {
                const message = JSON.parse(data.toString());
                await this._handleMessage(socket, message, (id) => { peerId = id; });
            } catch (e) {
                console.error(`\x1b[31m[P2P ERROR]\x1b[0m Failed parsing message from ${remoteIp}:`, e.message);
            }
        });

        socket.on('close', () => {
            this.allSockets.delete(socket);
            if (peerId && this.peers.get(peerId) === socket) {
                this.peers.delete(peerId);
                console.log(`\x1b[33m[P2P MESH]\x1b[0m Peer disconnected: ${peerId} (Active peers: ${this.peers.size})`);
                this.emit('peer_disconnected', peerId);
            }
        });

        socket.on('error', (err) => {
            console.error(`\x1b[31m[P2P ERROR]\x1b[0m Socket error for peer ${peerId || remoteIp}:`, err.message);
        });

        // Send signed handshake
        this._send(socket, {
            type: MESSAGE_TYPES.HANDSHAKE,
            p2pPort: this.p2pPort,
            blockHeight: this.ledger.blocks.length,
            knownPeers: Array.from(this.knownPeerAddresses)
        });
    }

    /**
     * Connect to initial seed peers
     */
    _connectToInitialPeers() {
        for (const peerUrl of this.initialPeers) {
            this.connectToPeer(peerUrl);
        }
    }

    /**
     * Connect to an external peer by URL (e.g. ws://localhost:5002)
     */
    connectToPeer(peerUrl) {
        if (this.isClosing) return;
        if (!this._isValidPeerUrl(peerUrl) || this._isSelfUrl(peerUrl)) return;
        if (this.pendingDialUrls.has(peerUrl)) return;

        this.pendingDialUrls.add(peerUrl);
        try {
            const socket = new WebSocket(peerUrl);
            this.allSockets.add(socket);

            let peerId = null;
            socket.on('open', () => {
                this.pendingDialUrls.delete(peerUrl);
                this.reconnectAttempts.set(peerUrl, 0);
                this._send(socket, {
                    type: MESSAGE_TYPES.HANDSHAKE,
                    p2pPort: this.p2pPort,
                    blockHeight: this.ledger.blocks.length,
                    knownPeers: Array.from(this.knownPeerAddresses)
                });
            });

            socket.on('message', async (data) => {
                try {
                    const message = JSON.parse(data.toString());
                    await this._handleMessage(socket, message, (id) => { peerId = id; });
                } catch (e) {
                    console.error(`\x1b[31m[P2P ERROR]\x1b[0m Parse error from ${peerUrl}:`, e.message);
                }
            });

            socket.on('close', () => {
                this.allSockets.delete(socket);
                this.pendingDialUrls.delete(peerUrl);
                if (peerId && this.peers.get(peerId) === socket) {
                    this.peers.delete(peerId);
                }
            });

            socket.on('error', () => {
                this.pendingDialUrls.delete(peerUrl);
                const attempt = (this.reconnectAttempts.get(peerUrl) || 0) + 1;
                if (attempt > 8 || this.isClosing) return;
                this.reconnectAttempts.set(peerUrl, attempt);
                const delayMs = Math.min(30000, 1500 * Math.pow(2, attempt - 1));
                const timer = setTimeout(() => {
                    this.reconnectTimers.delete(timer);
                    if (!this.isClosing && (!peerId || !this.peers.has(peerId))) {
                        this.connectToPeer(peerUrl);
                    }
                }, delayMs);
                if (typeof timer.unref === 'function') timer.unref();
                this.reconnectTimers.add(timer);
            });
        } catch (e) {
            this.pendingDialUrls.delete(peerUrl);
            console.error(`\x1b[31m[P2P ERROR]\x1b[0m Connect failed to ${peerUrl}:`, e.message);
        }
    }

    /**
     * Process incoming cryptographically signed protocol messages
     */
    async _handleMessage(socket, message, setPeerId) {
        const verified = this._verifyEnvelope(socket, message);
        if (!verified.ok) {
            this.emit('peer_rejected', { reason: verified.reason, type: message?.type });
            return;
        }

        // Anti-flooding / Deduplication check
        if (message.messageId) {
            if (this.seenMessages.has(message.messageId)) return;
            this._recordSeenMessage(message.messageId);
        }

        const senderId = verified.senderId;

        switch (message.type) {
            case MESSAGE_TYPES.HANDSHAKE: {
                setPeerId(senderId);
                this.peers.set(senderId, socket);
                console.log(`\x1b[32m[P2P HANDSHAKE]\x1b[0m Connected to peer: [${senderId}] (Height: ${message.blockHeight})`);

                // Discover newly reported peers (SSRF & memory bounded)
                if (Array.isArray(message.knownPeers)) {
                    for (const p of message.knownPeers) {
                        if (this.knownPeerAddresses.size >= 100) break;
                        if (this._isValidPeerUrl(p) && !this.knownPeerAddresses.has(p) && !this._isSelfUrl(p)) {
                            this.knownPeerAddresses.add(p);
                            this.connectToPeer(p);
                        }
                    }
                }

                // Send Signed Handshake ACK
                this._send(socket, {
                    type: MESSAGE_TYPES.HANDSHAKE_ACK,
                    blockHeight: this.ledger.blocks.length
                });

                // Check if we need ledger synchronization
                if (Number(message.blockHeight) > this.ledger.blocks.length) {
                    const binding = this.socketBindings.get(socket);
                    if (binding) binding.requestedSync = true;
                    this._send(socket, {
                        type: MESSAGE_TYPES.SYNC_REQUEST,
                        fromHeight: this.ledger.blocks.length,
                        limit: 50
                    });
                }
                break;
            }

            case MESSAGE_TYPES.HANDSHAKE_ACK: {
                setPeerId(senderId);
                this.peers.set(senderId, socket);
                if (Number(message.blockHeight) > this.ledger.blocks.length) {
                    const binding = this.socketBindings.get(socket);
                    if (binding) binding.requestedSync = true;
                    this._send(socket, {
                        type: MESSAGE_TYPES.SYNC_REQUEST,
                        fromHeight: this.ledger.blocks.length,
                        limit: 50
                    });
                }
                break;
            }

            case MESSAGE_TYPES.GOSSIP_THREAT: {
                await this._handleThreatGossip(message);
                break;
            }

            case MESSAGE_TYPES.SYNC_REQUEST: {
                const fromHeight = Math.max(0, parseInt(message.fromHeight, 10) || 0);
                const limit = Math.min(50, Math.max(1, parseInt(message.limit, 10) || 50));
                const missingBlocks = this.ledger.blocks.slice(fromHeight, fromHeight + limit);
                this._send(socket, {
                    type: MESSAGE_TYPES.SYNC_RESPONSE,
                    blocks: missingBlocks,
                    hasMore: fromHeight + limit < this.ledger.blocks.length
                });
                break;
            }

            case MESSAGE_TYPES.SYNC_RESPONSE: {
                const binding = this.socketBindings.get(socket);
                if (!binding || !binding.requestedSync) {
                    return; // Reject unsolicited sync responses
                }
                binding.requestedSync = false;

                if (Array.isArray(message.blocks)) {
                    for (const block of message.blocks) {
                        for (const entry of block.entries || []) {
                            if (!entry || !entry.nullifier || this.ledger.isSpent(entry.nullifier)) continue;
                            if (!this._isTrustedConsortiumRoot(entry.consortiumRoot)) continue;
                            try {
                                const pubSignals = [
                                    String(entry.consortiumRoot),
                                    String(entry.nullifier),
                                    String(entry.threatCommitment),
                                    String(entry.tacticId),
                                    String(entry.severity),
                                    String(entry.epoch)
                                ];
                                const vRes = await this.zkEngine.verifyAnonymousThreatProof(entry.proof, pubSignals);
                                if (vRes.isValid) {
                                    const rec = this.ledger.recordVerifiedThreat({
                                        proof: entry.proof,
                                        publicSignals: pubSignals,
                                        metadata: { verificationTimeMs: vRes.verifyTimeMs, tags: entry.metadata || {} }
                                    });
                                    this.emit('threat_verified', rec.entry);
                                }
                            } catch {
                                // Already in ledger or malformed entry
                            }
                        }
                    }
                    if (message.hasMore) {
                        binding.requestedSync = true;
                        this._send(socket, {
                            type: MESSAGE_TYPES.SYNC_REQUEST,
                            fromHeight: this.ledger.blocks.length,
                            limit: 50
                        });
                    }
                }
                break;
            }

            case MESSAGE_TYPES.HEARTBEAT:
                break;
        }
    }

    /**
     * Validate and relay an incoming gossiped threat proof
     */
    async _handleThreatGossip(message) {
        const { payload } = message;
        if (!payload || !payload.proof || !Array.isArray(payload.publicSignals) || payload.publicSignals.length !== 6) return;

        try {
            const consortiumRoot = payload.publicSignals[0].toString();
            const nullifier = payload.publicSignals[1].toString();

            if (!this._isTrustedConsortiumRoot(consortiumRoot)) {
                console.error(`\x1b[31m[P2P SECURITY]\x1b[0m REJECTED: Untrusted consortium root in gossiped proof.`);
                this.emit('threat_rejected', { reason: 'UNTRUSTED_CONSORTIUM_ROOT', nullifier });
                return;
            }

            if (this.ledger.isSpent(nullifier)) {
                return; // Ignore duplicate
            }

            console.log(`\x1b[36m[P2P GOSSIP IN]\x1b[0m Received unverified ZK Threat Proof from peer. Auditing mathematics...`);

            const vResult = await this.zkEngine.verifyAnonymousThreatProof(payload.proof, payload.publicSignals);
            if (!vResult.isValid) {
                console.error(`\x1b[31m[P2P SECURITY]\x1b[0m REJECTED: Gossiped proof failed Groth16 mathematical check! Dropping packet.`);
                this.emit('threat_rejected', { reason: 'INVALID_GROTH16_PROOF', nullifier });
                return;
            }

            const record = this.ledger.recordVerifiedThreat({
                proof: payload.proof,
                publicSignals: payload.publicSignals,
                metadata: {
                    verificationTimeMs: vResult.verifyTimeMs,
                    tags: payload.metadata || {}
                }
            });

            console.log(`\x1b[32m[P2P GOSSIP OK]\x1b[0m Verified in ${vResult.verifyTimeMs}ms! Mined into local Block #${record.block.index} [Entry: ${record.entry.id}]`);
            this.emit('threat_verified', record.entry);

            this.broadcastThreat(payload, message.messageId);
        } catch (err) {
            console.error(`\x1b[31m[P2P GOSSIP ERROR]\x1b[0m ${err.message}`);
        }
    }

    /**
     * Broadcast a verified threat proof to all connected peer nodes
     */
    broadcastThreat(payload, messageId = null) {
        const mId = messageId || crypto.randomUUID();
        this._recordSeenMessage(mId);

        const packet = {
            type: MESSAGE_TYPES.GOSSIP_THREAT,
            messageId: mId,
            payload
        };

        let sentCount = 0;
        for (const [, socket] of this.peers.entries()) {
            if (socket.readyState === WebSocket.OPEN) {
                this._send(socket, packet);
                sentCount++;
            }
        }
        if (sentCount > 0) {
            console.log(`\x1b[35m[P2P GOSSIP OUT]\x1b[0m Propagated verified threat proof to ${sentCount} neighbor peers.`);
        }
    }

    _send(socket, obj) {
        if (socket.readyState === WebSocket.OPEN) {
            const signed = this._signEnvelope(obj);
            socket.send(JSON.stringify(signed));
        }
    }

    _startHeartbeat() {
        this._heartbeatTimer = setInterval(() => {
            for (const [, socket] of this.peers.entries()) {
                if (socket.readyState === WebSocket.OPEN) {
                    this._send(socket, { type: MESSAGE_TYPES.HEARTBEAT });
                }
            }
        }, 15000);
        if (typeof this._heartbeatTimer.unref === 'function') this._heartbeatTimer.unref();
    }

    stop() {
        this.isClosing = true;
        if (this._heartbeatTimer) {
            clearInterval(this._heartbeatTimer);
            this._heartbeatTimer = null;
        }
        for (const timer of this.reconnectTimers) {
            clearTimeout(timer);
        }
        this.reconnectTimers.clear();
        for (const socket of this.allSockets) {
            try { socket.close(); } catch {}
        }
        this.allSockets.clear();
        this.peers.clear();
        if (this.server) {
            try { this.server.close(); } catch {}
            this.server = null;
        }
    }
}

module.exports = { P2PMeshNetwork, MESSAGE_TYPES };
