# ==============================================================================
# NexusThreatNet Enterprise Production Dockerfile (Node 24+ / OpenSSL 3.5+ ML-DSA)
# Zero-Knowledge Decentralized Threat Intelligence & Autonomous Defense Node
# ==============================================================================

FROM node:24-bookworm-slim AS base

WORKDIR /app

# Install security updates & curl for container healthchecks
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy package manifests
COPY package*.json ./

# Install production dependencies
RUN npm ci --omit=dev

# Copy compiled cryptographic artifacts and application code
COPY build/ ./build/
COPY core/ ./core/
COPY circuits/ ./circuits/
COPY agent/ ./agent/
COPY node/ ./node/
COPY p2p/ ./p2p/
COPY integrations/ ./integrations/
COPY soar/ ./soar/
COPY ai/ ./ai/
COPY dashboard/ ./dashboard/
COPY cli/ ./cli/
COPY contracts/ ./contracts/

# Link CLI executable and prepare isolated data directory
RUN chmod +x ./cli/nexusthreat.js && ln -s /app/cli/nexusthreat.js /usr/local/bin/nexusthreat \
    && mkdir -p /app/data

# Non-root unprivileged container user for zero-trust security
RUN groupadd -r nexusthreat && useradd -r -g nexusthreat -d /app nexusthreat \
    && chown -R nexusthreat:nexusthreat /app \
    && chmod 700 /app/data

USER nexusthreat

ENV NEXUSTHREATNET_DATA_DIR=/app/data

# Expose REST & SOC Command Center (4000) and P2P Mesh WebSocket (6001)
EXPOSE 4000 6001

# Readiness check to verify Groth16 circuits and ledger hash-chain integrity
HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -f http://localhost:4000/readyz || exit 1

# Launch node
CMD ["node", "node/threat_node.js"]
