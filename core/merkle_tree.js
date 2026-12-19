/**
 * Poseidon Merkle Tree Implementation for NexusThreatNet
 * Fully compatible with circuits/templates/merkle_verifier.circom
 */

const { buildPoseidon } = require('circomlibjs');

const BN128_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

class PoseidonMerkleTree {
    constructor(poseidon, depth = 10, zeroValue = 0n) {
        this.poseidon = poseidon;
        this.F = poseidon.F;
        this.depth = depth;
        this.capacity = 2 ** depth;
        this.zeroValue = this._validateFieldElement(zeroValue, 'zeroValue');
        this.leaves = [];
        this.leafIndexMap = new Map();
        this.zeros = [this.zeroValue];

        // Precompute zero hashes for empty branches
        for (let i = 1; i <= depth; i++) {
            const h = this.poseidon([this.zeros[i - 1], this.zeros[i - 1]]);
            this.zeros.push(BigInt(this.F.toString(h)));
        }

        this.layers = [];
        this._rebuildTree();
    }

    _validateFieldElement(val, label = 'leaf') {
        let b;
        try {
            b = BigInt(val.toString());
        } catch {
            throw new Error(`Invalid Merkle ${label}: not a valid field integer`);
        }
        if (b < 0n || b >= BN128_PRIME) {
            throw new Error(`Merkle ${label} out of BN128 scalar field bounds [0, p)`);
        }
        return b;
    }

    static async create(depth = 10, zeroValue = 0n) {
        const poseidon = await buildPoseidon();
        return new PoseidonMerkleTree(poseidon, depth, zeroValue);
    }

    hasLeaf(leaf) {
        const key = this._validateFieldElement(leaf, 'leaf').toString();
        return this.leafIndexMap.has(key);
    }

    indexOf(leaf) {
        const key = this._validateFieldElement(leaf, 'leaf').toString();
        return this.leafIndexMap.has(key) ? this.leafIndexMap.get(key) : -1;
    }

    insert(leaf) {
        if (this.leaves.length >= this.capacity) {
            throw new Error(`Merkle tree is full (capacity: ${this.capacity})`);
        }
        const leafBigInt = this._validateFieldElement(leaf, 'leaf');
        const idx = this.leaves.length;
        this.leaves.push(leafBigInt);
        if (!this.leafIndexMap.has(leafBigInt.toString())) {
            this.leafIndexMap.set(leafBigInt.toString(), idx);
        }
        this.layers[0] = this.leaves;
        this._updatePath(idx);
        return idx;
    }

    insertBatch(leaves) {
        if (!Array.isArray(leaves)) {
            throw new Error('insertBatch expects an array of field elements');
        }
        if (this.leaves.length + leaves.length > this.capacity) {
            throw new Error(`Merkle tree capacity exceeded: ${this.leaves.length + leaves.length} > ${this.capacity}`);
        }
        for (const l of leaves) {
            const leafBigInt = this._validateFieldElement(l, 'batchLeaf');
            const idx = this.leaves.length;
            this.leaves.push(leafBigInt);
            if (!this.leafIndexMap.has(leafBigInt.toString())) {
                this.leafIndexMap.set(leafBigInt.toString(), idx);
            }
        }
        this._rebuildTree();
    }

    _updatePath(index) {
        let currentIndex = index;
        for (let level = 0; level < this.depth; level++) {
            const currentLayer = this.layers[level];
            const parentIndex = Math.floor(currentIndex / 2);
            const leftIndex = parentIndex * 2;
            const rightIndex = leftIndex + 1;
            const left = currentLayer[leftIndex];
            const right = rightIndex < currentLayer.length
                ? currentLayer[rightIndex]
                : this.zeros[level];

            const h = this.poseidon([left, right]);
            this.layers[level + 1][parentIndex] = BigInt(this.F.toString(h));
            currentIndex = parentIndex;
        }
    }

    _rebuildTree() {
        this.layers = [this.leaves];

        for (let level = 0; level < this.depth; level++) {
            const currentLayer = this.layers[level];
            const nextLayer = [];
            const layerLen = Math.ceil(currentLayer.length / 2);

            for (let i = 0; i < layerLen; i++) {
                const left = currentLayer[i * 2];
                const right = (i * 2 + 1 < currentLayer.length)
                    ? currentLayer[i * 2 + 1]
                    : this.zeros[level];

                const h = this.poseidon([left, right]);
                nextLayer.push(BigInt(this.F.toString(h)));
            }

            this.layers.push(nextLayer);
        }
    }

    getRoot() {
        if (this.layers.length <= this.depth || this.layers[this.depth].length === 0) {
            return this.zeros[this.depth].toString();
        }
        return this.layers[this.depth][0].toString();
    }

    getProof(index) {
        if (index < 0 || index >= this.leaves.length) {
            throw new Error(`Invalid leaf index: ${index}`);
        }

        const pathElements = [];
        const pathIndices = [];
        let currentIndex = index;

        for (let level = 0; level < this.depth; level++) {
            const currentLayer = this.layers[level];
            const isRightNode = currentIndex % 2 === 1;
            pathIndices.push(isRightNode ? 1 : 0);

            const siblingIndex = isRightNode ? currentIndex - 1 : currentIndex + 1;

            if (siblingIndex < currentLayer.length) {
                pathElements.push(currentLayer[siblingIndex].toString());
            } else {
                pathElements.push(this.zeros[level].toString());
            }

            currentIndex = Math.floor(currentIndex / 2);
        }

        return {
            leaf: this.leaves[index].toString(),
            root: this.getRoot(),
            pathElements,
            pathIndices
        };
    }
}

module.exports = { PoseidonMerkleTree };
