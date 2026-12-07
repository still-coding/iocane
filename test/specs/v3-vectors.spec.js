const { argon2id: hashWasmArgon2id } = require("hash-wasm");
const { sha256 } = require("@noble/hashes/sha2.js");
const { v3 } = require("../../dist/index.node.js");
const { __exportDEKForTesting } = require("../../dist/v3/container.js");
const keys = require("../../dist/v3/keys.js");
const { positive, negative } = require("../fixtures/v3/vectors.json");

// Frozen interoperability vectors (scripts/generate-v3-vectors.js). Every
// iocane/3 implementation must open all positive vectors, reject all negative
// ones with the given code, and (if it can inject randomness) reproduce the
// positive containers byte-for-byte.
const fromB64 = str => new Uint8Array(Buffer.from(str, "base64"));
const hex = bytes => Buffer.from(bytes).toString("hex");
const b64 = bytes => Buffer.from(bytes).toString("base64");

function toUnlocker(raw) {
    const out = { type: raw.type };
    if (raw.password !== undefined) out.password = raw.password;
    if (raw.keyfile) out.keyfile = fromB64(raw.keyfile);
    if (raw.secretKey) out.secretKey = fromB64(raw.secretKey);
    return out;
}

function headerOf(data) {
    const len = Buffer.from(data).readUInt32BE(5);
    return JSON.parse(Buffer.from(data.subarray(9, 9 + len)).toString("utf8"));
}

function seededRandom(seed) {
    let counter = 0;
    const seedBytes = new TextEncoder().encode(seed);
    return length => {
        const out = new Uint8Array(length);
        for (let offset = 0; offset < length; offset += 32) {
            const c = new Uint8Array(4);
            new DataView(c.buffer).setUint32(0, counter++, false);
            const block = sha256(new Uint8Array([...seedBytes, ...c]));
            out.set(block.subarray(0, Math.min(32, length - offset)), offset);
        }
        return out;
    };
}

const backends = {
    noble: null,
    "hash-wasm": (password, salt, params) =>
        hashWasmArgon2id({
            password,
            salt,
            iterations: params.t,
            memorySize: params.m,
            parallelism: params.p,
            hashLength: 32,
            outputType: "binary"
        })
};

describe("iocane/3 frozen vectors", function () {
    this.timeout(60000);

    after(async function () {
        await v3.setArgon2idImplementation(null);
    });

    Object.entries(backends).forEach(([backendName, backend]) => {
        positive.forEach(vector => {
            Object.entries(vector.unlockers).forEach(([unlockName, rawUnlocker]) => {
                it(`opens "${vector.name}" with ${unlockName} (${backendName})`, async function () {
                    await v3.setArgon2idImplementation(backend);
                    const { plaintext, session } = await v3.openContainer(
                        fromB64(vector.container),
                        toUnlocker(rawUnlocker)
                    );
                    expect(hex(plaintext)).to.equal(hex(fromB64(vector.plaintext)));
                    expect(hex(__exportDEKForTesting(session))).to.equal(hex(fromB64(vector.dek)));
                });
            });
        });
    });

    positive.forEach(vector => {
        it(`reproduces "${vector.name}" byte-for-byte from its RNG seed`, async function () {
            const unlockers = Object.values(vector.unlockers).map(toUnlocker);
            const { session } = await v3.openContainer(fromB64(vector.container), unlockers[0]);
            const options = {
                kdf: vector.kdf,
                recipients: v3
                    .listRecipients(session)
                    .map(({ publicKey, role }) => ({ publicKey, role }))
            };
            const pwUnlocker = unlockers.find(u => u.type === "password");
            if (pwUnlocker) {
                options.password = { password: pwUnlocker.password };
                if (pwUnlocker.keyfile) options.password.keyfile = pwUnlocker.keyfile;
            }
            keys.__setRandomSourceForTesting(seededRandom(vector.rngSeed));
            try {
                const { data } = await v3.createContainer(fromB64(vector.plaintext), options);
                expect(b64(data)).to.equal(vector.container);
            } finally {
                keys.__setRandomSourceForTesting(null);
            }
        });

        it(`matches the intermediate content keys of "${vector.name}"`, function () {
            const header = headerOf(fromB64(vector.container));
            expect(header.seq).to.equal(0);
            const { kEnc, kCommit, kRcpt } = keys.deriveContentKeys(
                fromB64(vector.dek),
                fromB64(header.fid)
            );
            expect(b64(kEnc)).to.equal(vector.intermediates.kEnc);
            expect(b64(kCommit)).to.equal(vector.intermediates.kCommit);
            expect(b64(kRcpt)).to.equal(vector.intermediates.kRcpt);
            expect(b64(keys.epochIdOf(fromB64(vector.dek), fromB64(header.fid)))).to.equal(
                vector.intermediates.epochId
            );
        });
    });

    negative.forEach(vector => {
        it(`rejects negative vector "${vector.name}" with ${vector.expectedError}`, async function () {
            let error = null;
            try {
                await v3.openContainer(fromB64(vector.container), toUnlocker(vector.unlocker));
            } catch (err) {
                error = err;
            }
            expect(error).to.be.an.instanceOf(v3.V3Error);
            expect(error.code).to.equal(vector.expectedError);
        });
    });

    it("decodes the stored recovery key and keyfile representations", function () {
        const all = positive.find(v => v.name === "all-slot-types");
        expect(hex(v3.decodeRecoveryKey(all.recoveryKeyEncoded))).to.equal(
            hex(fromB64(all.unlockers.recovery.secretKey))
        );
        const kf = positive.find(v => v.name === "password+keyfile");
        expect(hex(v3.parseKeyfile(kf.keyfileContents))).to.equal(
            hex(fromB64(kf.unlockers.both.keyfile))
        );
    });

    it("reports the stored KDF parameters", function () {
        positive.forEach(vector => {
            expect(v3.inspectContainer(fromB64(vector.container)).kdf).to.deep.equal(vector.kdf);
        });
    });
});
