const { sha256 } = require("@noble/hashes/sha2.js");
const { v3 } = require("../../dist/index.node.js");
const keys = require("../../dist/v3/keys.js");
const links = require("../../dist/v3/links.js");
const { positive, negative } = require("../fixtures/v3/vectors-v2.json");

// Frozen format-version-2 vectors (scripts/generate-v3-links-vectors.js):
// epoch link chains. Every implementation must open the positives with the
// same linked key ids, reject the negatives with the given code, and (if it
// can inject randomness) reproduce the positives byte-for-byte.
const fromB64 = str => new Uint8Array(Buffer.from(str, "base64"));
const b64 = bytes => Buffer.from(bytes).toString("base64");
const TEST_KDF = { m: 19456, t: 2, p: 1 };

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

function toUnlocker(raw) {
    const out = { type: raw.type };
    if (raw.password !== undefined) out.password = raw.password;
    if (raw.secretKey) out.secretKey = fromB64(raw.secretKey);
    return out;
}

describe("iocane/3 frozen vectors, format version 2 (epoch links)", function () {
    this.timeout(60000);

    afterEach(function () {
        keys.__setRandomSourceForTesting(null);
    });

    positive.forEach(vector => {
        describe(vector.name, function () {
            it("opens, with the expected linked key ids", async function () {
                const data = fromB64(vector.container);
                expect(data[4]).to.equal(2);
                const opened = await v3.openContainer(data, toUnlocker(vector.unlocker));
                expect(b64(opened.plaintext)).to.equal(vector.plaintext);
                expect(opened.linkedKeyIds).to.deep.equal(vector.linkedKeyIds);
                expect(opened.linkKeyId).to.equal(
                    vector.epochs[vector.epochs.length - 1].linkKeyId
                );
            });

            it("has consistent link key intermediates", function () {
                const fid = fromB64(
                    JSON.parse(
                        Buffer.from(
                            fromB64(vector.container).subarray(
                                9,
                                9 + Buffer.from(fromB64(vector.container)).readUInt32BE(5)
                            )
                        ).toString("utf8")
                    ).fid
                );
                vector.epochs.forEach(epoch => {
                    const lpk = links.linkPublicKeyOf(fromB64(epoch.dek), fid);
                    expect(b64(lpk)).to.equal(epoch.linkPublicKey);
                    expect(b64(links.linkKeyIdOf(lpk))).to.equal(epoch.linkKeyId);
                    expect(b64(keys.epochIdOf(fromB64(epoch.dek), fid))).to.equal(epoch.epochId);
                });
            });

            it("is reproduced byte-for-byte from its random stream", async function () {
                keys.__setRandomSourceForTesting(seededRandom(vector.rngSeed));
                const plaintext = fromB64(vector.plaintext);
                const deviceSecret = fromB64(positive[0].unlocker.secretKey);
                const recipients = vector.create.deviceRecipient
                    ? [{ publicKey: v3.xwingPublicKeyFromSecret(deviceSecret), role: "device" }]
                    : [];
                const password =
                    vector.create.password === null
                        ? {}
                        : { password: { password: vector.create.password } };
                let { session } = await v3.createContainer(plaintext, {
                    ...password,
                    recipients,
                    kdf: vector.kdf || TEST_KDF
                });
                for (const step of vector.rekeys) {
                    session = await v3.rekey(session, {
                        password: step.password === null ? null : { password: step.password },
                        writeLinks: step.writeLinks
                    });
                }
                expect(b64(v3.sealWithSession(session, plaintext))).to.equal(vector.container);
            });
        });
    });

    negative.forEach(vector => {
        it(`negative: ${vector.name}`, async function () {
            const data = fromB64(vector.container);
            const unlocker = toUnlocker(vector.unlocker);
            if (vector.expectedError === null) {
                const opened = await v3.openContainer(data, unlocker);
                expect(opened.linkedKeyIds).to.have.lengthOf(4);
                return;
            }
            let error = null;
            try {
                await v3.openContainer(data, unlocker);
            } catch (err) {
                error = err;
            }
            expect(error, "expected an error").to.be.an("error");
            expect(error.code).to.equal(vector.expectedError);
        });
    });
});
