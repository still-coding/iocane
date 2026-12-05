const { argon2id: hashWasmArgon2id } = require("hash-wasm");
const { v3 } = require("../../dist/index.node.js");
const { vectors } = require("../fixtures/v3/vectors.json");

// Frozen interoperability vectors (scripts/generate-v3-vectors.js). Every
// iocane/3 implementation must open all of them.
const fromB64 = str => new Uint8Array(Buffer.from(str, "base64"));
const hex = bytes => Buffer.from(bytes).toString("hex");

function toUnlocker(raw) {
    const out = { type: raw.type };
    if (raw.password !== undefined) out.password = raw.password;
    if (raw.keyfile) out.keyfile = fromB64(raw.keyfile);
    if (raw.secret) out.secret = fromB64(raw.secret);
    if (raw.secretKey) out.secretKey = fromB64(raw.secretKey);
    return out;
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

    afterEach(function () {
        v3.setArgon2idImplementation(null);
    });

    Object.entries(backends).forEach(([backendName, backend]) => {
        vectors.forEach(vector => {
            Object.entries(vector.unlockers).forEach(([unlockName, rawUnlocker]) => {
                it(`opens "${vector.name}" with ${unlockName} (${backendName})`, async function () {
                    v3.setArgon2idImplementation(backend);
                    const { plaintext, session } = await v3.openContainer(
                        fromB64(vector.container),
                        toUnlocker(rawUnlocker)
                    );
                    expect(hex(plaintext)).to.equal(hex(fromB64(vector.plaintext)));
                    expect(hex(session.dek)).to.equal(hex(fromB64(vector.dek)));
                });
            });
        });
    });

    it("decodes the stored recovery key and keyfile representations", function () {
        const all = vectors.find(v => v.name === "all-slot-types");
        expect(hex(v3.decodeRecoveryKey(all.recoveryKeyEncoded))).to.equal(
            hex(fromB64(all.unlockers.recovery.secret))
        );
        const kf = vectors.find(v => v.name === "password+keyfile");
        expect(hex(v3.parseKeyfile(kf.keyfileContents))).to.equal(
            hex(fromB64(kf.unlockers.both.keyfile))
        );
    });

    it("reports the stored KDF parameters", function () {
        vectors.forEach(vector => {
            expect(v3.inspectContainer(fromB64(vector.container)).kdf).to.deep.equal(vector.kdf);
        });
    });
});
