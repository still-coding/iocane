const { argon2id: hashWasmArgon2id } = require("hash-wasm");
const { argon2idAsync } = require("@noble/hashes/argon2.js");
const { v3 } = require("../../dist/index.node.js");

const {
    V3Error,
    createContainer,
    decodeRecoveryKey,
    encodeRecoveryKey,
    generateKeyfile,
    generateRecoveryKey,
    generateXWingKeyPair,
    inspectContainer,
    isV3Container,
    openContainer,
    parseKeyfile,
    sealWithSession,
    setArgon2idImplementation,
    updateCredentials
} = v3;

// Minimum allowed parameters keep the suite fast; production uses profiles
const TEST_KDF = { m: 19456, t: 2, p: 1 };
const PLAINTEXT = new TextEncoder().encode("vault contents: пароль 🔐");
const decode = bytes => new TextDecoder().decode(bytes);

async function expectV3Error(promiseOrFn, code) {
    let error = null;
    try {
        await (typeof promiseOrFn === "function" ? promiseOrFn() : promiseOrFn);
    } catch (err) {
        error = err;
    }
    expect(error, `expected V3Error ${code}`).to.be.an.instanceOf(V3Error);
    if (code) expect(error.code).to.equal(code);
    return error;
}

function hex(bytes) {
    return Buffer.from(bytes).toString("hex");
}

// Rewrite the JSON header of a container (header_len updated), keeping the rest
function rewriteHeader(data, mutate) {
    const len = Buffer.from(data).readUInt32BE(5);
    const header = JSON.parse(Buffer.from(data.subarray(9, 9 + len)).toString("utf8"));
    const newHeader = Buffer.from(JSON.stringify(mutate(header) || header), "utf8");
    const pre = Buffer.alloc(9);
    Buffer.from(data.subarray(0, 5)).copy(pre);
    pre.writeUInt32BE(newHeader.length, 5);
    return new Uint8Array(Buffer.concat([pre, newHeader, Buffer.from(data.subarray(9 + len))]));
}

describe("iocane/3", function () {
    this.timeout(60000);

    afterEach(function () {
        setArgon2idImplementation(null);
    });

    describe("Argon2id backends", function () {
        it("noble matches the RFC 9106 Argon2id test vector", async function () {
            const out = await argon2idAsync(
                new Uint8Array(32).fill(1),
                new Uint8Array(16).fill(2),
                {
                    t: 3,
                    m: 32,
                    p: 4,
                    key: new Uint8Array(8).fill(3),
                    personalization: new Uint8Array(12).fill(4),
                    dkLen: 32
                }
            );
            expect(hex(out)).to.equal(
                "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
            );
        });

        it("noble and hash-wasm agree (cross-implementation)", async function () {
            const password = new TextEncoder().encode("correct horse battery staple");
            const salt = new Uint8Array(32).fill(7);
            const a = await argon2idAsync(password, salt, { ...TEST_KDF, dkLen: 32 });
            const b = await hashWasmArgon2id({
                password,
                salt,
                iterations: TEST_KDF.t,
                memorySize: TEST_KDF.m,
                parallelism: TEST_KDF.p,
                hashLength: 32,
                outputType: "binary"
            });
            expect(hex(a)).to.equal(hex(b));
        });

        it("accepts a pluggable backend and validates its output", async function () {
            let calls = 0;
            setArgon2idImplementation(async (password, salt, params) => {
                calls += 1;
                return hashWasmArgon2id({
                    password,
                    salt,
                    iterations: params.t,
                    memorySize: params.m,
                    parallelism: params.p,
                    hashLength: 32,
                    outputType: "binary"
                });
            });
            const { data } = await createContainer(PLAINTEXT, {
                slots: [{ type: "password", password: "pw" }],
                kdf: TEST_KDF
            });
            setArgon2idImplementation(null); // open with noble: must interoperate
            const { plaintext } = await openContainer(data, { type: "password", password: "pw" });
            expect(decode(plaintext)).to.equal(decode(PLAINTEXT));
            expect(calls).to.equal(1);
            setArgon2idImplementation(async () => new Uint8Array(16));
            await expectV3Error(
                openContainer(data, { type: "password", password: "pw" }),
                "INVALID_ARGUMENT"
            );
        });
    });

    describe("password slots", function () {
        before(async function () {
            const { data, session } = await createContainer(PLAINTEXT, {
                slots: [{ type: "password", password: "hunter2" }],
                kdf: TEST_KDF
            });
            this.data = data;
            this.session = session;
        });

        it("produces an IOC3 container", function () {
            expect(isV3Container(this.data)).to.be.true;
            expect(Buffer.from(this.data.subarray(0, 4)).toString()).to.equal("IOC3");
            expect(inspectContainer(this.data)).to.deep.equal({
                kdf: TEST_KDF,
                slots: [{ type: "password" }],
                contentType: "buttercup-vault"
            });
        });

        it("round-trips", async function () {
            const { plaintext } = await openContainer(this.data, {
                type: "password",
                password: "hunter2"
            });
            expect(decode(plaintext)).to.equal(decode(PLAINTEXT));
        });

        it("rejects a wrong password", async function () {
            await expectV3Error(
                openContainer(this.data, { type: "password", password: "hunter3" }),
                "WRONG_CREDENTIALS"
            );
        });

        it("re-seals with a session without Argon2 and with a fresh nonce", async function () {
            let calls = 0;
            setArgon2idImplementation(async () => {
                calls += 1;
                return new Uint8Array(32);
            });
            const next = sealWithSession(this.session, new TextEncoder().encode("v2"));
            expect(calls).to.equal(0);
            setArgon2idImplementation(null);
            const { plaintext } = await openContainer(next, {
                type: "password",
                password: "hunter2"
            });
            expect(decode(plaintext)).to.equal("v2");
            expect(inspectContainer(next)).to.deep.equal(inspectContainer(this.data));
            const nonceOf = data => {
                const len = Buffer.from(data).readUInt32BE(5);
                return JSON.parse(Buffer.from(data.subarray(9, 9 + len)).toString()).nonce;
            };
            expect(nonceOf(next)).to.not.equal(nonceOf(this.data));
        });

        it("normalises passwords to NFC", async function () {
            const composed = "café";
            const decomposed = "café";
            const { data } = await createContainer(PLAINTEXT, {
                slots: [{ type: "password", password: composed }],
                kdf: TEST_KDF
            });
            const { plaintext } = await openContainer(data, {
                type: "password",
                password: decomposed
            });
            expect(decode(plaintext)).to.equal(decode(PLAINTEXT));
        });
    });

    describe("keyfiles", function () {
        it("generates and strictly parses keyfiles", function () {
            const { secret, contents } = generateKeyfile();
            expect(contents.startsWith("iocane-keyfile-v1\n")).to.be.true;
            expect(hex(parseKeyfile(contents))).to.equal(hex(secret));
            expect(hex(parseKeyfile(new TextEncoder().encode(contents)))).to.equal(hex(secret));
            expect(hex(parseKeyfile(contents.trimEnd()))).to.equal(hex(secret));
            expect(() => parseKeyfile("hello world")).to.throw(V3Error);
            expect(() => parseKeyfile(contents + "extra")).to.throw(V3Error);
            expect(() => parseKeyfile("iocane-keyfile-v1\nAAAA\n")).to.throw(V3Error);
            expect(() => parseKeyfile(new Uint8Array([0xff, 0xfe]))).to.throw(V3Error);
        });

        it("requires both password and keyfile", async function () {
            const { secret } = generateKeyfile();
            const { data } = await createContainer(PLAINTEXT, {
                slots: [{ type: "password+keyfile", password: "pw", keyfile: secret }],
                kdf: TEST_KDF
            });
            const { plaintext } = await openContainer(data, {
                type: "password",
                password: "pw",
                keyfile: secret
            });
            expect(decode(plaintext)).to.equal(decode(PLAINTEXT));
            await expectV3Error(
                openContainer(data, { type: "password", password: "pw" }),
                "WRONG_CREDENTIALS"
            );
            await expectV3Error(
                openContainer(data, {
                    type: "password",
                    password: "pw",
                    keyfile: generateKeyfile().secret
                }),
                "WRONG_CREDENTIALS"
            );
            await expectV3Error(
                openContainer(data, { type: "password", password: "nope", keyfile: secret }),
                "WRONG_CREDENTIALS"
            );
        });

        it("forbids password and password+keyfile slots together", async function () {
            await expectV3Error(
                createContainer(PLAINTEXT, {
                    slots: [
                        { type: "password", password: "pw" },
                        {
                            type: "password+keyfile",
                            password: "pw",
                            keyfile: generateKeyfile().secret
                        }
                    ],
                    kdf: TEST_KDF
                }),
                "INVALID_FORMAT"
            );
        });
    });

    describe("recovery keys", function () {
        it("encodes, decodes leniently and checks the checksum", function () {
            const { secret, encoded } = generateRecoveryKey();
            expect(encoded).to.match(/^([0-9A-HJKMNP-TV-Z]{4}-){13}[0-9A-HJKMNP-TV-Z]{2}$/);
            expect(hex(decodeRecoveryKey(encoded))).to.equal(hex(secret));
            const sloppy = encoded
                .toLowerCase()
                .replace(/-/g, " ")
                .replace(/0/g, "o")
                .replace(/1/g, "l");
            expect(hex(decodeRecoveryKey(sloppy))).to.equal(hex(secret));
            expect(encodeRecoveryKey(secret)).to.equal(encoded);
            const chars = encoded.split("");
            const idx = chars.findIndex(c => c !== "-");
            chars[idx] = chars[idx] === "A" ? "B" : "A";
            expect(() => decodeRecoveryKey(chars.join(""))).to.throw(V3Error);
            expect(() => decodeRecoveryKey("too-short")).to.throw(V3Error);
        });

        it("opens a container with the recovery key alone", async function () {
            const recovery = generateRecoveryKey();
            const { data } = await createContainer(PLAINTEXT, {
                slots: [
                    { type: "password", password: "pw" },
                    { type: "recovery", secret: recovery.secret }
                ],
                kdf: TEST_KDF
            });
            let calls = 0;
            setArgon2idImplementation(async () => {
                calls += 1;
                return new Uint8Array(32);
            });
            const { plaintext } = await openContainer(data, {
                type: "recovery",
                secret: decodeRecoveryKey(recovery.encoded)
            });
            expect(decode(plaintext)).to.equal(decode(PLAINTEXT));
            expect(calls).to.equal(0, "recovery unlock must not run Argon2");
            await expectV3Error(
                openContainer(data, { type: "recovery", secret: generateRecoveryKey().secret }),
                "WRONG_CREDENTIALS"
            );
        });
    });

    describe("X-Wing recipient slots (experimental)", function () {
        it("grants access by public key only", async function () {
            const phone = generateXWingKeyPair();
            expect(phone.publicKey.length).to.equal(1216);
            expect(phone.secretKey.length).to.equal(32);
            const { data } = await createContainer(PLAINTEXT, {
                slots: [
                    { type: "password", password: "pw" },
                    { type: "xwing-d10", publicKey: phone.publicKey }
                ],
                kdf: TEST_KDF
            });
            const { plaintext } = await openContainer(data, {
                type: "xwing-d10",
                secretKey: phone.secretKey
            });
            expect(decode(plaintext)).to.equal(decode(PLAINTEXT));
            await expectV3Error(
                openContainer(data, {
                    type: "xwing-d10",
                    secretKey: generateXWingKeyPair().secretKey
                }),
                "WRONG_CREDENTIALS"
            );
        });
    });

    describe("updateCredentials", function () {
        it("changes the password, keeps recovery slots, keeps the DEK", async function () {
            const recovery = generateRecoveryKey();
            const { session } = await createContainer(PLAINTEXT, {
                slots: [
                    { type: "password", password: "old" },
                    { type: "recovery", secret: recovery.secret }
                ],
                kdf: TEST_KDF
            });
            const updated = await updateCredentials(session, {
                slots: [{ type: "password", password: "new" }]
            });
            expect(hex(updated.dek)).to.equal(hex(session.dek));
            expect(hex(updated.kdf.salt)).to.not.equal(hex(session.kdf.salt));
            const data = sealWithSession(updated, PLAINTEXT);
            await expectV3Error(
                openContainer(data, { type: "password", password: "old" }),
                "WRONG_CREDENTIALS"
            );
            await openContainer(data, { type: "password", password: "new" });
            await openContainer(data, { type: "recovery", secret: recovery.secret });
        });

        it("removes recovery slots not listed in keepKids", async function () {
            const recovery = generateRecoveryKey();
            const { session } = await createContainer(PLAINTEXT, {
                slots: [
                    { type: "password", password: "pw" },
                    { type: "recovery", secret: recovery.secret }
                ],
                kdf: TEST_KDF
            });
            const updated = await updateCredentials(session, {
                slots: [{ type: "password", password: "pw" }],
                keepKids: []
            });
            const data = sealWithSession(updated, PLAINTEXT);
            expect(inspectContainer(data).slots).to.deep.equal([{ type: "password" }]);
            await expectV3Error(
                openContainer(data, { type: "recovery", secret: recovery.secret }),
                "WRONG_CREDENTIALS"
            );
        });

        it("can add a keyfile (replacing the plain password slot)", async function () {
            const { session } = await createContainer(PLAINTEXT, {
                slots: [{ type: "password", password: "pw" }],
                kdf: TEST_KDF
            });
            const keyfile = generateKeyfile();
            const updated = await updateCredentials(session, {
                slots: [{ type: "password+keyfile", password: "pw", keyfile: keyfile.secret }]
            });
            const data = sealWithSession(updated, PLAINTEXT);
            await expectV3Error(
                openContainer(data, { type: "password", password: "pw" }),
                "WRONG_CREDENTIALS"
            );
            await openContainer(data, {
                type: "password",
                password: "pw",
                keyfile: keyfile.secret
            });
        });
    });

    describe("tamper resistance", function () {
        before(async function () {
            const { data } = await createContainer(PLAINTEXT, {
                slots: [{ type: "password", password: "pw" }],
                kdf: TEST_KDF
            });
            this.data = data;
            this.headerEnd = 9 + Buffer.from(data).readUInt32BE(5);
        });

        const flip = (data, index) => {
            const copy = data.slice();
            copy[index] ^= 0x01;
            return copy;
        };

        it("rejects a flipped bit in the commitment", async function () {
            await expectV3Error(
                openContainer(flip(this.data, this.headerEnd + 5), {
                    type: "password",
                    password: "pw"
                }),
                "CORRUPT"
            );
        });

        it("rejects a flipped bit in the ciphertext and in the tag", async function () {
            const pw = { type: "password", password: "pw" };
            await expectV3Error(
                openContainer(flip(this.data, this.headerEnd + 32 + 2), pw),
                "CORRUPT"
            );
            await expectV3Error(
                openContainer(flip(this.data, this.data.length - 1), pw),
                "CORRUPT"
            );
        });

        it("rejects truncated or extended content", async function () {
            const pw = { type: "password", password: "pw" };
            await expectV3Error(openContainer(this.data.slice(0, -1), pw), "CORRUPT");
            const extended = new Uint8Array(this.data.length + 1);
            extended.set(this.data);
            await expectV3Error(openContainer(extended, pw), "CORRUPT");
        });

        it("rejects header modifications that still parse (content nonce)", async function () {
            const tampered = rewriteHeader(this.data, h => {
                const n = Buffer.from(h.nonce, "base64");
                n[0] ^= 1;
                h.nonce = n.toString("base64");
            });
            await expectV3Error(
                openContainer(tampered, { type: "password", password: "pw" }),
                "CORRUPT"
            );
        });

        it("rejects a modified wrapped DEK", async function () {
            const tampered = rewriteHeader(this.data, h => {
                const w = Buffer.from(h.slots[0].wrapped, "base64");
                w[3] ^= 1;
                h.slots[0].wrapped = w.toString("base64");
            });
            await expectV3Error(
                openContainer(tampered, { type: "password", password: "pw" }),
                "WRONG_CREDENTIALS"
            );
        });

        it("rejects slots transplanted from another container with the same password", async function () {
            const { data: other } = await createContainer(PLAINTEXT, {
                slots: [{ type: "password", password: "pw" }],
                kdf: TEST_KDF
            });
            const len = Buffer.from(other).readUInt32BE(5);
            const otherHeader = JSON.parse(Buffer.from(other.subarray(9, 9 + len)).toString());
            const tampered = rewriteHeader(this.data, h => {
                h.slots = otherHeader.slots;
                h.kdf = otherHeader.kdf;
            });
            await expectV3Error(
                openContainer(tampered, { type: "password", password: "pw" }),
                "WRONG_CREDENTIALS"
            );
        });
    });

    describe("strict parsing and bounds", function () {
        before(async function () {
            const { data } = await createContainer(PLAINTEXT, {
                slots: [{ type: "password", password: "pw" }],
                kdf: TEST_KDF
            });
            this.data = data;
        });

        const pw = { type: "password", password: "pw" };
        const neverCallArgon = () =>
            setArgon2idImplementation(async () => {
                throw new Error("Argon2 must not run before bounds are checked");
            });

        const cases = {
            "unknown top-level key": h => {
                h.extra = 1;
            },
            "unknown kdf key": h => {
                h.kdf.secret = "x";
            },
            "unknown slot key": h => {
                h.slots[0].note = "x";
            },
            "missing nonce": h => {
                delete h.nonce;
            },
            "unsupported kdf": h => {
                h.kdf.alg = "pbkdf2";
            },
            "memory above bound": h => {
                h.kdf.m = 1048577;
            },
            "memory below bound": h => {
                h.kdf.m = 1024;
            },
            "iterations below bound": h => {
                h.kdf.t = 1;
            },
            "parallelism above bound": h => {
                h.kdf.p = 9;
            },
            "non-integer parameter": h => {
                h.kdf.t = 2.5;
            },
            "too many slots": h => {
                h.slots = Array.from({ length: 17 }, () => h.slots[0]);
            },
            "no slots": h => {
                h.slots = [];
            },
            "unknown slot type": h => {
                h.slots[0].type = "rsa";
            },
            "short salt": h => {
                h.kdf.salt = Buffer.alloc(16).toString("base64");
            },
            "non-canonical base64": h => {
                h.fid = h.fid.replace(/=+$/, "");
            },
            "content type too long": h => {
                h.content.type = "x".repeat(65);
            }
        };

        Object.entries(cases).forEach(([name, mutate]) => {
            it(`rejects ${name} before any key derivation`, async function () {
                neverCallArgon();
                await expectV3Error(
                    openContainer(rewriteHeader(this.data, mutate), pw),
                    "INVALID_FORMAT"
                );
            });
        });

        it("rejects bad magic, version and header lengths", async function () {
            neverCallArgon();
            const badMagic = this.data.slice();
            badMagic[0] = 0x00;
            await expectV3Error(openContainer(badMagic, pw), "INVALID_FORMAT");
            const badVersion = this.data.slice();
            badVersion[4] = 0x02;
            await expectV3Error(openContainer(badVersion, pw), "INVALID_FORMAT");
            const hugeLen = this.data.slice();
            Buffer.from(hugeLen.buffer).writeUInt32BE(0x7fffffff, 5);
            await expectV3Error(openContainer(hugeLen, pw), "INVALID_FORMAT");
            await expectV3Error(openContainer(this.data.slice(0, 20), pw), "INVALID_FORMAT");
        });

        it("rejects invalid UTF-8 in the header", async function () {
            neverCallArgon();
            const len = Buffer.from(this.data).readUInt32BE(5);
            const bad = this.data.slice();
            bad[9 + Math.floor(len / 2)] = 0xff;
            await expectV3Error(openContainer(bad, pw), "INVALID_FORMAT");
        });

        it("validates creation arguments", async function () {
            await expectV3Error(createContainer(PLAINTEXT, { slots: [] }), "INVALID_FORMAT");
            await expectV3Error(
                createContainer(PLAINTEXT, { slots: [{ type: "password", password: "" }] }),
                "INVALID_ARGUMENT"
            );
            await expectV3Error(
                createContainer(PLAINTEXT, {
                    slots: [{ type: "recovery", secret: new Uint8Array(16) }]
                }),
                "INVALID_ARGUMENT"
            );
            await expectV3Error(
                createContainer(PLAINTEXT, {
                    slots: [{ type: "password", password: "pw" }],
                    kdf: { m: 1024, t: 1, p: 1 }
                }),
                "INVALID_FORMAT"
            );
            await expectV3Error(
                createContainer(PLAINTEXT, {
                    slots: [{ type: "password", password: "pw" }],
                    kdf: TEST_KDF,
                    contentType: "x".repeat(65)
                }),
                "INVALID_ARGUMENT"
            );
            await expectV3Error(
                createContainer(PLAINTEXT, {
                    slots: [{ type: "password", password: "pw" }],
                    kdf: TEST_KDF,
                    contentType: ""
                }),
                "INVALID_ARGUMENT"
            );
        });
    });
});
