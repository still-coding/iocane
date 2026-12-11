const { argon2id: hashWasmArgon2id } = require("hash-wasm");
const { argon2idAsync } = require("@noble/hashes/argon2.js");
const { v3 } = require("../../dist/index.node.js");
const {
    __setArgon2idImplementationUncheckedForTesting: setUnchecked
} = require("../../dist/v3/kdf.js");
const { __exportDEKForTesting } = require("../../dist/v3/container.js");
const { deriveContentKeys } = require("../../dist/v3/keys.js");
const { xchacha20poly1305 } = require("@noble/ciphers/chacha.js");

const {
    V3Error,
    V3Session,
    createContainer,
    decodeRecoveryKey,
    describeSlots,
    encodeRecoveryKey,
    generateKeyfile,
    generateRecoveryKey,
    generateXWingKeyPair,
    inspectContainer,
    isV3Container,
    listRecipients,
    openContainer,
    openWithSession,
    parseKeyfile,
    rekey,
    sealWithSession,
    setArgon2idImplementation
} = v3;

// Minimum allowed parameters keep the suite fast; production uses profiles
const TEST_KDF = { m: 19456, t: 2, p: 1 };
const PLAINTEXT = new TextEncoder().encode("vault contents: пароль 🔐");
const decode = bytes => new TextDecoder().decode(bytes);
const hex = bytes => Buffer.from(bytes).toString("hex");
const PW = { type: "password", password: "pw" };

const hashWasmBackend = (password, salt, params) =>
    hashWasmArgon2id({
        password,
        salt,
        iterations: params.t,
        memorySize: params.m,
        parallelism: params.p,
        hashLength: 32,
        outputType: "binary"
    });

async function expectV3Error(promiseOrFn, code) {
    let error = null;
    try {
        await (typeof promiseOrFn === "function" ? promiseOrFn() : promiseOrFn);
    } catch (err) {
        error = err;
    }
    expect(error, `expected V3Error ${code}`).to.be.an.instanceOf(V3Error);
    if (code) expect(error.code, error.message).to.equal(code);
    return error;
}

function headerBounds(data) {
    const len = Buffer.from(data).readUInt32BE(5);
    return { len, start: 9, end: 9 + len };
}

function headerJSON(data) {
    const { start, end } = headerBounds(data);
    return JSON.parse(Buffer.from(data.subarray(start, end)).toString("utf8"));
}

// Replace the raw header text (header_len updated), keeping commit + ciphertext
function replaceHeaderText(data, mutateText) {
    const { start, end } = headerBounds(data);
    const text = Buffer.from(data.subarray(start, end)).toString("utf8");
    const newHeader = Buffer.from(mutateText(text), "utf8");
    const pre = Buffer.alloc(9);
    Buffer.from(data.subarray(0, 5)).copy(pre);
    pre.writeUInt32BE(newHeader.length, 5);
    return new Uint8Array(Buffer.concat([pre, newHeader, Buffer.from(data.subarray(end))]));
}

function rewriteHeader(data, mutate) {
    return replaceHeaderText(data, text => {
        const header = JSON.parse(text);
        return JSON.stringify(mutate(header) || header);
    });
}

const blockArgon = () =>
    setUnchecked(async () => {
        throw new Error("Argon2 must not run here");
    });

function countArgon() {
    const counter = { calls: 0 };
    setUnchecked(async (password, salt, params) => {
        counter.calls += 1;
        return argon2idAsync(password, salt, { ...params, dkLen: 32 });
    });
    return counter;
}

describe("iocane/3", function () {
    this.timeout(60000);

    afterEach(function () {
        setUnchecked(null);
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

        it("noble and hash-wasm agree", async function () {
            const password = new TextEncoder().encode("correct horse battery staple");
            const salt = new Uint8Array(32).fill(7);
            const a = await argon2idAsync(password, salt, { ...TEST_KDF, dkLen: 32 });
            const b = await hashWasmBackend(password, salt, TEST_KDF);
            expect(hex(a)).to.equal(hex(b));
        });

        it("installs a correct backend after its self-test and interoperates", async function () {
            await setArgon2idImplementation(hashWasmBackend);
            const { data } = await createContainer(PLAINTEXT, {
                password: { password: "pw" },
                kdf: TEST_KDF
            });
            await setArgon2idImplementation(null);
            const { plaintext } = await openContainer(data, PW);
            expect(decode(plaintext)).to.equal(decode(PLAINTEXT));
        });

        const badBackends = {
            "constant output": async () => new Uint8Array(32),
            "ignores the salt": (pw, salt, params) =>
                hashWasmBackend(pw, new Uint8Array(32), params),
            "ignores the password": (pw, salt, params) =>
                hashWasmBackend(new Uint8Array(1), salt, params),
            "ignores parallelism": (pw, salt, params) =>
                hashWasmBackend(pw, salt, { ...params, p: 1 }),
            "wrong length": async () => new Uint8Array(16),
            throws: async () => {
                throw new Error("boom");
            }
        };
        Object.entries(badBackends).forEach(([name, fn]) => {
            it(`rejects a backend that ${name} and keeps the current one`, async function () {
                await expectV3Error(setArgon2idImplementation(fn), "INVALID_ARGUMENT");
                const { data } = await createContainer(PLAINTEXT, {
                    password: { password: "pw" },
                    kdf: TEST_KDF
                });
                await openContainer(data, PW); // still the default (correct) backend
            });
        });
    });

    describe("password slot", function () {
        before(async function () {
            const { data, session } = await createContainer(PLAINTEXT, {
                password: { password: "hunter2" },
                kdf: TEST_KDF
            });
            this.data = data;
            this.session = session;
        });

        it("produces an IOC3 container with seq 0", function () {
            expect(isV3Container(this.data)).to.be.true;
            expect(inspectContainer(this.data)).to.deep.equal({
                fileId: headerJSON(this.data).fid,
                kdf: TEST_KDF,
                slots: [{ type: "password" }],
                contentType: "buttercup-vault",
                seq: 0
            });
        });

        it("round-trips and reports what unlocked it", async function () {
            const { plaintext, unlockedWith, seq } = await openContainer(this.data, {
                type: "password",
                password: "hunter2"
            });
            expect(decode(plaintext)).to.equal(decode(PLAINTEXT));
            expect(unlockedWith).to.deep.equal({ type: "password" });
            expect(seq).to.equal(0);
        });

        it("rejects a wrong password", async function () {
            await expectV3Error(
                openContainer(this.data, { type: "password", password: "hunter3" }),
                "WRONG_CREDENTIALS"
            );
        });

        it("re-seals without Argon2, incrementing seq with a fresh nonce", async function () {
            const counter = countArgon();
            const { session } = await openContainer(this.data, {
                type: "password",
                password: "hunter2"
            });
            const before = counter.calls;
            const s1 = sealWithSession(session, new TextEncoder().encode("v1"));
            const s2 = sealWithSession(session, new TextEncoder().encode("v2"));
            expect(counter.calls).to.equal(before);
            expect(inspectContainer(s1).seq).to.equal(1);
            expect(inspectContainer(s2).seq).to.equal(2);
            expect(session.seq).to.equal(2);
            expect(session.fileId).to.equal(headerJSON(s2).fid);
            expect(headerJSON(s1).nonce).to.not.equal(headerJSON(s2).nonce);
            const opened = await openContainer(s2, { type: "password", password: "hunter2" });
            expect(decode(opened.plaintext)).to.equal("v2");
            expect(opened.seq).to.equal(2);
            expect(opened.fileId).to.equal(headerJSON(this.data).fid);
        });

        it("normalises passwords to NFC", async function () {
            const { data } = await createContainer(PLAINTEXT, {
                password: { password: "café" },
                kdf: TEST_KDF
            });
            await openContainer(data, { type: "password", password: "café" });
        });

        it("rejects empty passwords and lone surrogates (create and open)", async function () {
            await expectV3Error(
                createContainer(PLAINTEXT, { password: { password: "" }, kdf: TEST_KDF }),
                "INVALID_ARGUMENT"
            );
            await expectV3Error(
                createContainer(PLAINTEXT, { password: { password: "pw\uD800" }, kdf: TEST_KDF }),
                "INVALID_ARGUMENT"
            );
            await expectV3Error(
                openContainer(this.data, { type: "password", password: "pw\uDFFF" }),
                "INVALID_ARGUMENT"
            );
            // well-formed surrogate pairs are fine
            const { data } = await createContainer(PLAINTEXT, {
                password: { password: "pw😀" },
                kdf: TEST_KDF
            });
            await openContainer(data, { type: "password", password: "pw😀" });
        });
    });

    describe("keyfiles", function () {
        it("generates and strictly parses keyfiles", function () {
            const { secret, contents } = generateKeyfile();
            expect(contents).to.have.length(63);
            expect(hex(parseKeyfile(contents))).to.equal(hex(secret));
            expect(hex(parseKeyfile(new TextEncoder().encode(contents)))).to.equal(hex(secret));
            expect(hex(parseKeyfile(contents.trimEnd()))).to.equal(hex(secret));
            expect(() => parseKeyfile("hello world")).to.throw(V3Error);
            expect(() => parseKeyfile(contents + "x")).to.throw(V3Error);
            expect(() => parseKeyfile("iocane-keyfile-v1\nAAAA\n")).to.throw(V3Error);
            expect(() => parseKeyfile(new Uint8Array([0xff, 0xfe]))).to.throw(V3Error);
            // Only the first line ending becomes CRLF: a mixed file must be refused
            const firstBreak = contents.indexOf("\n");
            const mixedEndings =
                contents.slice(0, firstBreak) + "\r\n" + contents.slice(firstBreak + 1);
            expect(() => parseKeyfile(mixedEndings)).to.throw(V3Error);
        });

        it("bounds keyfile size before decoding", function () {
            const huge = "iocane-keyfile-v1\n" + "A".repeat(50 * 1024 * 1024) + "=\n";
            const started = Date.now();
            expect(() => parseKeyfile(huge)).to.throw(V3Error);
            expect(Date.now() - started).to.be.below(100);
        });

        it("requires both password and keyfile", async function () {
            const { secret } = generateKeyfile();
            const { data } = await createContainer(PLAINTEXT, {
                password: { password: "pw", keyfile: secret },
                kdf: TEST_KDF
            });
            expect(inspectContainer(data).slots).to.deep.equal([{ type: "password+keyfile" }]);
            await openContainer(data, { type: "password", password: "pw", keyfile: secret });
            await expectV3Error(openContainer(data, PW), "WRONG_CREDENTIALS");
            await expectV3Error(
                openContainer(data, {
                    type: "password",
                    password: "pw",
                    keyfile: generateKeyfile().secret
                }),
                "WRONG_CREDENTIALS"
            );
            await expectV3Error(
                openContainer(data, { type: "password", password: "pw", keyfile: "not-bytes" }),
                "INVALID_ARGUMENT"
            );
        });
    });

    describe("recovery keys", function () {
        it("encodes, decodes leniently and checks the checksum", function () {
            const { secret, encoded, publicKey } = generateRecoveryKey();
            expect(publicKey).to.have.length(1216);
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
            chars[0] = chars[0] === "A" ? "B" : "A";
            expect(() => decodeRecoveryKey(chars.join(""))).to.throw(V3Error);
        });

        it("opens with the recovery key alone (no Argon2) and reports the role", async function () {
            const recovery = generateRecoveryKey();
            const { data } = await createContainer(PLAINTEXT, {
                password: { password: "pw" },
                recipients: [{ publicKey: recovery.publicKey, role: "recovery" }],
                kdf: TEST_KDF
            });
            blockArgon();
            const { plaintext, unlockedWith } = await openContainer(data, {
                type: "xwing-d10",
                secretKey: decodeRecoveryKey(recovery.encoded)
            });
            expect(decode(plaintext)).to.equal(decode(PLAINTEXT));
            expect(unlockedWith.type).to.equal("xwing-d10");
            expect(unlockedWith.role).to.equal("recovery");
            await expectV3Error(
                openContainer(data, { type: "xwing-d10", secretKey: generateRecoveryKey().secret }),
                "WRONG_CREDENTIALS"
            );
        });
    });

    describe("device recipients", function () {
        it("grants access by public key only", async function () {
            const phone = generateXWingKeyPair();
            const { data } = await createContainer(PLAINTEXT, {
                password: { password: "pw" },
                recipients: [{ publicKey: phone.publicKey, role: "device" }],
                kdf: TEST_KDF
            });
            const { unlockedWith, session } = await openContainer(data, {
                type: "xwing-d10",
                secretKey: phone.secretKey
            });
            expect(unlockedWith.role).to.equal("device");
            const [recipient] = listRecipients(session);
            expect(hex(recipient.publicKey)).to.equal(hex(phone.publicKey));
            expect(hex(recipient.kid)).to.equal(hex(unlockedWith.kid));
            await expectV3Error(
                openContainer(data, {
                    type: "xwing-d10",
                    secretKey: generateXWingKeyPair().secretKey
                }),
                "WRONG_CREDENTIALS"
            );
        });

        it("rejects invalid recipients", async function () {
            const pk = generateXWingKeyPair().publicKey;
            await expectV3Error(
                createContainer(PLAINTEXT, {
                    recipients: [{ publicKey: new Uint8Array(1216).fill(0xff), role: "device" }]
                }),
                "INVALID_ARGUMENT"
            );
            await expectV3Error(
                createContainer(PLAINTEXT, { recipients: [{ publicKey: pk, role: "admin" }] }),
                "INVALID_ARGUMENT"
            );
            await expectV3Error(
                createContainer(PLAINTEXT, {
                    recipients: [
                        { publicKey: pk, role: "device" },
                        { publicKey: pk, role: "recovery" }
                    ]
                }),
                "INVALID_ARGUMENT"
            );
            await expectV3Error(createContainer(PLAINTEXT, {}), "INVALID_ARGUMENT");
        });

        it("uses per-file key ids (no cross-vault linking)", async function () {
            const phone = generateXWingKeyPair();
            const make = () =>
                createContainer(PLAINTEXT, {
                    recipients: [{ publicKey: phone.publicKey, role: "device" }]
                });
            const [a, b] = await Promise.all([make(), make()]);
            expect(headerJSON(a.data).slots[0].kid).to.not.equal(headerJSON(b.data).slots[0].kid);
        });
    });

    describe("rekey (revocation)", function () {
        beforeEach(async function () {
            this.recovery = generateRecoveryKey();
            this.phone = generateXWingKeyPair();
            this.laptop = generateXWingKeyPair();
            const { data, session } = await createContainer(PLAINTEXT, {
                password: { password: "old" },
                recipients: [
                    { publicKey: this.recovery.publicKey, role: "recovery" },
                    { publicKey: this.phone.publicKey, role: "device" },
                    { publicKey: this.laptop.publicKey, role: "device" }
                ],
                kdf: TEST_KDF
            });
            this.oldData = data;
            this.session = session;
        });

        it("revokes removed recipients and old passwords for everything sealed afterwards", async function () {
            const phoneKid = listRecipients(this.session).find(
                r => hex(r.publicKey) === hex(this.phone.publicKey)
            ).kid;
            const next = await rekey(this.session, {
                password: { password: "new" },
                removeKids: [phoneKid]
            });
            const data = sealWithSession(next, new TextEncoder().encode("after revocation"));
            await expectV3Error(
                openContainer(data, { type: "password", password: "old" }),
                "WRONG_CREDENTIALS"
            );
            await expectV3Error(
                openContainer(data, { type: "xwing-d10", secretKey: this.phone.secretKey }),
                "WRONG_CREDENTIALS"
            );
            const viaNew = await openContainer(data, { type: "password", password: "new" });
            expect(decode(viaNew.plaintext)).to.equal("after revocation");
            await openContainer(data, { type: "xwing-d10", secretKey: this.laptop.secretKey });
            await openContainer(data, { type: "xwing-d10", secretKey: this.recovery.secret });
            // the pre-rekey file keeps working for old credentials (cannot be undone)
            await openContainer(this.oldData, {
                type: "xwing-d10",
                secretKey: this.phone.secretKey
            });
        });

        it("rotates the DEK: the old DEK cannot decrypt anything sealed after rekey", async function () {
            // Attack from both reviews: steal an old copy, learn its DEK (e.g. via
            // the old password), then decrypt every future save directly.
            const oldDek = __exportDEKForTesting(this.session);
            const next = await rekey(this.session, { password: { password: "new" } });
            expect(hex(__exportDEKForTesting(next))).to.not.equal(hex(oldDek));
            const data = sealWithSession(next, new TextEncoder().encode("future secret"));
            const { end } = headerBounds(data);
            const header = headerJSON(data);
            const { kEnc } = deriveContentKeys(
                oldDek,
                new Uint8Array(Buffer.from(header.fid, "base64"))
            );
            const H = data.slice(0, end);
            const ciphertext = data.slice(end + 32);
            expect(() =>
                xchacha20poly1305(
                    kEnc,
                    new Uint8Array(Buffer.from(header.nonce, "base64")),
                    H
                ).decrypt(ciphertext)
            ).to.throw();
        });

        it("continues the save counter and invalidates the old session", async function () {
            sealWithSession(this.session, PLAINTEXT); // seq 1
            const next = await rekey(this.session, { password: { password: "new" } });
            expect(this.session.isValid).to.be.false;
            expect(() => sealWithSession(this.session, PLAINTEXT)).to.throw(V3Error);
            const data = sealWithSession(next, PLAINTEXT);
            expect(inspectContainer(data).seq).to.equal(2);
        });

        it("can add a keyfile, add recipients and drop the password", async function () {
            const keyfile = generateKeyfile();
            const tablet = generateXWingKeyPair();
            const withKeyfile = await rekey(this.session, {
                password: { password: "pw", keyfile: keyfile.secret },
                addRecipients: [{ publicKey: tablet.publicKey, role: "device" }]
            });
            let data = sealWithSession(withKeyfile, PLAINTEXT);
            await expectV3Error(openContainer(data, PW), "WRONG_CREDENTIALS");
            await openContainer(data, {
                type: "password",
                password: "pw",
                keyfile: keyfile.secret
            });
            await openContainer(data, { type: "xwing-d10", secretKey: tablet.secretKey });
            const noPassword = await rekey(withKeyfile, { password: null });
            data = sealWithSession(noPassword, PLAINTEXT);
            expect(inspectContainer(data).slots.map(s => s.type)).to.not.include(
                "password+keyfile"
            );
            await openContainer(data, { type: "xwing-d10", secretKey: tablet.secretKey });
        });

        it("validates its arguments", async function () {
            await expectV3Error(rekey(this.session, {}), "INVALID_ARGUMENT");
            await expectV3Error(
                rekey(this.session, { password: null, removeKids: ["AAAAAAAAAAA="] }),
                "INVALID_ARGUMENT"
            );
            await expectV3Error(
                rekey(this.session, { password: null, removeKids: [new Uint8Array(8)] }),
                "INVALID_ARGUMENT"
            );
            await expectV3Error(
                rekey(this.session, { password: null, removeKids: "oops" }),
                "INVALID_ARGUMENT"
            );
            const allKids = listRecipients(this.session).map(r => r.kid);
            await expectV3Error(
                rekey(this.session, { password: null, removeKids: allKids }),
                "INVALID_ARGUMENT"
            );
            await expectV3Error(
                rekey(this.session, {
                    password: null,
                    addRecipients: [{ publicKey: this.phone.publicKey, role: "device" }]
                }),
                "INVALID_ARGUMENT"
            );
            expect(this.session.isValid).to.be.true; // failed rekeys don't invalidate
        });
    });

    describe("openWithSession", function () {
        beforeEach(async function () {
            this.phone = generateXWingKeyPair();
            const { data, session } = await createContainer(PLAINTEXT, {
                password: { password: "pw" },
                recipients: [{ publicKey: this.phone.publicKey, role: "device" }],
                kdf: TEST_KDF
            });
            this.data = data;
            this.session = session;
        });

        it("opens a newer save of the same file without Argon2", async function () {
            // another device saves (its own session, same key epoch)
            const other = await openContainer(this.data, PW);
            const newer = sealWithSession(
                other.session,
                new TextEncoder().encode("from the other device")
            );
            blockArgon();
            const result = openWithSession(this.session, newer, {
                expectedContentType: "buttercup-vault"
            });
            expect(decode(result.plaintext)).to.equal("from the other device");
            expect(result.seq).to.equal(1);
            expect(result.fileId).to.equal(this.session.fileId);
            expect(listRecipients(result.session)).to.have.length(1);
            expect(this.session.isValid).to.be.true;
            // continuing from the returned session keeps the counter going
            expect(inspectContainer(sealWithSession(result.session, PLAINTEXT)).seq).to.equal(2);
        });

        it("refuses a rekeyed file, another file, or a forged slot list", async function () {
            const other = await openContainer(this.data, PW);
            const rekeyed = sealWithSession(
                await rekey(other.session, { password: { password: "pw" } }),
                PLAINTEXT
            );
            await expectV3Error(() => openWithSession(this.session, rekeyed), "WRONG_CREDENTIALS");
            const { data: unrelated } = await createContainer(PLAINTEXT, {
                password: { password: "pw" },
                kdf: TEST_KDF
            });
            await expectV3Error(
                () => openWithSession(this.session, unrelated),
                "WRONG_CREDENTIALS"
            );
            // a DEK holder re-sealing with someone else's password slot is not accepted
            const foreignSlot = headerJSON(unrelated).slots[0];
            const forged = rewriteHeader(this.data, h => void (h.slots[0] = foreignSlot));
            await expectV3Error(() => openWithSession(this.session, forged), "WRONG_CREDENTIALS");
            await expectV3Error(
                () =>
                    openWithSession(this.session, this.data, {
                        expectedContentType: "buttercup-attachment"
                    }),
                "UNEXPECTED_CONTENT_TYPE"
            );
        });

        it("reports tampering with the content as CORRUPT", async function () {
            const tampered = this.data.slice();
            tampered[tampered.length - 1] ^= 1;
            await expectV3Error(() => openWithSession(this.session, tampered), "CORRUPT");
            await expectV3Error(
                () =>
                    openWithSession(
                        this.session,
                        rewriteHeader(this.data, h => void (h.seq = 3))
                    ),
                "WRONG_CREDENTIALS"
            );
        });

        it("rejects stale sessions", async function () {
            await rekey(this.session, { password: { password: "pw" } });
            await expectV3Error(() => openWithSession(this.session, this.data), "INVALID_ARGUMENT");
        });
    });

    describe("sessions are opaque", function () {
        before(async function () {
            const { session } = await createContainer(PLAINTEXT, {
                password: { password: "pw" },
                kdf: TEST_KDF
            });
            this.session = session;
        });

        it("expose no key material", function () {
            expect(JSON.stringify(this.session)).to.equal('"[V3Session]"');
            expect(Object.keys(this.session)).to.deep.equal([]);
            expect(Object.isFrozen(this.session)).to.be.true;
            expect(describeSlots(this.session)).to.deep.equal([{ type: "password" }]);
        });

        it("cannot be forged, cloned or constructed", function () {
            expect(() => sealWithSession({ dek: new Uint8Array(32) }, PLAINTEXT)).to.throw(V3Error);
            expect(() => sealWithSession(structuredClone(this.session), PLAINTEXT)).to.throw(
                V3Error
            );
            expect(() => new V3Session(Symbol("V3Session"))).to.throw(V3Error);
        });
    });

    describe("open options", function () {
        before(async function () {
            const { data } = await createContainer(PLAINTEXT, {
                password: { password: "pw" },
                kdf: TEST_KDF
            });
            this.data = data;
        });

        it("enforces expectedContentType", async function () {
            await openContainer(this.data, PW, { expectedContentType: "buttercup-vault" });
            await expectV3Error(
                openContainer(this.data, PW, { expectedContentType: "buttercup-attachment" }),
                "UNEXPECTED_CONTENT_TYPE"
            );
        });

        it("refuses KDF parameters above maxKdf before running Argon2", async function () {
            const hostile = rewriteHeader(this.data, h => {
                h.kdf.m = 1048576;
                h.kdf.t = 16;
                h.kdf.p = 8;
            });
            blockArgon();
            await expectV3Error(
                openContainer(hostile, PW, { maxKdf: v3.DEVICE_KDF_LIMITS.mobile }),
                "KDF_LIMIT_EXCEEDED"
            );
            setUnchecked(null);
            await openContainer(this.data, PW, { maxKdf: v3.DEVICE_KDF_LIMITS.mobile });
        });
    });

    describe("tamper resistance", function () {
        before(async function () {
            this.recovery = generateRecoveryKey();
            const { data } = await createContainer(PLAINTEXT, {
                password: { password: "pw" },
                recipients: [{ publicKey: this.recovery.publicKey, role: "recovery" }],
                kdf: TEST_KDF
            });
            this.data = data;
            this.headerEnd = headerBounds(data).end;
        });

        const flip = (data, index) => {
            const copy = data.slice();
            copy[index] ^= 0x01;
            return copy;
        };

        it("rejects flipped bits in the commitment, ciphertext and tag", async function () {
            await expectV3Error(openContainer(flip(this.data, this.headerEnd + 5), PW), "CORRUPT");
            await expectV3Error(openContainer(flip(this.data, this.headerEnd + 34), PW), "CORRUPT");
            await expectV3Error(
                openContainer(flip(this.data, this.data.length - 1), PW),
                "CORRUPT"
            );
        });

        it("rejects truncated or extended content", async function () {
            await expectV3Error(openContainer(this.data.slice(0, -1), PW), "CORRUPT");
            const extended = new Uint8Array(this.data.length + 1);
            extended.set(this.data);
            await expectV3Error(openContainer(extended, PW), "CORRUPT");
        });

        const b64flip = (str, i = 3) => {
            const bytes = Buffer.from(str, "base64");
            bytes[i] ^= 1;
            return bytes.toString("base64");
        };

        it("rejects modified header fields that still parse", async function () {
            for (const mutate of [
                h => void (h.nonce = b64flip(h.nonce)),
                h => void (h.seq = 7),
                h => void (h.rcpt.ct = b64flip(h.rcpt.ct, 100)),
                h => void (h.rcpt.nonce = b64flip(h.rcpt.nonce))
            ]) {
                await expectV3Error(openContainer(rewriteHeader(this.data, mutate), PW), "CORRUPT");
            }
        });

        it("rejects a modified wrapped DEK or relabelled recipient role", async function () {
            await expectV3Error(
                openContainer(
                    rewriteHeader(
                        this.data,
                        h => void (h.slots[0].wrapped = b64flip(h.slots[0].wrapped))
                    ),
                    PW
                ),
                "WRONG_CREDENTIALS"
            );
            await expectV3Error(
                openContainer(
                    rewriteHeader(this.data, h => void (h.slots[1].role = "device")),
                    {
                        type: "xwing-d10",
                        secretKey: this.recovery.secret
                    }
                ),
                "WRONG_CREDENTIALS"
            );
        });

        it("rejects slots transplanted from another container with the same password", async function () {
            const { data: other } = await createContainer(PLAINTEXT, {
                password: { password: "pw" },
                kdf: TEST_KDF
            });
            const otherHeader = headerJSON(other);
            const tampered = rewriteHeader(this.data, h => {
                h.slots[0] = otherHeader.slots[0];
                h.kdf = otherHeader.kdf;
            });
            await expectV3Error(openContainer(tampered, PW), "WRONG_CREDENTIALS");
        });
    });

    describe("strict, canonical parsing", function () {
        before(async function () {
            const { data } = await createContainer(PLAINTEXT, {
                password: { password: "pw" },
                kdf: TEST_KDF
            });
            this.data = data;
        });

        it("accepts an unmodified re-serialisation (baseline)", async function () {
            await openContainer(
                rewriteHeader(this.data, () => undefined),
                PW
            );
        });

        const structural = {
            "unknown top-level key": h => void (h.extra = 1),
            "unknown kdf key": h => void (h.kdf.secret = "x"),
            "unknown slot key": h => void (h.slots[0].note = "x"),
            "missing nonce": h => void delete h.nonce,
            "missing seq": h => void delete h.seq,
            "negative seq": h => void (h.seq = -1),
            "fractional seq": h => void (h.seq = 1.5),
            "unsupported kdf": h => void (h.kdf.alg = "pbkdf2"),
            "memory above bound": h => void (h.kdf.m = 1048577),
            "memory below bound": h => void (h.kdf.m = 1024),
            "iterations below bound": h => void (h.kdf.t = 1),
            "parallelism above bound": h => void (h.kdf.p = 9),
            "two password slots": h =>
                void h.slots.push({ ...h.slots[0], type: "password+keyfile" }),
            "too many slots": h => void (h.slots = Array.from({ length: 17 }, () => h.slots[0])),
            "no slots": h => void (h.slots = []),
            "unknown slot type": h => void (h.slots[0].type = "recovery"),
            "short salt": h => void (h.kdf.salt = Buffer.alloc(16).toString("base64")),
            "non-canonical base64": h => void (h.fid = h.fid.replace(/=+$/, "")),
            "rcpt length mismatch": h => void (h.rcpt.ct = Buffer.alloc(32).toString("base64")),
            "content type with space": h => void (h.content.type = "buttercup vault"),
            "content type too long": h => void (h.content.type = "x".repeat(65)),
            "content type needing a JSON escape": h => void (h.content.type = 'a"b')
        };
        Object.entries(structural).forEach(([name, mutate]) => {
            it(`rejects ${name} before any key derivation`, async function () {
                blockArgon();
                await expectV3Error(
                    openContainer(rewriteHeader(this.data, mutate), PW),
                    "INVALID_FORMAT"
                );
            });
        });

        const textual = {
            "a UTF-8 BOM": text => "﻿" + text,
            "surrounding whitespace": text => ` ${text}\n`,
            "a duplicate key": text => text.replace('{"fid"', '{"content":{"type":"x"},"fid"'),
            "a number spelled 2.0": text => text.replace('"t":2', '"t":2.0'),
            "a number spelled 1E0": text => text.replace('"p":1', '"p":1E0'),
            "an escaped key name": text => text.replace('"fid"', '"\\u0066id"'),
            "pretty-printed JSON": text => JSON.stringify(JSON.parse(text), null, 2)
        };
        Object.entries(textual).forEach(([name, mutate]) => {
            it(`rejects a header with ${name} (canonical form required)`, async function () {
                blockArgon();
                await expectV3Error(
                    openContainer(replaceHeaderText(this.data, mutate), PW),
                    "INVALID_FORMAT"
                );
            });
        });

        it("rejects bad magic, version and header lengths", async function () {
            blockArgon();
            const badMagic = this.data.slice();
            badMagic[0] = 0x00;
            await expectV3Error(openContainer(badMagic, PW), "INVALID_FORMAT");
            const badVersion = this.data.slice();
            badVersion[4] = 0x03;
            await expectV3Error(openContainer(badVersion, PW), "INVALID_FORMAT");
            expect(isV3Container(badVersion)).to.be.false;
            // A version-1 header relabelled as version 2 lacks "links"
            const relabelled = this.data.slice();
            relabelled[4] = 0x02;
            await expectV3Error(openContainer(relabelled, PW), "INVALID_FORMAT");
            const hugeLen = this.data.slice();
            Buffer.from(hugeLen.buffer).writeUInt32BE(0x7fffffff, 5);
            await expectV3Error(openContainer(hugeLen, PW), "INVALID_FORMAT");
            await expectV3Error(openContainer(this.data.slice(0, 20), PW), "INVALID_FORMAT");
        });

        it("isV3Container requires the version byte (legacy base64 text never matches)", function () {
            expect(isV3Container(new TextEncoder().encode("IOC3abcdefgh$iv$salt"))).to.be.false;
            expect(isV3Container(this.data)).to.be.true;
        });

        it("validates creation arguments with INVALID_ARGUMENT", async function () {
            await expectV3Error(
                createContainer(PLAINTEXT, {
                    password: { password: "pw" },
                    kdf: { m: 1024, t: 1, p: 1 }
                }),
                "INVALID_FORMAT"
            );
            await expectV3Error(
                createContainer(PLAINTEXT, {
                    password: { password: "pw" },
                    kdf: TEST_KDF,
                    contentType: "x".repeat(65)
                }),
                "INVALID_ARGUMENT"
            );
            await expectV3Error(
                createContainer(PLAINTEXT, {
                    password: { password: "pw" },
                    kdf: TEST_KDF,
                    contentType: ""
                }),
                "INVALID_ARGUMENT"
            );
            const many = Array.from({ length: 16 }, () => ({
                publicKey: generateXWingKeyPair().publicKey,
                role: "device"
            }));
            await expectV3Error(
                createContainer(PLAINTEXT, {
                    password: { password: "pw" },
                    recipients: many,
                    kdf: TEST_KDF
                }),
                "INVALID_ARGUMENT"
            );
        });
    });
});
