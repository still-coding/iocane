// Password keys (spec §4.12): one Argon2id run shared by containers with the
// same salt and parameters; skipped-epoch replays (audit 2026-12-08, finding 6);
// legacy round-count cap (finding 13).
const { createAdapter, v3 } = require("../../dist/index.node.js");
const { __setArgon2idImplementationUncheckedForTesting } = require("../../dist/v3/kdf.js");
const { makePasswordKey } = require("../../dist/v3/passwordKey.js");
const { parseContainer } = require("../../dist/v3/header.js");
const { argon2idAsync } = require("@noble/hashes/argon2.js");

const KDF = { m: 19456, t: 2, p: 1 };
const enc = s => new TextEncoder().encode(s);
const dec = b => new TextDecoder().decode(b);

describe("iocane/3 password keys", function () {
    this.timeout(30000);
    let argonCalls;

    beforeEach(function () {
        argonCalls = 0;
        __setArgon2idImplementationUncheckedForTesting((password, salt, { m, t, p }) => {
            argonCalls += 1;
            return argon2idAsync(password, salt, { m, t, p, dkLen: 32 });
        });
    });

    afterEach(function () {
        __setArgon2idImplementationUncheckedForTesting(null);
    });

    it("opens a container exactly when the password would", async function () {
        const { data } = await v3.createContainer(enc("vault"), {
            password: { password: "correct horse" },
            kdf: KDF
        });
        const good = await v3.derivePasswordKey(data, "correct horse");
        const opened = await v3.openContainer(data, { type: "password-key", key: good });
        expect(dec(opened.plaintext)).to.equal("vault");
        expect(opened.unlockedWith).to.deep.equal({ type: "password" });
        const bad = await v3.derivePasswordKey(data, "wrong horse");
        const err = await v3.openContainer(data, { type: "password-key", key: bad }).catch(e => e);
        expect(err.code).to.equal("WRONG_CREDENTIALS");
    });

    it("normalises the password like the password unlocker", async function () {
        const { data } = await v3.createContainer(enc("x"), {
            password: { password: "café" },
            kdf: KDF
        });
        const key = await v3.derivePasswordKey(data, "café");
        const opened = await v3.openContainer(data, { type: "password-key", key });
        expect(dec(opened.plaintext)).to.equal("x");
    });

    it("seals a second container with the key without running Argon2", async function () {
        const { data: vault } = await v3.createContainer(enc("vault"), {
            password: { password: "pw" },
            kdf: KDF
        });
        const key = await v3.derivePasswordKey(vault, "pw");
        argonCalls = 0;
        const { data: record } = await v3.createContainer(enc("record"), {
            password: { key },
            contentType: "buttercup-source-record"
        });
        expect(argonCalls).to.equal(0);
        expect(v3.passwordKeyMatches(key, record)).to.equal(true);
        expect(v3.inspectContainer(record).kdf).to.deep.equal(KDF);
        expect(v3.inspectContainer(record).fileId).to.not.equal(v3.inspectContainer(vault).fileId);
        const a = await v3.openContainer(vault, { type: "password-key", key });
        const b = await v3.openContainer(record, { type: "password-key", key });
        expect(argonCalls).to.equal(0);
        expect(dec(a.plaintext)).to.equal("vault");
        expect(dec(b.plaintext)).to.equal("record");
        // ...and the plain password still opens the record
        const c = await v3.openContainer(record, { type: "password", password: "pw" });
        expect(dec(c.plaintext)).to.equal("record");
    });

    it("refuses a key made for another salt with KDF_MISMATCH", async function () {
        const { data: one } = await v3.createContainer(enc("1"), {
            password: { password: "pw" },
            kdf: KDF
        });
        const { data: two } = await v3.createContainer(enc("2"), {
            password: { password: "pw" },
            kdf: KDF
        });
        const key = await v3.derivePasswordKey(one, "pw");
        expect(v3.passwordKeyMatches(key, two)).to.equal(false);
        const err = await v3.openContainer(two, { type: "password-key", key }).catch(e => e);
        expect(err).to.be.an.instanceOf(v3.V3Error);
        expect(err.code).to.equal("KDF_MISMATCH");
    });

    it("refuses a key made for other parameters with the same salt", async function () {
        const { data } = await v3.createContainer(enc("x"), {
            password: { password: "pw" },
            kdf: KDF
        });
        const { salt } = parseContainer(data).header.kdf;
        const key = await makePasswordKey("pw", { m: 19456, t: 3, p: 1 }, salt);
        const err = await v3.openContainer(data, { type: "password-key", key }).catch(e => e);
        expect(err.code).to.equal("KDF_MISMATCH");
    });

    it("rekeys to a new password key, keeping vault and record in step", async function () {
        const { session } = await v3.createContainer(enc("v0"), {
            password: { password: "old" },
            kdf: KDF
        });
        const key = await v3.newPasswordKey("new", KDF);
        argonCalls = 0;
        const next = await v3.rekey(session, { password: { key } });
        expect(argonCalls).to.equal(0);
        const vault = v3.sealWithSession(next, enc("v1"));
        expect(v3.passwordKeyMatches(key, vault)).to.equal(true);
        const opened = await v3.openContainer(vault, { type: "password", password: "new" });
        expect(dec(opened.plaintext)).to.equal("v1");
        const old = await v3
            .openContainer(vault, { type: "password", password: "old" })
            .catch(e => e);
        expect(old.code).to.equal("WRONG_CREDENTIALS");
    });

    it("rejects KDF parameters that contradict the key", async function () {
        const key = await v3.newPasswordKey("pw", KDF);
        const err = await v3
            .createContainer(enc("x"), { password: { key }, kdf: { m: 19456, t: 3, p: 1 } })
            .catch(e => e);
        expect(err.code).to.equal("INVALID_ARGUMENT");
    });

    it("rejects a credential with both or neither of password and key", async function () {
        const key = await v3.newPasswordKey("pw", KDF);
        for (const password of [{ password: "pw", key }, {}]) {
            const err = await v3.createContainer(enc("x"), { password, kdf: KDF }).catch(e => e);
            expect(err.code).to.equal("INVALID_ARGUMENT");
        }
    });

    it("works with a keyfile", async function () {
        const { secret } = v3.generateKeyfile();
        const { data } = await v3.createContainer(enc("kf"), {
            password: { password: "pw", keyfile: secret },
            kdf: KDF
        });
        const key = await v3.derivePasswordKey(data, "pw");
        const missing = await v3.openContainer(data, { type: "password-key", key }).catch(e => e);
        expect(missing.code).to.equal("WRONG_CREDENTIALS");
        const opened = await v3.openContainer(data, {
            type: "password-key",
            key,
            keyfile: secret
        });
        expect(dec(opened.plaintext)).to.equal("kf");
    });

    it("cannot be used after destroy, copied or serialised", async function () {
        const key = await v3.newPasswordKey("pw", KDF);
        expect(JSON.stringify({ key })).to.equal('{"key":"[PasswordKey]"}');
        expect(Object.keys(key)).to.deep.equal([]);
        const copy = Object.assign(Object.create(v3.PasswordKey.prototype), key);
        const copyErr = await v3
            .createContainer(enc("x"), { password: { key: copy } })
            .catch(e => e);
        expect(copyErr.code).to.equal("INVALID_ARGUMENT");
        key.destroy();
        expect(key.isValid).to.equal(false);
        const err = await v3.createContainer(enc("x"), { password: { key } }).catch(e => e);
        expect(err.code).to.equal("INVALID_ARGUMENT");
    });

    it("honours maxKdf before running Argon2", async function () {
        const { data } = await v3.createContainer(enc("x"), {
            password: { password: "pw" },
            kdf: { m: 65536, t: 2, p: 1 }
        });
        argonCalls = 0;
        const err = await v3
            .derivePasswordKey(data, "pw", { maxKdf: { m: 19456, t: 2, p: 1 } })
            .catch(e => e);
        expect(err.code).to.equal("KDF_LIMIT_EXCEEDED");
        expect(argonCalls).to.equal(0);
    });
});

describe("iocane/3 skipped epochs (retiredLinkKeyIds)", function () {
    this.timeout(60000);

    it("treats an epoch named as an ancestor as retired, even if never opened", async function () {
        // epochs 0 -> 1 -> 2, same password; this device opened 0 and then 2
        const { session: s0, data: d0 } = await v3.createContainer(enc("e0"), {
            password: { password: "pw" },
            kdf: KDF
        });
        const s1 = await v3.rekey(s0, { password: { password: "pw" }, writeLinks: true });
        const d1 = v3.sealWithSession(s1, enc("e1"));
        const s2 = await v3.rekey(s1, { password: { password: "pw" } });
        const d2 = v3.sealWithSession(s2, enc("e2"));
        const o0 = await v3.openContainer(d0, { type: "password", password: "pw" });
        const o2 = await v3.openContainer(d2, { type: "password", password: "pw" });
        const known0 = { current: o0.epochId, retired: [], linkKeyId: o0.linkKeyId };
        expect(v3.assessOpenedEpoch(known0, o2)).to.equal("new-linked");
        // after accepting epoch 2, remember its ancestors
        const known2 = {
            current: o2.epochId,
            retired: [o0.epochId],
            linkKeyId: o2.linkKeyId,
            retiredLinkKeyIds: o2.linkedKeyIds.slice(0, -1)
        };
        const o1 = await v3.openContainer(d1, { type: "password", password: "pw" });
        expect(v3.assessOpenedEpoch(known2, o1)).to.equal("retired");
        // without the list it would only look new
        const { retiredLinkKeyIds, ...withoutList } = known2;
        expect(v3.assessOpenedEpoch(withoutList, o1)).to.equal("new-unlinked");
        // the current epoch is unaffected
        expect(v3.assessOpenedEpoch(known2, o2)).to.equal("current");
    });
});

describe("legacy round-count cap", function () {
    this.timeout(30000);

    it("refuses a payload asking for too many PBKDF2 rounds before deriving", async function () {
        const adapter = createAdapter().setDerivationRounds(1000);
        const encrypted = await adapter.encrypt("hello", "pw");
        const parts = encrypted.split("$");
        for (const rounds of ["2000000000", "0", "-5", "1.5", "abc"]) {
            parts[4] = rounds;
            const started = Date.now();
            const err = await createAdapter()
                .decrypt(parts.join("$"), "pw")
                .catch(e => e);
            expect(err).to.be.an.instanceOf(Error);
            expect(Date.now() - started).to.be.below(1000);
        }
    });

    it("does not leave the file's settings on the adapter", async function () {
        const writer = createAdapter().setDerivationRounds(1234);
        const encrypted = await writer.encrypt("hello", "pw");
        const reader = createAdapter().setDerivationRounds(5678);
        const before = reader.algorithm;
        expect(await reader.decrypt(encrypted, "pw")).to.equal("hello");
        expect(reader.derivationRounds).to.equal(5678);
        expect(reader.algorithm).to.equal(before);
    });
});
