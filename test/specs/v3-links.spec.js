// Epoch links (spec §4.11, format version 2): a rekey signs the next epoch's
// link key with the previous one, so a device can tell a legitimate rekey from
// a file forged from a recipient's public key (audit 2026-12-06, finding 2).
const { v3 } = require("../../dist/index.node.js");
const { buildH, parseContainer } = require("../../dist/v3/header.js");
const K = require("../../dist/v3/keys.js");
const { concatBytes } = require("../../dist/v3/encoding.js");
const { __exportDEKForTesting } = require("../../dist/v3/container.js");
const { xchacha20poly1305 } = require("@noble/ciphers/chacha.js");
const { ml_kem768_x25519 } = require("@noble/post-quantum/hybrid.js");

const KDF = { m: 19456, t: 2, p: 1 };
const enc = s => new TextEncoder().encode(s);
const dec = b => new TextDecoder().decode(b);

function forge(dek, header, plaintext) {
    const H = buildH(header);
    const { kEnc, kCommit } = K.deriveContentKeys(dek, header.fid);
    const ct = xchacha20poly1305(kEnc, header.nonce, H).encrypt(plaintext);
    return concatBytes(H, K.computeCommit(kCommit, H), ct);
}

function rcptFor(dek, fid, keys) {
    const nonce = K.randomBytes(24);
    const { kRcpt } = K.deriveContentKeys(dek, fid);
    return {
        nonce,
        ct: xchacha20poly1305(kRcpt, nonce, K.rcptAAD(fid)).encrypt(concatBytes(...keys))
    };
}

async function expectCode(promiseOrFn, code) {
    let error = null;
    try {
        await (typeof promiseOrFn === "function" ? promiseOrFn() : promiseOrFn);
    } catch (err) {
        error = err;
    }
    expect(error, `expected ${code}`).to.be.an("error");
    expect(error.code).to.equal(code);
}

// A device-only vault: rekeys need no Argon2, so long chains stay fast
async function deviceVault() {
    const dev = v3.generateXWingKeyPair();
    const { data, session } = await v3.createContainer(enc("v0"), {
        recipients: [{ publicKey: dev.publicKey, role: "device" }],
        kdf: KDF
    });
    const unlocker = { type: "xwing-d10", secretKey: dev.secretKey };
    return { dev, data, session, unlocker };
}

const rekeyLinked = session => v3.rekey(session, { password: null, writeLinks: true });

describe("iocane/3 epoch links", function () {
    this.timeout(60000);

    describe("link key id", function () {
        it("is reported for version-1 files, stable across saves, new on rekey", async function () {
            const { data, session, unlocker } = await deviceVault();
            expect(data[4]).to.equal(1);
            const opened = await v3.openContainer(data, unlocker);
            expect(opened.linkKeyId).to.be.a("string").with.lengthOf(24);
            expect(opened.linkKeyId).to.equal(session.linkKeyId);
            expect(opened.linkedKeyIds).to.deep.equal([opened.linkKeyId]);
            const next = v3.openWithSession(
                opened.session,
                v3.sealWithSession(opened.session, enc("v1"))
            );
            expect(next.linkKeyId).to.equal(opened.linkKeyId);
            const rekeyed = await v3.rekey(opened.session, { password: null });
            expect(rekeyed.linkKeyId).to.not.equal(opened.linkKeyId);
        });
    });

    describe("writing", function () {
        it("keeps version 1 on a rekey unless links are asked for", async function () {
            const { session, unlocker } = await deviceVault();
            const rekeyed = await v3.rekey(session, { password: null });
            const data = v3.sealWithSession(rekeyed, enc("v1"));
            expect(data[4]).to.equal(1);
            const opened = await v3.openContainer(data, unlocker);
            expect(opened.linkedKeyIds).to.deep.equal([opened.linkKeyId]);
        });

        it("writes version 2 with a link from the previous epoch", async function () {
            const { session, unlocker } = await deviceVault();
            const before = session.linkKeyId;
            const rekeyed = await rekeyLinked(session);
            const data = v3.sealWithSession(rekeyed, enc("v1"));
            expect(data[4]).to.equal(2);
            expect(v3.isV3Container(data)).to.equal(true);
            const opened = await v3.openContainer(data, unlocker);
            expect(dec(opened.plaintext)).to.equal("v1");
            expect(opened.linkedKeyIds).to.deep.equal([before, rekeyed.linkKeyId]);
            expect(opened.linkKeyId).to.equal(rekeyed.linkKeyId);
            // Saves copy the links unchanged
            const again = v3.openWithSession(
                opened.session,
                v3.sealWithSession(opened.session, enc("v2"))
            );
            expect(again.linkedKeyIds).to.deep.equal(opened.linkedKeyIds);
        });

        it("keeps linking once a vault is version 2, and keeps the last 8 links", async function () {
            let { session, unlocker } = await deviceVault();
            const ids = [session.linkKeyId];
            session = await rekeyLinked(session);
            ids.push(session.linkKeyId);
            for (let i = 0; i < 9; i += 1) {
                session = await v3.rekey(session, { password: null }); // no option: stays v2
                ids.push(session.linkKeyId);
            }
            const opened = await v3.openContainer(v3.sealWithSession(session, enc("x")), unlocker);
            expect(opened.linkedKeyIds).to.deep.equal(ids.slice(-9)); // 8 links + current
        });

        it("links a password vault's rekey too", async function () {
            const { session } = await v3.createContainer(enc("a"), {
                password: { password: "pw" },
                kdf: KDF
            });
            const before = session.linkKeyId;
            const rekeyed = await v3.rekey(session, {
                password: { password: "pw2" },
                writeLinks: true
            });
            const opened = await v3.openContainer(v3.sealWithSession(rekeyed, enc("b")), {
                type: "password",
                password: "pw2"
            });
            expect(opened.linkedKeyIds).to.deep.equal([before, rekeyed.linkKeyId]);
        });
    });

    describe("assessOpenedEpoch", function () {
        it("accepts a linked rekey and refuses an unlinked one", async function () {
            const { session, unlocker } = await deviceVault();
            const known = { current: session.epochId, retired: [], linkKeyId: session.linkKeyId };
            const linked = await rekeyLinked(session);
            const opened = await v3.openContainer(v3.sealWithSession(linked, enc("x")), unlocker);
            expect(v3.assessOpenedEpoch(known, opened)).to.equal("new-linked");
            expect(
                v3.assessOpenedEpoch({ ...known, linkKeyId: "AAAAAAAAAAAAAAAAAAAAAA==" }, opened)
            ).to.equal("new-unlinked");
        });

        it("classifies current, retired and first-seen", async function () {
            const { data, session, unlocker } = await deviceVault();
            const opened = await v3.openContainer(data, unlocker);
            const known = { current: session.epochId, retired: [], linkKeyId: session.linkKeyId };
            expect(v3.assessOpenedEpoch(known, opened)).to.equal("current");
            expect(v3.assessOpenedEpoch(null, opened)).to.equal("first-seen");
            expect(
                v3.assessOpenedEpoch({ current: "other", retired: [session.epochId] }, opened)
            ).to.equal("retired");
            // A device that pinned an epoch before link keys existed: nothing to check against
            expect(v3.assessOpenedEpoch({ current: "other", retired: [] }, opened)).to.equal(
                "new-unlinked"
            );
        });

        it("follows a device across several missed rekeys, but not more than 8", async function () {
            let { session, unlocker } = await deviceVault();
            const known = { current: session.epochId, retired: [], linkKeyId: session.linkKeyId };
            session = await rekeyLinked(session);
            for (let i = 0; i < 7; i += 1) session = await v3.rekey(session, { password: null });
            let opened = await v3.openContainer(v3.sealWithSession(session, enc("x")), unlocker);
            expect(v3.assessOpenedEpoch(known, opened)).to.equal("new-linked"); // 8 rekeys
            session = await v3.rekey(opened.session, { password: null });
            opened = await v3.openContainer(v3.sealWithSession(session, enc("x")), unlocker);
            expect(v3.assessOpenedEpoch(known, opened)).to.equal("new-unlinked"); // 9 rekeys
        });
    });

    describe("finding 2: forgeries", function () {
        it("a file forged from a recipient's public key is an unlinked new epoch", async function () {
            const { dev, data, session } = await deviceVault();
            const known = { current: session.epochId, retired: [], linkKeyId: session.linkKeyId };
            const h = parseContainer(data).header;
            const attackerDEK = K.randomBytes(32);
            const kid = K.kidOf(h.fid, dev.publicKey);
            const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(
                dev.publicKey,
                K.randomBytes(64)
            );
            const kek = K.kekXWing(sharedSecret, h.fid, "device", kid, cipherText);
            const slotNonce = K.randomBytes(24);
            const wrapped = xchacha20poly1305(kek, slotNonce, K.slotAAD(h.fid)).encrypt(
                attackerDEK
            );
            const forged = forge(
                attackerDEK,
                {
                    ...h,
                    seq: 999,
                    slots: [
                        {
                            type: "xwing-d10",
                            role: "device",
                            kid,
                            ct: cipherText,
                            nonce: slotNonce,
                            wrapped
                        }
                    ],
                    rcpt: rcptFor(attackerDEK, h.fid, [dev.publicKey]),
                    nonce: K.randomBytes(24)
                },
                enc("ATTACKER CONTENT")
            );
            const opened = await v3.openContainer(forged, {
                type: "xwing-d10",
                secretKey: dev.secretKey
            });
            expect(v3.assessOpenedEpoch(known, opened)).to.equal("new-unlinked");
        });

        it("a removed member's link from a retired epoch does not reach the current one", async function () {
            const devA = v3.generateXWingKeyPair();
            const devB = v3.generateXWingKeyPair();
            const { data: v0, session: s0 } = await v3.createContainer(enc("v0"), {
                recipients: [
                    { publicKey: devA.publicKey, role: "device" },
                    { publicKey: devB.publicKey, role: "device" }
                ],
                kdf: KDF
            });
            const openedByB = await v3.openContainer(v0, {
                type: "xwing-d10",
                secretKey: devB.secretKey
            });
            const kidB = v3.listRecipients(s0)[1].kid;
            const epoch0 = s0.epochId;
            const linkKey0 = s0.linkKeyId;
            // Owner removes B with a linked rekey; device A has seen it
            const s1 = await v3.rekey(s0, { password: null, removeKids: [kidB], writeLinks: true });
            const known = { current: s1.epochId, retired: [epoch0], linkKeyId: s1.linkKeyId };
            // B holds epoch 0's DEK, so it can make its own linked rekey from epoch 0
            const forgedSession = await v3.rekey(openedByB.session, {
                password: null,
                writeLinks: true
            });
            const forged = v3.sealWithSession(forgedSession, enc("ATTACKER CONTENT"));
            const opened = await v3.openContainer(forged, {
                type: "xwing-d10",
                secretKey: devA.secretKey
            });
            expect(opened.linkedKeyIds[0]).to.equal(linkKey0);
            expect(v3.assessOpenedEpoch(known, opened)).to.equal("new-unlinked");
        });
    });

    describe("parsing and verification", function () {
        async function linkedFile() {
            const { session, unlocker } = await deviceVault();
            let s = await rekeyLinked(session);
            s = await v3.rekey(s, { password: null });
            const data = v3.sealWithSession(s, enc("x"));
            return { data, dek: __exportDEKForTesting(s), unlocker };
        }

        function reforge(data, dek, changeLinks) {
            const { header } = parseContainer(data);
            return forge(dek, { ...header, links: changeLinks(header.links) }, enc("x"));
        }

        function flip(bytes, index) {
            const out = bytes.slice();
            out[index] ^= 1;
            return out;
        }

        it("re-forging with the unchanged links still opens (control)", async function () {
            const { data, dek, unlocker } = await linkedFile();
            const opened = await v3.openContainer(
                reforge(data, dek, links => links),
                unlocker
            );
            expect(opened.linkedKeyIds).to.have.lengthOf(3);
        });

        it("rejects a bad Ed25519 half, a bad ML-DSA half, or reordered links", async function () {
            const { data, dek, unlocker } = await linkedFile();
            const badEd = reforge(data, dek, links =>
                links.map((l, i) => (i === 1 ? { ...l, sig: flip(l.sig, 3) } : l))
            );
            await expectCode(v3.openContainer(badEd, unlocker), "CORRUPT");
            const badDsa = reforge(data, dek, links =>
                links.map((l, i) => (i === 0 ? { ...l, sig: flip(l.sig, 100) } : l))
            );
            await expectCode(v3.openContainer(badDsa, unlocker), "CORRUPT");
            const reordered = reforge(data, dek, links => [links[1], links[0]]);
            await expectCode(v3.openContainer(reordered, unlocker), "CORRUPT");
        });

        it("a chain with its oldest link dropped is valid but shorter", async function () {
            const { data, dek, unlocker } = await linkedFile();
            const opened = await v3.openContainer(
                reforge(data, dek, links => links.slice(1)),
                unlocker
            );
            expect(opened.linkedKeyIds).to.have.lengthOf(2);
        });

        it("rejects more than 8 links, and links in a version-1 header", async function () {
            const { data, dek } = await linkedFile();
            const { header } = parseContainer(data);
            const nine = Array.from({ length: 9 }, () => header.links[0]);
            expect(() => forge(dek, { ...header, links: nine }, enc("x"))).to.throw();
            const tooMany = forge(dek, { ...header, links: header.links }, enc("x"));
            // Patch the JSON: build a 9-link header by hand to reach the parser
            const json = new TextDecoder().decode(
                tooMany.subarray(
                    9,
                    9 + new DataView(tooMany.buffer, tooMany.byteOffset).getUint32(5)
                )
            );
            const parsed = JSON.parse(json);
            parsed.links = Array.from({ length: 9 }, () => parsed.links[0]);
            const body = enc(JSON.stringify(parsed));
            const len = new Uint8Array(4);
            new DataView(len.buffer).setUint32(0, body.length);
            const crafted = concatBytes(tooMany.subarray(0, 5), len, body, new Uint8Array(64));
            expect(() => parseContainer(crafted)).to.throw(/out of bounds|links/i);
            // version byte 1 with a links field
            const v1 = concatBytes(
                new Uint8Array([0x49, 0x4f, 0x43, 0x33, 1]),
                tooMany.subarray(5)
            );
            expect(() => parseContainer(v1)).to.throw(/Unknown key/);
        });

        it("fits the largest header (16 slots, 8 links) in version 2", async function () {
            const devices = Array.from({ length: 16 }, () => v3.generateXWingKeyPair());
            let { session } = await v3.createContainer(enc("x"), {
                recipients: devices.map(d => ({ publicKey: d.publicKey, role: "device" })),
                kdf: KDF
            });
            session = await rekeyLinked(session);
            for (let i = 0; i < 7; i += 1) session = await v3.rekey(session, { password: null });
            const data = v3.sealWithSession(session, enc("x"));
            const headerLength = new DataView(data.buffer, data.byteOffset).getUint32(5);
            expect(headerLength).to.be.above(65536).and.below(131072);
            const opened = await v3.openContainer(data, {
                type: "xwing-d10",
                secretKey: devices[15].secretKey
            });
            expect(opened.linkedKeyIds).to.have.lengthOf(9);
        });

        it("openWithSession refuses a file whose links differ", async function () {
            const { data, dek, unlocker } = await linkedFile();
            const opened = await v3.openContainer(data, unlocker);
            const shorter = reforge(data, dek, links => links.slice(1));
            await expectCode(
                () => v3.openWithSession(opened.session, shorter),
                "WRONG_CREDENTIALS"
            );
        });
    });
});
