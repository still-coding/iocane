// Key epochs: replaying a retired key epoch (audit 2026-12-06, finding 1) and
// forging from a recipient's public key (finding 2). The forgeries below are
// what anyone holding an old DEK, or only a recipient public key, can build.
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

describe("iocane/3 key epochs", function () {
    this.timeout(30000);

    it("reports a key epoch that is stable across saves and changes on rekey", async function () {
        const { data, session } = await v3.createContainer(enc("a"), {
            password: { password: "pw" },
            kdf: KDF
        });
        expect(session.epochId).to.be.a("string").with.lengthOf(24); // 16 bytes, base64
        const opened = await v3.openContainer(data, { type: "password", password: "pw" });
        expect(opened.epochId).to.equal(session.epochId);
        const next = v3.sealWithSession(opened.session, enc("b"));
        const reopened = v3.openWithSession(opened.session, next);
        expect(reopened.epochId).to.equal(session.epochId);
        const rekeyed = await v3.rekey(opened.session, { password: { password: "pw" } });
        expect(rekeyed.epochId).to.not.equal(session.epochId);
        const afterRekey = await v3.openContainer(v3.sealWithSession(rekeyed, enc("c")), {
            type: "password",
            password: "pw"
        });
        expect(afterRekey.epochId).to.equal(rekeyed.epochId);
    });

    it("does not reveal the data key", async function () {
        const { session } = await v3.createContainer(enc("a"), {
            password: { password: "pw" },
            kdf: KDF
        });
        const dek = Buffer.from(__exportDEKForTesting(session)).toString("base64");
        expect(session.epochId).to.not.equal(dek.slice(0, 24));
    });

    describe("assessKeyEpoch", function () {
        it("classifies epochs against what this device has seen", function () {
            expect(v3.assessKeyEpoch(null, "e1")).to.equal("first-seen");
            const known = { current: "e1", retired: ["e0"] };
            expect(v3.assessKeyEpoch(known, "e1")).to.equal("current");
            expect(v3.assessKeyEpoch(known, "e2")).to.equal("new");
            expect(v3.assessKeyEpoch(known, "e0")).to.equal("retired");
        });
    });

    it("finding 1: a revoked device's replayed old password slot is a retired epoch", async function () {
        const devB = v3.generateXWingKeyPair();
        const { data: v0, session: s0 } = await v3.createContainer(enc("secret v0"), {
            password: { password: "pw" },
            recipients: [{ publicKey: devB.publicKey, role: "device" }],
            kdf: KDF
        });
        const e0 = s0.epochId;
        const openedByB = await v3.openContainer(v0, {
            type: "xwing-d10",
            secretKey: devB.secretKey
        });
        const oldDEK = __exportDEKForTesting(openedByB.session);
        const oldHeader = parseContainer(v0).header;
        // Owner removes B, password unchanged: new epoch, old one retired
        const kidB = v3.listRecipients(s0)[0].kid;
        const s1 = await v3.rekey(s0, { password: { password: "pw" }, removeKids: [kidB] });
        const latest = v3.sealWithSession(s1, enc("after revocation"));
        const known = { current: s1.epochId, retired: [e0] };
        // B forges a "newer" file from the old password slot and the old DEK
        const forged = forge(
            oldDEK,
            {
                ...oldHeader,
                slots: [oldHeader.slots[0]],
                seq: parseContainer(latest).header.seq + 100,
                rcpt: rcptFor(oldDEK, oldHeader.fid, []),
                nonce: K.randomBytes(24)
            },
            enc("ATTACKER CONTENT")
        );
        const victim = await v3.openContainer(forged, { type: "password", password: "pw" });
        expect(dec(victim.plaintext)).to.equal("ATTACKER CONTENT");
        // The app's check catches it: the file is in the epoch that was retired
        expect(victim.epochId).to.equal(e0);
        expect(v3.assessKeyEpoch(known, victim.epochId)).to.equal("retired");
    });

    describe("finding 2: X-Wing slots", function () {
        async function forgeFromPublicKey() {
            const dev = v3.generateXWingKeyPair();
            const { data: real, session } = await v3.createContainer(enc("real"), {
                recipients: [{ publicKey: dev.publicKey, role: "device" }],
                kdf: KDF
            });
            const h = parseContainer(real).header;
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
            return { dev, forged, epoch: session.epochId, linkKeyId: session.linkKeyId };
        }

        it("a file forged from a public key shows up as a new epoch opened via X-Wing", async function () {
            const { dev, forged, epoch } = await forgeFromPublicKey();
            const opened = await v3.openContainer(forged, {
                type: "xwing-d10",
                secretKey: dev.secretKey
            });
            // Apps must ask the user before accepting a new epoch opened this way
            expect(opened.unlockedWith.type).to.equal("xwing-d10");
            expect(v3.assessKeyEpoch({ current: epoch, retired: [] }, opened.epochId)).to.equal(
                "new"
            );
        });

        // Fixed by epoch links (spec §4.11): a device that has seen the vault
        // refuses a new epoch that no link connects to the one it trusts.
        it("refuses a file forged from a recipient's public key", async function () {
            const { dev, forged, epoch, linkKeyId } = await forgeFromPublicKey();
            const opened = await v3.openContainer(forged, {
                type: "xwing-d10",
                secretKey: dev.secretKey
            });
            expect(
                v3.assessOpenedEpoch({ current: epoch, retired: [], linkKeyId }, opened)
            ).to.equal("new-unlinked");
        });
    });
});
