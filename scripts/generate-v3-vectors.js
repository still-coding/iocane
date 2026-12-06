// Generates FROZEN iocane/3 interoperability vectors -> test/fixtures/v3/vectors.json
//
// Positive vectors are produced with a deterministic random source (SHA-256
// counter stream over a per-vector seed), so a conforming writer that consumes
// randomness in the same order reproduces the container byte-for-byte.
// Intermediate values let an independent implementation locate failures.
// Negative vectors must be rejected with the given error code.
//
// Once committed, vectors are never regenerated - only appended (bump the
// format version for incompatible changes).
//
// usage: npm run build && node scripts/generate-v3-vectors.js > test/fixtures/v3/vectors.json
const { sha256 } = require("@noble/hashes/sha2.js");
const { ml_kem768_x25519 } = require("@noble/post-quantum/hybrid.js");
const { v3 } = require("../dist/index.node.js");
const keys = require("../dist/v3/keys.js");
const { deriveArgon2id } = require("../dist/v3/kdf.js");
const { __exportDEKForTesting } = require("../dist/v3/container.js");

const b64 = bytes => Buffer.from(bytes).toString("base64");
const fromB64 = str => new Uint8Array(Buffer.from(str, "base64"));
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

function headerOf(data) {
    const len = Buffer.from(data).readUInt32BE(5);
    return JSON.parse(Buffer.from(data.subarray(9, 9 + len)).toString("utf8"));
}

async function intermediates(data, dek, unlockers) {
    const h = headerOf(data);
    const fid = fromB64(h.fid);
    const { kEnc, kCommit, kRcpt } = keys.deriveContentKeys(dek, fid);
    const out = {
        kEnc: b64(kEnc),
        kCommit: b64(kCommit),
        kRcpt: b64(kRcpt),
        epochId: b64(keys.epochIdOf(dek, fid)),
        unlockers: {}
    };
    for (const [name, u] of Object.entries(unlockers)) {
        if (u.type === "password") {
            const argon = await deriveArgon2id(
                new TextEncoder().encode(u.password.normalize("NFC")),
                fromB64(h.kdf.salt),
                h.kdf
            );
            const kek = u.keyfile
                ? keys.kekPasswordKeyfile(argon, u.keyfile, fid)
                : keys.kekPassword(argon, fid);
            out.unlockers[name] = { argon2id: b64(argon), kek: b64(kek) };
        } else {
            const kid = keys.kidOf(fid, ml_kem768_x25519.keygen(u.secretKey).publicKey);
            const slot = h.slots.find(s => s.kid === b64(kid));
            const ss = ml_kem768_x25519.decapsulate(fromB64(slot.ct), u.secretKey);
            const kek = keys.kekXWing(ss, fid, slot.role, kid, fromB64(slot.ct));
            out.unlockers[name] = { kid: b64(kid), sharedSecret: b64(ss), kek: b64(kek) };
        }
    }
    return out;
}

function serialiseUnlocker(u) {
    const out = { type: u.type };
    if (u.password !== undefined) out.password = u.password;
    if (u.keyfile) out.keyfile = b64(u.keyfile);
    if (u.secretKey) out.secretKey = b64(u.secretKey);
    return out;
}

(async () => {
    const plaintext = new TextEncoder().encode('{"vault":"test","emoji":"🔐","ru":"пароль"}');
    const positive = [];

    const add = async (name, options, unlockers, extra = {}) => {
        const seed = `iocane/3 vector ${name}`;
        keys.__setRandomSourceForTesting(seededRandom(seed));
        const { data, session } = await v3.createContainer(plaintext, options);
        keys.__setRandomSourceForTesting(null);
        const dek = __exportDEKForTesting(session);
        for (const [unlockName, unlocker] of Object.entries(unlockers)) {
            const opened = await v3.openContainer(data, unlocker);
            if (Buffer.compare(Buffer.from(opened.plaintext), Buffer.from(plaintext)) !== 0) {
                throw new Error(`self-check failed: ${name}/${unlockName}`);
            }
        }
        positive.push({
            name,
            rngSeed: seed,
            kdf: options.kdf,
            container: b64(data),
            plaintext: b64(plaintext),
            dek: b64(dek),
            unlockers: Object.fromEntries(
                Object.entries(unlockers).map(([k, u]) => [k, serialiseUnlocker(u)])
            ),
            intermediates: await intermediates(data, dek, unlockers),
            ...extra
        });
        return data;
    };

    // Long-term secrets are fixed hashes so the vectors are reproducible
    const fixed = label => sha256(new TextEncoder().encode(`iocane/3 vector secret ${label}`));

    await add(
        "password",
        { password: { password: "correct horse battery staple" }, kdf: TEST_KDF },
        { password: { type: "password", password: "correct horse battery staple" } }
    );
    await add(
        "password-nfc",
        { password: { password: "café" }, kdf: TEST_KDF },
        {
            composed: { type: "password", password: "café" },
            decomposed: { type: "password", password: "café" }
        }
    );
    const keyfileSecret = fixed("keyfile");
    await add(
        "password+keyfile",
        { password: { password: "pw", keyfile: keyfileSecret }, kdf: TEST_KDF },
        { both: { type: "password", password: "pw", keyfile: keyfileSecret } },
        { keyfileContents: `iocane-keyfile-v1\n${b64(keyfileSecret)}\n` }
    );
    const recoverySecret = fixed("recovery");
    const deviceSecret = fixed("device");
    const recoveryPk = ml_kem768_x25519.keygen(recoverySecret).publicKey;
    const devicePk = ml_kem768_x25519.keygen(deviceSecret).publicKey;
    const allTypes = await add(
        "all-slot-types",
        {
            password: { password: "pw" },
            recipients: [
                { publicKey: recoveryPk, role: "recovery" },
                { publicKey: devicePk, role: "device" }
            ],
            kdf: TEST_KDF
        },
        {
            password: { type: "password", password: "pw" },
            recovery: { type: "xwing-d10", secretKey: recoverySecret },
            device: { type: "xwing-d10", secretKey: deviceSecret }
        },
        { recoveryKeyEncoded: v3.encodeRecoveryKey(recoverySecret) }
    );
    await add(
        "recipients-only",
        { recipients: [{ publicKey: devicePk, role: "device" }], kdf: TEST_KDF },
        { device: { type: "xwing-d10", secretKey: deviceSecret } }
    );
    await add(
        "mobile-profile",
        { password: { password: "mobile" }, kdf: v3.ARGON2_PROFILES.mobile },
        { password: { type: "password", password: "mobile" } }
    );

    // ---------------------------------------------------------- negatives
    const negative = [];
    const base = allTypes;
    const baseHeader = headerOf(base);
    const len = Buffer.from(base).readUInt32BE(5);
    const headerEnd = 9 + len;
    const withHeaderText = text => {
        const hdr = Buffer.from(text, "utf8");
        const pre = Buffer.alloc(9);
        Buffer.from(base.subarray(0, 5)).copy(pre);
        pre.writeUInt32BE(hdr.length, 5);
        return new Uint8Array(Buffer.concat([pre, hdr, Buffer.from(base.subarray(headerEnd))]));
    };
    const withHeader = mutate => {
        const h = JSON.parse(JSON.stringify(baseHeader));
        mutate(h);
        return withHeaderText(JSON.stringify(h));
    };
    const flip = (data, index) => {
        const copy = data.slice();
        copy[index] ^= 1;
        return copy;
    };
    const b64flip = (str, i = 3) => {
        const bytes = Buffer.from(str, "base64");
        bytes[i] ^= 1;
        return bytes.toString("base64");
    };
    const pw = { type: "password", password: "pw" };
    const neg = (name, data, error, unlocker = pw) =>
        negative.push({
            name,
            container: b64(data),
            unlocker: serialiseUnlocker(unlocker),
            expectedError: error
        });

    neg("wrong password", base, "WRONG_CREDENTIALS", { type: "password", password: "nope" });
    neg("bad magic", flip(base, 0), "INVALID_FORMAT");
    neg("unknown version", flip(base, 4), "INVALID_FORMAT");
    neg(
        "non-canonical header (BOM)",
        withHeaderText("﻿" + JSON.stringify(baseHeader)),
        "INVALID_FORMAT"
    );
    neg(
        "non-canonical header (duplicate key)",
        withHeaderText(JSON.stringify(baseHeader).replace('{"fid"', '{"seq":0,"fid"')),
        "INVALID_FORMAT"
    );
    neg(
        "unknown header key",
        withHeader(h => (h.extra = 1)),
        "INVALID_FORMAT"
    );
    neg(
        "kdf memory above bound",
        withHeader(h => (h.kdf.m = 1048577)),
        "INVALID_FORMAT"
    );
    neg(
        "kdf iterations below bound",
        withHeader(h => (h.kdf.t = 1)),
        "INVALID_FORMAT"
    );
    neg(
        "two password slots",
        withHeader(h => h.slots.push({ ...h.slots[0], type: "password+keyfile" })),
        "INVALID_FORMAT"
    );
    neg(
        "rcpt length mismatch",
        withHeader(h => (h.rcpt.ct = b64(new Uint8Array(32)))),
        "INVALID_FORMAT"
    );
    neg(
        "tampered content nonce",
        withHeader(h => (h.nonce = b64flip(h.nonce))),
        "CORRUPT"
    );
    neg(
        "tampered seq",
        withHeader(h => (h.seq = 5)),
        "CORRUPT"
    );
    neg(
        "tampered rcpt",
        withHeader(h => (h.rcpt.ct = b64flip(h.rcpt.ct, 100))),
        "CORRUPT"
    );
    neg(
        "tampered wrapped DEK",
        withHeader(h => (h.slots[0].wrapped = b64flip(h.slots[0].wrapped))),
        "WRONG_CREDENTIALS"
    );
    neg(
        "relabelled recipient role",
        withHeader(h => (h.slots[1].role = "device")),
        "WRONG_CREDENTIALS",
        {
            type: "xwing-d10",
            secretKey: recoverySecret
        }
    );
    neg("flipped commitment bit", flip(base, headerEnd + 3), "CORRUPT");
    neg("flipped ciphertext bit", flip(base, headerEnd + 33), "CORRUPT");
    neg("flipped tag bit", flip(base, base.length - 1), "CORRUPT");
    neg("truncated", base.slice(0, -1), "CORRUPT");

    process.stdout.write(
        JSON.stringify(
            { format: "iocane/3", formatVersion: 1, specVersion: "0.4", positive, negative },
            null,
            2
        ) + "\n"
    );
})().catch(err => {
    console.error(err);
    process.exit(1);
});
