// Generates FROZEN iocane/3 format-version-2 (epoch links, spec §4.11) vectors
// -> test/fixtures/v3/vectors-v2.json
//
// Each positive vector is a chain of rekeys run on one deterministic random
// source (the same SHA-256 counter stream as the version-1 vectors), consumed
// in order across create, every rekey (DEK, salt, [password slot nonce],
// per recipient: encapsulation randomness(64) then slot nonce(24), rcpt
// nonce, then 32 bytes of ML-DSA signing entropy for the new link) and the
// final seal (content nonce). A writer that can inject randomness reproduces
// the container byte-for-byte; ML-DSA-65 signing uses the given 32 bytes as
// its hedging randomness (FIPS 204 rnd).
//
// Negative vectors are re-committed with the vector's DEK, so they test the
// link checks themselves rather than the commitment.
//
// usage: npm run build && node scripts/generate-v3-links-vectors.js > test/fixtures/v3/vectors-v2.json
const { sha256 } = require("@noble/hashes/sha2.js");
const { xchacha20poly1305 } = require("@noble/ciphers/chacha.js");
const { ml_kem768_x25519 } = require("@noble/post-quantum/hybrid.js");
const { v3 } = require("../dist/index.node.js");
const keys = require("../dist/v3/keys.js");
const links = require("../dist/v3/links.js");
const { buildH, parseContainer } = require("../dist/v3/header.js");
const { concatBytes } = require("../dist/v3/encoding.js");
const { __exportDEKForTesting } = require("../dist/v3/container.js");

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

function serialiseUnlocker(u) {
    const out = { type: u.type };
    if (u.password !== undefined) out.password = u.password;
    if (u.secretKey) out.secretKey = b64(u.secretKey);
    return out;
}

const fixed = label => sha256(new TextEncoder().encode(`iocane/3 vector secret ${label}`));
const plaintext = new TextEncoder().encode('{"vault":"linked","emoji":"🔗"}');

(async () => {
    const positive = [];

    // steps: array of rekey options; the first one must ask for links
    const add = async (name, createOptions, steps, unlocker) => {
        const seed = `iocane/3 v2 vector ${name}`;
        keys.__setRandomSourceForTesting(seededRandom(seed));
        let { session } = await v3.createContainer(plaintext, createOptions);
        const epochs = [];
        for (const step of steps) {
            const dek = __exportDEKForTesting(session);
            epochs.push({ epochId: session.epochId, linkKeyId: session.linkKeyId, dek: b64(dek) });
            session = await v3.rekey(session, step);
        }
        const data = v3.sealWithSession(session, plaintext);
        keys.__setRandomSourceForTesting(null);
        const dek = __exportDEKForTesting(session);
        epochs.push({ epochId: session.epochId, linkKeyId: session.linkKeyId, dek: b64(dek) });
        const { header } = parseContainer(data);
        const opened = await v3.openContainer(data, unlocker);
        if (Buffer.compare(Buffer.from(opened.plaintext), Buffer.from(plaintext)) !== 0) {
            throw new Error(`self-check failed: ${name}`);
        }
        positive.push({
            name,
            rngSeed: seed,
            create: {
                password: createOptions.password ? createOptions.password.password : null,
                deviceRecipient: (createOptions.recipients || []).length > 0
            },
            kdf: createOptions.kdf,
            rekeys: steps.map(s => ({
                password: s.password ? s.password.password : null,
                writeLinks: !!s.writeLinks
            })),
            container: b64(data),
            plaintext: b64(plaintext),
            dek: b64(dek),
            unlocker: serialiseUnlocker(unlocker),
            epochs: epochs.map(e => ({
                ...e,
                linkPublicKey: b64(links.linkPublicKeyOf(Buffer.from(e.dek, "base64"), header.fid))
            })),
            linkedKeyIds: opened.linkedKeyIds
        });
        return { data, dek, unlocker };
    };

    const deviceSecret = fixed("device");
    const devicePk = ml_kem768_x25519.keygen(deviceSecret).publicKey;
    const device = { type: "xwing-d10", secretKey: deviceSecret };
    const chain = await add(
        "device-chain",
        { recipients: [{ publicKey: devicePk, role: "device" }], kdf: TEST_KDF },
        [{ password: null, writeLinks: true }, { password: null }, { password: null }],
        device
    );
    await add(
        "password-linked",
        { password: { password: "pw" }, kdf: TEST_KDF },
        [{ password: { password: "pw2" }, writeLinks: true }],
        { type: "password", password: "pw2" }
    );

    // ---------------------------------------------------------- negatives
    const negative = [];
    const base = parseContainer(chain.data).header;
    const reforge = (header, version) => {
        const h = { ...header, version, nonce: keys.randomBytes(24) };
        if (version === 1) delete h.links;
        const H = buildH(h);
        const { kEnc, kCommit } = keys.deriveContentKeys(chain.dek, h.fid);
        const ct = xchacha20poly1305(kEnc, h.nonce, H).encrypt(plaintext);
        return concatBytes(H, keys.computeCommit(kCommit, H), ct);
    };
    const flip = (bytes, i) => {
        const out = bytes.slice();
        out[i] ^= 1;
        return out;
    };
    const neg = (name, data, error) =>
        negative.push({
            name,
            container: b64(data),
            unlocker: serialiseUnlocker(chain.unlocker),
            expectedError: error
        });
    const withLinks = fn => reforge({ ...base, links: fn(base.links.map(l => ({ ...l }))) }, 2);
    // Raw header text edits for what buildH refuses to emit
    const withHeaderJSON = (version, mutate) => {
        const ok = reforge(base, 2);
        const len = Buffer.from(ok).readUInt32BE(5);
        const h = JSON.parse(Buffer.from(ok.subarray(9, 9 + len)).toString("utf8"));
        mutate(h);
        const body = Buffer.from(JSON.stringify(h), "utf8");
        const pre = Buffer.from([0x49, 0x4f, 0x43, 0x33, version, 0, 0, 0, 0]);
        pre.writeUInt32BE(body.length, 5);
        return new Uint8Array(Buffer.concat([pre, body, Buffer.from(ok.subarray(9 + len))]));
    };

    keys.__setRandomSourceForTesting(seededRandom("iocane/3 v2 negatives"));
    neg(
        "control: re-committed unchanged",
        withLinks(l => l),
        null
    );
    neg(
        "flipped Ed25519 signature bit",
        withLinks(l => ((l[1].sig = flip(l[1].sig, 5)), l)),
        "CORRUPT"
    );
    neg(
        "flipped ML-DSA-65 signature bit",
        withLinks(l => ((l[0].sig = flip(l[0].sig, 900)), l)),
        "CORRUPT"
    );
    neg(
        "flipped link public key bit",
        withLinks(l => ((l[1].pk = flip(l[1].pk, 40)), l)),
        "CORRUPT"
    );
    neg(
        "reordered links",
        withLinks(l => [l[1], l[0], l[2]]),
        "CORRUPT"
    );
    neg(
        "newest link dropped",
        withLinks(l => l.slice(0, -1)),
        "CORRUPT"
    );
    neg(
        "more than 8 links",
        withHeaderJSON(2, h => (h.links = Array.from({ length: 9 }, () => h.links[0]))),
        "INVALID_FORMAT"
    );
    neg(
        "links in a version-1 header",
        withHeaderJSON(1, () => {}),
        "INVALID_FORMAT"
    );
    neg(
        "version-2 header without links",
        withHeaderJSON(2, h => delete h.links),
        "INVALID_FORMAT"
    );
    neg(
        "link signature of wrong length",
        withHeaderJSON(2, h => (h.links[0].sig = b64(new Uint8Array(64)))),
        "INVALID_FORMAT"
    );
    neg(
        "unknown key in link",
        withHeaderJSON(2, h => (h.links[0].x = 1)),
        "INVALID_FORMAT"
    );
    keys.__setRandomSourceForTesting(null);

    process.stdout.write(
        JSON.stringify(
            { format: "iocane/3", formatVersion: 2, specVersion: "0.6", positive, negative },
            null,
            2
        ) + "\n"
    );
})().catch(err => {
    console.error(err);
    process.exit(1);
});
