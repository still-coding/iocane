// Generates frozen iocane/3 interoperability vectors (test/fixtures/v3/vectors.json).
// Vectors are FROZEN once committed: other implementations (mobile, web) must
// open every vector and reproduce the plaintext and DEK. Only append new ones.
// usage: npm run build && node scripts/generate-v3-vectors.js > test/fixtures/v3/vectors.json
const { v3 } = require("../dist/index.node.js");

const b64 = bytes => Buffer.from(bytes).toString("base64");
const TEST_KDF = { m: 19456, t: 2, p: 1 };

(async () => {
    const plaintext = new TextEncoder().encode('{"vault":"test","emoji":"🔐","ru":"пароль"}');
    const vectors = [];
    const add = async (name, slots, unlockers, kdf = TEST_KDF) => {
        const { data, session } = await v3.createContainer(plaintext, { slots, kdf });
        for (const [unlockName, unlocker] of Object.entries(unlockers)) {
            const opened = await v3.openContainer(data, unlocker);
            if (Buffer.compare(Buffer.from(opened.plaintext), Buffer.from(plaintext)) !== 0) {
                throw new Error(`self-check failed: ${name}/${unlockName}`);
            }
        }
        const serialiseUnlocker = u => {
            const out = { type: u.type };
            if (u.password !== undefined) out.password = u.password;
            if (u.keyfile) out.keyfile = b64(u.keyfile);
            if (u.secret) out.secret = b64(u.secret);
            if (u.secretKey) out.secretKey = b64(u.secretKey);
            return out;
        };
        vectors.push({
            name,
            kdf,
            container: b64(data),
            plaintext: b64(plaintext),
            dek: b64(session.dek),
            unlockers: Object.fromEntries(
                Object.entries(unlockers).map(([k, u]) => [k, serialiseUnlocker(u)])
            )
        });
    };

    await add("password", [{ type: "password", password: "correct horse battery staple" }], {
        password: { type: "password", password: "correct horse battery staple" }
    });
    await add("password-nfc", [{ type: "password", password: "café" }], {
        composed: { type: "password", password: "café" },
        decomposed: { type: "password", password: "café" }
    });
    const keyfile = v3.generateKeyfile();
    await add(
        "password+keyfile",
        [{ type: "password+keyfile", password: "pw", keyfile: keyfile.secret }],
        {
            both: { type: "password", password: "pw", keyfile: keyfile.secret }
        }
    );
    const recovery = v3.generateRecoveryKey();
    const phone = v3.generateXWingKeyPair();
    await add(
        "all-slot-types",
        [
            { type: "password", password: "pw" },
            { type: "recovery", secret: recovery.secret },
            { type: "xwing-d10", publicKey: phone.publicKey }
        ],
        {
            password: { type: "password", password: "pw" },
            recovery: { type: "recovery", secret: recovery.secret },
            xwing: { type: "xwing-d10", secretKey: phone.secretKey }
        }
    );
    await add(
        "mobile-profile",
        [{ type: "password", password: "mobile" }],
        { password: { type: "password", password: "mobile" } },
        v3.ARGON2_PROFILES.mobile
    );
    vectors.find(v => v.name === "all-slot-types").recoveryKeyEncoded = recovery.encoded;
    vectors.find(v => v.name === "password+keyfile").keyfileContents = keyfile.contents;
    process.stdout.write(
        JSON.stringify({ format: "iocane/3", formatVersion: 1, vectors }, null, 2) + "\n"
    );
})().catch(err => {
    console.error(err);
    process.exit(1);
});
