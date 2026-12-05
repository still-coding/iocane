// Provenance for test/fixtures/legacy/*.json. Run against an installed historical
// release, e.g.: mkdir v4.2.1 && (cd v4.2.1 && npm i --no-save iocane@4.2.1)
//   node scripts/generate-legacy-fixture.js $PWD/v4.2.1 > test/fixtures/legacy/iocane-4.2.1.json
// Fixtures are frozen: never regenerate existing files, only add new ones.
// Generates frozen iocane fixtures using a specific historical version.
// usage: node gen.js <versionDir>
const path = require("path");
const dir = process.argv[2];
const version = path.basename(dir).slice(1);
const iocane = require(path.join(dir, "node_modules/iocane"));
const TEXTS = {
    simple: "Hello, Buttercup!",
    unicode: "Пароль: ключ 🔐 — ë\n\ttabs & newlines\n",
    empty_ish: " ",
    long: "x".repeat(10000) + "END"
};
const PASSWORDS = ["password", "correct horse battery staple", "pässwörd-ユニコード"];
const ROUNDS = 1000;
function session() {
    if (iocane.createAdapter) return iocane.createAdapter();
    return iocane.createSession();
}
function withAlgo(s, algo) {
    if (s.setAlgorithm) return s.setAlgorithm(algo);
    return s.use(algo);
}
(async () => {
    const out = [];
    for (const algo of ["cbc", "gcm"]) {
        for (const [name, text] of Object.entries(TEXTS)) {
            const password = PASSWORDS[out.length % PASSWORDS.length];
            const s = withAlgo(session(), algo).setDerivationRounds(ROUNDS);
            const encrypted = await s.encrypt(text, password);
            // sanity: same version can decrypt
            const dec = await session().decrypt(encrypted, password);
            if (dec !== text) throw new Error(`self-check failed ${version} ${algo} ${name}`);
            out.push({
                version,
                kind: "text",
                algorithm: algo,
                name,
                password,
                plaintext: text,
                encrypted
            });
        }
        if (iocane.createAdapter) {
            const data = Buffer.from(Array.from({ length: 4096 }, (_, i) => (i * 31 + 7) & 0xff));
            const password = "binary-password";
            const s = withAlgo(session(), algo).setDerivationRounds(ROUNDS);
            const encrypted = await s.encrypt(data, password);
            out.push({
                version,
                kind: "binary",
                algorithm: algo,
                name: "bytes4k",
                password,
                plaintextBase64: data.toString("base64"),
                encryptedBase64: encrypted.toString("base64")
            });
        }
    }
    process.stdout.write(JSON.stringify(out));
})().catch(e => {
    console.error(e);
    process.exit(1);
});
