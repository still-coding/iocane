const fs = require("fs");
const path = require("path");
const { createAdapter } = require("../../dist/index.node.js");

// Frozen payloads produced by historical iocane releases (see
// scripts/generate-legacy-fixture.js). Everything here must keep decrypting
// forever: Buttercup vaults written years ago depend on it.
const FIXTURE_DIR = path.resolve(__dirname, "../fixtures/legacy");
const fixtures = fs
    .readdirSync(FIXTURE_DIR)
    .filter(file => file.endsWith(".json"))
    .flatMap(file => JSON.parse(fs.readFileSync(path.join(FIXTURE_DIR, file), "utf8")));

function tamperChar(str, index) {
    // "0"/"1" are valid in both hex and base64 and always change the value
    const replacement = str[index] === "0" ? "1" : "0";
    return str.slice(0, index) + replacement + str.slice(index + 1);
}

describe("legacy fixtures", function () {
    it("loads fixtures for every historical version", function () {
        const versions = new Set(fixtures.map(f => f.version));
        expect([...versions].sort()).to.deep.equal(["1.0.2", "2.0.0", "3.0.0", "4.2.1", "5.2.0"]);
    });

    fixtures
        .filter(f => f.kind === "text")
        .forEach(fixture => {
            const label = `v${fixture.version} ${fixture.algorithm} text "${fixture.name}"`;

            it(`decrypts ${label}`, async function () {
                const decrypted = await createAdapter().decrypt(
                    fixture.encrypted,
                    fixture.password
                );
                expect(decrypted).to.equal(fixture.plaintext);
            });

            it(`rejects wrong password for ${label}`, async function () {
                let error = null;
                try {
                    await createAdapter().decrypt(fixture.encrypted, fixture.password + "x");
                } catch (err) {
                    error = err;
                }
                expect(error).to.be.an("error");
            });

            it(`rejects tampered fields for ${label}`, async function () {
                // payload$iv$salt$auth$rounds$method - tamper content, iv, salt, auth
                const parts = fixture.encrypted.split("$");
                for (let field = 0; field < 4; field += 1) {
                    const tampered = [...parts];
                    tampered[field] = tamperChar(
                        tampered[field],
                        Math.floor(tampered[field].length / 2)
                    );
                    let error = null;
                    try {
                        await createAdapter().decrypt(tampered.join("$"), fixture.password);
                    } catch (err) {
                        error = err;
                    }
                    expect(error, `field ${field} tamper must fail`).to.be.an("error");
                }
            });
        });

    fixtures
        .filter(f => f.kind === "binary")
        .forEach(fixture => {
            const label = `v${fixture.version} ${fixture.algorithm} binary "${fixture.name}"`;

            it(`decrypts ${label}`, async function () {
                const decrypted = await createAdapter().decrypt(
                    Buffer.from(fixture.encryptedBase64, "base64"),
                    fixture.password
                );
                expect(
                    Buffer.compare(decrypted, Buffer.from(fixture.plaintextBase64, "base64"))
                ).to.equal(0);
            });
        });

    describe("GCM tag strictness", function () {
        const gcm = fixtures.filter(f => f.kind === "text" && f.algorithm === "gcm");

        it("rejects truncated tags", async function () {
            for (const fixture of gcm) {
                const parts = fixture.encrypted.split("$");
                for (const bytes of [15, 12, 8, 4]) {
                    const truncated = [...parts];
                    truncated[3] = parts[3].slice(0, bytes * 2);
                    let error = null;
                    try {
                        await createAdapter().decrypt(truncated.join("$"), fixture.password);
                    } catch (err) {
                        error = err;
                    }
                    expect(error, `v${fixture.version} ${bytes}-byte tag`).to.be.an("error");
                }
            }
        });

        it("rejects tags with non-hex characters", async function () {
            const fixture = gcm[0];
            const parts = fixture.encrypted.split("$");
            parts[3] = parts[3].slice(0, 16) + "zz" + parts[3].slice(18);
            let error = null;
            try {
                await createAdapter().decrypt(parts.join("$"), fixture.password);
            } catch (err) {
                error = err;
            }
            expect(error).to.be.an("error");
        });
    });
});
