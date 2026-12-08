// The browser bundle, as published (iocane 5.7.0 shipped a web build that
// refused password keys in createContainer: these run against web/index.js)
describe("v3 (web bundle)", function () {
    const { v3 } = window.iocane;
    const KDF = { m: 19456, t: 2, p: 1 };
    const plaintext = new Uint8Array([1, 2, 3, 4]);
    this.timeout(30000);

    it("creates and opens a container with a password", async function () {
        const { data } = await v3.createContainer(plaintext, {
            password: { password: "pw" },
            kdf: KDF,
            contentType: "test"
        });
        const opened = await v3.openContainer(data, { type: "password", password: "pw" });
        expect(Array.from(opened.plaintext)).to.deep.equal([1, 2, 3, 4]);
    });

    it("creates and opens containers with a password key", async function () {
        const key = await v3.newPasswordKey("pw", KDF);
        const first = await v3.createContainer(plaintext, {
            password: { key },
            contentType: "test"
        });
        const second = await v3.createContainer(plaintext, {
            password: { key },
            contentType: "other"
        });
        expect(v3.passwordKeyMatches(key, first.data)).to.equal(true);
        expect(v3.passwordKeyMatches(key, second.data)).to.equal(true);
        const viaKey = await v3.openContainer(second.data, { type: "password-key", key });
        expect(Array.from(viaKey.plaintext)).to.deep.equal([1, 2, 3, 4]);
        const derived = await v3.derivePasswordKey(first.data, "pw");
        const viaDerived = await v3.openContainer(first.data, {
            type: "password-key",
            key: derived
        });
        expect(Array.from(viaDerived.plaintext)).to.deep.equal([1, 2, 3, 4]);
        const viaPassword = await v3.openContainer(first.data, {
            type: "password",
            password: "pw"
        });
        expect(Array.from(viaPassword.plaintext)).to.deep.equal([1, 2, 3, 4]);
        key.destroy();
        derived.destroy();
    });

    it("rekeys with a password key", async function () {
        const { session } = await v3.createContainer(plaintext, {
            password: { password: "pw" },
            kdf: KDF,
            contentType: "test"
        });
        const key = await v3.newPasswordKey("new", KDF);
        const rekeyed = await v3.rekey(session, { password: { key } });
        const data = v3.sealWithSession(rekeyed, plaintext);
        const opened = await v3.openContainer(data, { type: "password", password: "new" });
        expect(Array.from(opened.plaintext)).to.deep.equal([1, 2, 3, 4]);
    });
});
