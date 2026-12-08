const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { PassThrough } = require("stream");
const streamToArray = require("stream-to-array");
const randomBytesReadableStream = require("random-bytes-readable-stream");
const endOfStream = require("end-of-stream-promise");
const hashThrough = require("hash-through");
const devNull = require("dev-null");
const { EncryptionAlgorithm, createAdapter } = require("../../dist/index.node.js");

const TEST_FILE = path.resolve(__dirname, "../../test.dat");
const TEST_FILE_SIZE = 256 * 1024 * 1024; // 256MB

function createHash() {
    return crypto.createHash("sha1");
}

describe("index", function () {
    describe("createAdapter", function () {
        describe("returned adapter", function () {
            beforeEach(function () {
                this.adapter = createAdapter();
                this.adapter.derivationRounds = 1000;
            });

            describe("using streams", function () {
                [EncryptionAlgorithm.CBC, EncryptionAlgorithm.GCM].forEach(encAlgo => {
                    describe(`using ${encAlgo.toUpperCase()}`, function () {
                        beforeEach(function () {
                            this.adapter.setAlgorithm(encAlgo);
                        });

                        it("can encrypt with streams and decrypt as a buffer", async function () {
                            const referenceBuffer = Buffer.from("This is söme text! 北方话");
                            const input = new PassThrough();
                            input.write(referenceBuffer);
                            input.end();
                            const arrays = await streamToArray(
                                input.pipe(this.adapter.createEncryptStream("test"))
                            );
                            const encrypted = Buffer.concat(arrays);
                            const decrypted = await this.adapter.decrypt(encrypted, "test");
                            expect(decrypted).to.satisfy(data => data.equals(referenceBuffer));
                        });

                        it("can encrypt as a buffer and decrypt with streams", async function () {
                            const referenceBuffer = Buffer.from("This is söme text! 北方话");
                            const encrypted = await this.adapter.encrypt(referenceBuffer, "test");
                            const output = new PassThrough();
                            const finalStream = output.pipe(
                                this.adapter.createDecryptStream("test")
                            );
                            output.write(encrypted);
                            output.end();
                            const arrays = await streamToArray(finalStream);
                            const decrypted = Buffer.concat(arrays);
                            expect(decrypted).to.satisfy(data => data.equals(referenceBuffer));
                        });

                        it("emits an error, not data, for a wrong password", async function () {
                            const encrypted = await this.adapter.encrypt(
                                Buffer.from("secret text"),
                                "test"
                            );
                            const output = new PassThrough();
                            const finalStream = output.pipe(
                                this.adapter.createDecryptStream("wrong")
                            );
                            output.end(encrypted);
                            const err = await streamToArray(finalStream).then(
                                arrays => Buffer.concat(arrays),
                                e => e
                            );
                            expect(err).to.be.an("error");
                        });

                        it("emits an error for a truncated file", async function () {
                            const encrypted = await this.adapter.encrypt(
                                Buffer.from("secret text that is long enough"),
                                "test"
                            );
                            const output = new PassThrough();
                            const finalStream = output.pipe(
                                this.adapter.createDecryptStream("test")
                            );
                            output.end(encrypted.slice(0, encrypted.length - 20));
                            const err = await streamToArray(finalStream).then(
                                arrays => Buffer.concat(arrays),
                                e => e
                            );
                            expect(err).to.be.an("error");
                        });

                        async function decryptStreamError(adapter, data, password) {
                            const output = new PassThrough();
                            const finalStream = output.pipe(adapter.createDecryptStream(password));
                            output.end(data);
                            return streamToArray(finalStream).then(
                                arrays => Buffer.concat(arrays),
                                e => e
                            );
                        }

                        function headerAt(encrypted) {
                            // The header is JSON right after a 4-byte big-endian size
                            const start = encrypted.indexOf(Buffer.from('{"'));
                            const size = encrypted.readUInt32BE(start - 4);
                            return {
                                start,
                                size,
                                json: JSON.parse(encrypted.slice(start, start + size))
                            };
                        }

                        function withHeader(encrypted, change) {
                            const { start, size, json } = headerAt(encrypted);
                            const header = Buffer.from(JSON.stringify(change(json)));
                            const sizeBuff = Buffer.alloc(4);
                            sizeBuff.writeUInt32BE(header.length, 0);
                            return Buffer.concat([
                                encrypted.slice(0, start - 4),
                                sizeBuff,
                                header,
                                encrypted.slice(start + size)
                            ]);
                        }

                        it("refuses a header size above 64 KiB without buffering it", async function () {
                            const encrypted = await this.adapter.encrypt(Buffer.from("x"), "test");
                            const { start } = headerAt(encrypted);
                            const damaged = Buffer.from(encrypted);
                            damaged.writeUInt32BE(0xfffffff0, start - 4);
                            const err = await decryptStreamError(this.adapter, damaged, "test");
                            expect(err).to.be.an("error");
                            expect(err.message).to.match(/Header too large/);
                        });

                        it("refuses a round count above the limit", async function () {
                            const encrypted = await this.adapter.encrypt(Buffer.from("x"), "test");
                            const damaged = withHeader(encrypted, h => ({ ...h, rounds: 4e9 }));
                            const err = await decryptStreamError(this.adapter, damaged, "test");
                            expect(err).to.be.an("error");
                            expect(err.message).to.match(/Invalid PBKDF2 round count/);
                        });

                        it("does not change the adapter's settings for later encryptions", async function () {
                            const adapter = createAdapter()
                                .setAlgorithm(encAlgo)
                                .setDerivationRounds(1000);
                            const other = encAlgo === "gcm" ? "cbc" : "gcm";
                            const encrypted = await createAdapter()
                                .setAlgorithm(other)
                                .setDerivationRounds(1234)
                                .encrypt(Buffer.from("from another adapter"), "test");
                            const ok = await decryptStreamError(adapter, encrypted, "test");
                            expect(ok.toString()).to.equal("from another adapter");
                            expect(adapter.algorithm).to.equal(encAlgo);
                            expect(adapter.derivationRounds).to.equal(1000);
                        });

                        it("can encrypt and decrypt large streams", async function () {
                            // Write to disk
                            const writeHash = hashThrough(createHash);
                            const writePipe = randomBytesReadableStream({ size: TEST_FILE_SIZE })
                                .pipe(writeHash)
                                .pipe(this.adapter.createEncryptStream("passw0rd"))
                                .pipe(fs.createWriteStream(TEST_FILE));
                            await endOfStream(writePipe);
                            const writtenHash = writeHash.digest("hex");
                            // Read and decrypt
                            const readHash = hashThrough(createHash);
                            const readPipe = fs
                                .createReadStream(TEST_FILE)
                                .pipe(this.adapter.createDecryptStream("passw0rd"))
                                .pipe(readHash)
                                .pipe(devNull());
                            readPipe.on("error", console.error);
                            await endOfStream(readPipe);
                            const retrievedHash = readHash.digest("hex");
                            // Check hashes
                            expect(retrievedHash).to.equal(writtenHash);
                        });
                    });
                });
            });
        });
    });
});
