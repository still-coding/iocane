import crypto, { CipherGCM, CipherGCMTypes, DecipherGCM, Hmac } from "crypto";
import { Duplex, PassThrough, Readable, Transform, Writable } from "stream";
import EventEmitter from "events";
import { generateIV, generateSalt } from "./encryption";
import { itemsToBuffer, prepareFooter, prepareHeader } from "./dataPacking";
import { getBinaryContentBorder, getBinarySignature } from "../shared/signature";
import { constantTimeCompare } from "../shared/timing";
import { assertDerivationRounds } from "../shared/rounds";
import { GCM_TAG_LENGTH_BYTES, parseGCMTag } from "../shared/gcm";
import {
    NODE_ENC_ALGORITHM_CBC,
    NODE_ENC_ALGORITHM_GCM,
    NODE_HMAC_ALGORITHM,
    SALT_LENGTH,
    SIZE_ENCODING_BYTES
} from "../symbols";
import {
    DerivedKeyInfo,
    EncryptedPayloadFooter,
    EncryptedPayloadHeader,
    EncryptionAlgorithm,
    IocaneAdapter
} from "../types";

interface PreparedEncryptionComponents {
    iv: Buffer;
    keyDerivationInfo: DerivedKeyInfo;
}

const CONTENT_READAHEAD = 256 * 1024;
const CONTENT_READ = CONTENT_READAHEAD - getBinaryContentBorder().length * 2;
// iocane writes a header and footer of well under 1 KiB (method, iv, salt,
// rounds / auth). A larger size field means a damaged or hostile file: refuse it
// instead of buffering up to 4 GiB.
const MAX_META_SIZE = 64 * 1024;

function assertMetaSize(size: number, what: string): void {
    if (size > MAX_META_SIZE) {
        throw new Error(`Failed unpacking data: ${what} too large (${size} bytes)`);
    }
}

class Streamer extends EventEmitter {
    protected _buffer: Buffer = null;
    protected _bytesRead: number = 0;
    protected _finished: boolean = false;
    protected _stream: Readable;
    protected _target: number = -1;

    get bytesRead(): number {
        return this._bytesRead;
    }

    get finished(): boolean {
        return this._finished;
    }

    constructor(stream: Readable) {
        super();
        this._stream = stream;
    }

    async peek(bytes: number): Promise<Buffer> {
        return this._read(bytes, false);
    }

    async read(bytes: number): Promise<Buffer> {
        return this._read(bytes, true);
    }

    protected _init() {
        if (this._target !== -1) return;
        this._target = 0;
        // One chunk at a time, pausing until a reader asks for more ("wait")
        (async () => {
            try {
                for await (const data of this._stream as unknown as AsyncIterable<
                    Buffer | string
                >) {
                    const chunk = Buffer.isBuffer(data) ? data : Buffer.from(data);
                    this._buffer = this._buffer ? Buffer.concat([this._buffer, chunk]) : chunk;
                    if (this._target > 0) {
                        if (this._buffer.length >= this._target) {
                            this.emit("target");
                        } else {
                            continue;
                        }
                    }
                    await new Promise<void>(resolve => this.once("wait", () => resolve()));
                }
            } catch (err) {
                this.emit("error", err);
            }
            this._finished = true;
            this.emit("finished");
        })();
    }

    protected async _read(
        bytes: number,
        remove: boolean,
        skipTargetCheck: boolean = false
    ): Promise<Buffer> {
        this._init();
        if (!bytes || bytes <= 0) {
            throw new Error(`Invalid number of bytes: ${bytes}`);
        }
        if (!skipTargetCheck && this._target > 0) {
            throw new Error("Existing stream peek/read operation already in progress");
        }
        this._target = bytes;
        if ((!this._buffer || this._buffer.length < this._target) && this._finished) {
            // The input already ended: "finished" won't fire again, so waiting
            // would hang forever on a truncated file. Return what is left.
            this._target = 0;
            if (!this._buffer || this._buffer.length === 0) {
                throw new Error("Unexpected end of encrypted stream");
            }
            return this._read(this._buffer.length, remove, true);
        }
        if (!this._buffer || this._buffer.length < this._target) {
            return new Promise<Buffer>((resolve, reject) => {
                const finishedCB = () => {
                    this.removeListener("target", finishedCB);
                    this._read(this._buffer.length, remove, true).then(resolve, reject);
                };
                const targetReachedCB = () => {
                    this.removeListener("finished", finishedCB);
                    this._read(bytes, remove, true).then(resolve, reject);
                };
                this.once("finished", finishedCB);
                this.once("target", targetReachedCB);
                this.emit("wait");
            });
        }
        const readBytes = Math.min(this._target, this._buffer.length);
        const outBuff = Buffer.alloc(readBytes);
        this._buffer.copy(outBuff, 0, 0, readBytes);
        if (remove) {
            this._buffer = this._buffer.slice(readBytes);
        }
        this._target = 0;
        this._bytesRead += outBuff.length;
        return outBuff;
    }
}

export function createDecryptStream(adapter: IocaneAdapter, password: string): Readable {
    // Setup exposed streams
    const inStream = new PassThrough();
    const outStream = new PassThrough();
    // Node 16.8+; the installed @types/node predates this overload
    const output: Duplex = (Duplex.from as any)({ writable: inStream, readable: outStream });
    // Reader
    const processor = new Streamer(inStream);
    (async function () {
        let header: EncryptedPayloadHeader = null,
            footer: EncryptedPayloadFooter = null;
        const contentBorderReference = Buffer.from(getBinaryContentBorder());
        // Get signature
        {
            const expectedSignature = Buffer.from(getBinarySignature());
            const sigLen = expectedSignature.length;
            const buff = await processor.read(sigLen);
            if (!buff.equals(expectedSignature)) {
                throw new Error("Failed unpacking data: Signature mismatch");
            }
        }
        // Get header
        {
            const sizeBuff = await processor.read(SIZE_ENCODING_BYTES);
            const headerSize = sizeBuff.readUInt32BE(0);
            assertMetaSize(headerSize, "Header");
            const headerBuff = await processor.read(headerSize);
            header = JSON.parse(headerBuff.toString("utf8"));
        }
        // Setup decrypt tool
        assertDerivationRounds(header.rounds);
        let cipher: string;
        switch (header.method) {
            case EncryptionAlgorithm.CBC:
                cipher = NODE_ENC_ALGORITHM_CBC;
                break;
            case EncryptionAlgorithm.GCM:
                cipher = NODE_ENC_ALGORITHM_GCM;
                break;
            default:
                throw new Error(`Invalid algo: ${header.method}`);
        }
        // deriveKey (possibly replaced by the host app) reads the round count and
        // algorithm from the adapter: set the file's values only for this call,
        // as the buffer decrypt does, so a file cannot change later encryptions
        const previous = {
            algorithm: adapter.algorithm,
            derivationRounds: adapter.derivationRounds
        };
        adapter.algorithm = header.method;
        adapter.derivationRounds = header.rounds;
        let derivation: Promise<DerivedKeyInfo>;
        try {
            derivation = adapter.deriveKey(password, header.salt);
        } finally {
            adapter.algorithm = previous.algorithm;
            adapter.derivationRounds = previous.derivationRounds;
        }
        const keyDerivationInfo = await derivation;
        const iv = Buffer.from(header.iv, "hex");
        const decrypt =
            header.method === EncryptionAlgorithm.GCM
                ? crypto.createDecipheriv(
                      NODE_ENC_ALGORITHM_GCM as CipherGCMTypes,
                      keyDerivationInfo.key as Buffer,
                      iv,
                      {
                          authTagLength: GCM_TAG_LENGTH_BYTES
                      }
                  )
                : crypto.createDecipheriv(cipher, keyDerivationInfo.key as Buffer, iv);
        let hmacTool: Hmac = null;
        if (header.method === EncryptionAlgorithm.CBC) {
            hmacTool = crypto.createHmac(NODE_HMAC_ALGORITHM, keyDerivationInfo.hmac as Buffer);
        } else if (header.method === EncryptionAlgorithm.GCM) {
            (<DecipherGCM>decrypt).setAAD(
                Buffer.from(`${header.iv}${keyDerivationInfo.salt}`, "utf8")
            );
        }
        // Parse content border
        {
            const sizeBuff = await processor.read(SIZE_ENCODING_BYTES);
            const borderSize = sizeBuff.readUInt32BE(0);
            if (borderSize !== contentBorderReference.length) {
                throw new Error("Failed unpacking data: Content border invalid");
            }
            const borderBuff = await processor.read(borderSize);
            if (!borderBuff.equals(contentBorderReference)) {
                throw new Error("Failed unpacking data: Content border invalid");
            }
        }
        // Process content, looking for the final content border
        let finalSegment: Buffer = null;
        do {
            // Peek
            const peekBuffer = await processor.peek(CONTENT_READAHEAD);
            const contentBorderIndex = peekBuffer.indexOf(contentBorderReference);
            if (contentBorderIndex >= 0) {
                // End in sight: Process until the content border
                const finalContent = await processor.read(contentBorderIndex);
                // Write to decrypt stream
                if (hmacTool) {
                    hmacTool.update(finalContent);
                }
                outStream.write(decrypt.update(finalContent));
                // Pass border
                await processor.read(contentBorderReference.length);
                // Fetch the end segment
                const finalSegSizeBuff = await processor.read(SIZE_ENCODING_BYTES);
                const finalSegSize = finalSegSizeBuff.readUInt32BE(0);
                assertMetaSize(finalSegSize, "Footer");
                finalSegment = await processor.read(finalSegSize);
                if (!processor.finished) {
                    throw new Error("Expected end of stream");
                }
                break;
            } else {
                // No border in sight: Read more and repeat
                const intermediateBuffer = await processor.read(CONTENT_READ);
                if (hmacTool) {
                    hmacTool.update(intermediateBuffer);
                }
                outStream.write(decrypt.update(intermediateBuffer));
                // continue
            }
        } while (true);
        // Parse footer
        footer = JSON.parse(finalSegment.toString("utf8"));
        // Set auth tag
        if (header.method === EncryptionAlgorithm.CBC) {
            hmacTool.update(header.iv);
            hmacTool.update(header.salt);
            // Check hmac for tampering
            const newHmacHex = hmacTool.digest("hex");
            if (constantTimeCompare(footer.auth, newHmacHex) !== true) {
                throw new Error("Authentication failed while decrypting content");
            }
        } else if (header.method === EncryptionAlgorithm.GCM) {
            (<DecipherGCM>decrypt).setAuthTag(parseGCMTag(footer.auth));
        }
        // Finalise decryption
        inStream.destroy();
        outStream.end(decrypt.final());
    })().catch(err => {
        // One "error" event, also when the input is still being written
        // (destroy() without the error made Duplex.from add an AbortError)
        output.destroy(err);
    });
    return output;
}

export function createEncryptStream(adapter: IocaneAdapter, password: string): Writable {
    // Setup exposed streams
    const inStream = new PassThrough();
    const outStream = new PassThrough();
    // Node 16.8+; the installed @types/node predates this overload
    const output: Duplex = (Duplex.from as any)({ writable: inStream, readable: outStream });
    // Internal streams
    prepareComponents(adapter, password)
        .then(({ iv, keyDerivationInfo }) => {
            const ivHex = iv.toString("hex");
            const header = prepareHeader({
                iv: ivHex,
                salt: keyDerivationInfo.salt,
                rounds: keyDerivationInfo.rounds,
                method: adapter.algorithm
            });
            // Write header (no compression etc.)
            outStream.write(header);
            // Write content border
            outStream.write(itemsToBuffer([Buffer.from(getBinaryContentBorder())]));
            // Setup crypto streams
            let hmac: Hmac, final: Writable, authTag: Buffer;
            if (adapter.algorithm === EncryptionAlgorithm.CBC) {
                const encrypt = crypto.createCipheriv(
                    NODE_ENC_ALGORITHM_CBC,
                    keyDerivationInfo.key as Buffer,
                    iv
                );
                hmac = crypto.createHmac(NODE_HMAC_ALGORITHM, keyDerivationInfo.hmac as Buffer);
                final = inStream
                    .pipe(
                        new Transform({
                            flush(callback) {
                                this.push(encrypt.final());
                                callback();
                            },
                            transform(chunk, encoding, callback) {
                                callback(null, encrypt.update(chunk));
                            }
                        })
                    )
                    .pipe(
                        new Transform({
                            flush(callback) {
                                this.push(Buffer.from(getBinaryContentBorder()));
                                callback();
                            },
                            transform(chunk, encoding, callback) {
                                hmac.update(chunk);
                                callback(null, chunk);
                            }
                        })
                    );
            } else if (adapter.algorithm === EncryptionAlgorithm.GCM) {
                const encrypt = crypto.createCipheriv(
                    NODE_ENC_ALGORITHM_GCM,
                    keyDerivationInfo.key as Buffer,
                    iv
                );
                (<CipherGCM>encrypt).setAAD(
                    Buffer.from(`${ivHex}${keyDerivationInfo.salt}`, "utf8")
                );
                final = inStream.pipe(
                    new Transform({
                        flush(callback) {
                            this.push(encrypt.final());
                            this.push(Buffer.from(getBinaryContentBorder()));
                            authTag = encrypt.getAuthTag();
                            callback();
                        },
                        transform(chunk, encoding, callback) {
                            callback(null, encrypt.update(chunk));
                        }
                    })
                );
            } else {
                throw new Error(`Invalid encryption algorithm: ${adapter.algorithm}`);
            }
            // Handle transform (footer write)
            const footerTransform = new Transform({
                flush(callback) {
                    if (hmac) {
                        hmac.update(ivHex);
                        hmac.update(keyDerivationInfo.salt);
                        this.push(
                            prepareFooter({
                                auth: hmac.digest("hex")
                            })
                        );
                    } else if (authTag) {
                        this.push(
                            prepareFooter({
                                auth: authTag.toString("hex")
                            })
                        );
                    }
                    callback();
                },
                transform(chunk, encoding, callback) {
                    callback(null, chunk);
                }
            });
            final.pipe(footerTransform).pipe(outStream);
        })
        .catch(err => {
            output.emit("error", err);
            output.destroy();
        });
    return output;
}

async function prepareComponents(
    adapter: IocaneAdapter,
    password: string
): Promise<PreparedEncryptionComponents> {
    const salt = await generateSalt(SALT_LENGTH);
    const [keyDerivationInfo, iv] = await Promise.all([
        adapter.deriveKey(password, salt),
        generateIV()
    ]);
    return {
        iv,
        keyDerivationInfo
    };
}
