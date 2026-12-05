import { V3Error } from "./errors";

const B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_LOOKUP: Record<string, number> = {};
for (let i = 0; i < B64_CHARS.length; i += 1) B64_LOOKUP[B64_CHARS[i]] = i;

/** RFC 4648 base64 with padding (environment independent). */
export function toBase64(bytes: Uint8Array): string {
    let out = "";
    let i = 0;
    for (; i + 2 < bytes.length; i += 3) {
        const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
        out += B64_CHARS[(n >> 18) & 63] + B64_CHARS[(n >> 12) & 63];
        out += B64_CHARS[(n >> 6) & 63] + B64_CHARS[n & 63];
    }
    const rem = bytes.length - i;
    if (rem === 1) {
        const n = bytes[i] << 16;
        out += B64_CHARS[(n >> 18) & 63] + B64_CHARS[(n >> 12) & 63] + "==";
    } else if (rem === 2) {
        const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
        out += B64_CHARS[(n >> 18) & 63] + B64_CHARS[(n >> 12) & 63];
        out += B64_CHARS[(n >> 6) & 63] + "=";
    }
    return out;
}

/**
 * Strict, canonical base64 decode. Rejects whitespace, URL-safe alphabet,
 * missing/extra padding and non-zero trailing bits. Optionally enforces length.
 */
export function fromBase64(str: unknown, expectedLength?: number): Uint8Array {
    if (typeof str !== "string" || str.length % 4 !== 0) {
        throw new V3Error("INVALID_FORMAT", "Invalid base64 value");
    }
    const padding = str.endsWith("==") ? 2 : str.endsWith("=") ? 1 : 0;
    const outLength = (str.length / 4) * 3 - padding;
    const out = new Uint8Array(outLength);
    let o = 0;
    for (let i = 0; i < str.length; i += 4) {
        const chunk = str.slice(i, i + 4);
        const isLast = i + 4 === str.length;
        const vals: number[] = [];
        for (let j = 0; j < 4; j += 1) {
            const c = chunk[j];
            if (c === "=" && isLast && j >= 4 - padding) {
                vals.push(0);
                continue;
            }
            const v = B64_LOOKUP[c];
            if (v === undefined) throw new V3Error("INVALID_FORMAT", "Invalid base64 value");
            vals.push(v);
        }
        const n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        const bytes = [(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
        const take = isLast ? 3 - padding : 3;
        for (let k = 0; k < take; k += 1) out[o++] = bytes[k];
    }
    if (toBase64(out) !== str) {
        throw new V3Error("INVALID_FORMAT", "Non-canonical base64 value");
    }
    if (expectedLength !== undefined && out.length !== expectedLength) {
        throw new V3Error("INVALID_FORMAT", "Unexpected value length");
    }
    return out;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
    const total = arrays.reduce((sum, a) => sum + a.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) {
        out.set(a, offset);
        offset += a.length;
    }
    return out;
}

export function u32be(n: number): Uint8Array {
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, n, false);
    return out;
}

export function readU32be(bytes: Uint8Array, offset: number): number {
    return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(offset, false);
}

export function utf8(str: string): Uint8Array {
    return new TextEncoder().encode(str);
}

export function fromUtf8(bytes: Uint8Array): string {
    // fatal: reject invalid UTF-8 instead of substituting U+FFFD
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
    return diff === 0;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    return constantTimeEqual(a, b);
}
