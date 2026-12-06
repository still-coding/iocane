import { sha256 } from "@noble/hashes/sha2.js";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { KEY_LENGTH } from "./constants";
import { fromBase64, fromUtf8, toBase64 } from "./encoding";
import { V3Error } from "./errors";
import { randomBytes } from "./keys";

// ---------------------------------------------------------------- keyfiles

const KEYFILE_HEADER = "iocane-keyfile-v1";
const KEYFILE_MAX_LENGTH = 63;

export interface GeneratedKeyfile {
    /** 32-byte keyfile secret (KF) */
    secret: Uint8Array;
    /** File contents to save, e.g. as "vault.bcupkey" */
    contents: string;
}

export function generateKeyfile(): GeneratedKeyfile {
    const secret = randomBytes(KEY_LENGTH);
    return { secret, contents: `${KEYFILE_HEADER}\n${toBase64(secret)}\n` };
}

/** Strictly parse a generated keyfile; arbitrary files are rejected. */
export function parseKeyfile(contents: string | Uint8Array): Uint8Array {
    // "iocane-keyfile-v1\n" (18) + 44 base64 chars + optional "\n": bound before decoding
    if (contents == null || contents.length > KEYFILE_MAX_LENGTH) {
        throw new V3Error("INVALID_ARGUMENT", "Not an iocane keyfile");
    }
    let text: string;
    try {
        text = typeof contents === "string" ? contents : fromUtf8(contents);
    } catch (err) {
        throw new V3Error("INVALID_ARGUMENT", "Not an iocane keyfile");
    }
    const match = /^iocane-keyfile-v1\n([A-Za-z0-9+/]{43}=)\n?$/.exec(text);
    if (!match) throw new V3Error("INVALID_ARGUMENT", "Not an iocane keyfile");
    try {
        return fromBase64(match[1], KEY_LENGTH);
    } catch (err) {
        throw new V3Error("INVALID_ARGUMENT", "Not an iocane keyfile");
    }
}

// ----------------------------------------------------------- recovery keys
// Crockford base32: 32 bytes -> 52 chars (+4 zero bits), plus 2 checksum
// chars (first 10 bits of SHA-256(secret)), grouped by 4 with dashes.

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const RECOVERY_BODY_CHARS = 52;
const RECOVERY_TOTAL_CHARS = 54;

function bitsToChars(bits: number[]): string {
    let out = "";
    for (let i = 0; i < bits.length; i += 5) {
        let v = 0;
        for (let j = 0; j < 5; j += 1) v = (v << 1) | (bits[i + j] ?? 0);
        out += CROCKFORD[v];
    }
    return out;
}

function bytesToBits(bytes: Uint8Array): number[] {
    const bits: number[] = [];
    for (const byte of bytes) for (let i = 7; i >= 0; i -= 1) bits.push((byte >> i) & 1);
    return bits;
}

function checksumChars(secret: Uint8Array): string {
    return bitsToChars(bytesToBits(sha256(secret)).slice(0, 10));
}

export interface GeneratedRecoveryKey {
    /** 32-byte recovery secret (R) = X-Wing secret seed; never stored in the vault */
    secret: Uint8Array;
    /** Human-readable form to show the user once */
    encoded: string;
    /** X-Wing public key for the vault's recovery slot (role "recovery") */
    publicKey: Uint8Array;
}

export function encodeRecoveryKey(secret: Uint8Array): string {
    if (!(secret instanceof Uint8Array) || secret.length !== KEY_LENGTH) {
        throw new V3Error("INVALID_ARGUMENT", "Recovery secret must be 32 bytes");
    }
    const bits = bytesToBits(secret);
    while (bits.length < RECOVERY_BODY_CHARS * 5) bits.push(0);
    const all = bitsToChars(bits) + checksumChars(secret);
    return all.match(/.{1,4}/g).join("-");
}

export function generateRecoveryKey(): GeneratedRecoveryKey {
    const secret = randomBytes(KEY_LENGTH);
    return {
        secret,
        encoded: encodeRecoveryKey(secret),
        publicKey: ml_kem768_x25519.keygen(secret).publicKey
    };
}

export function decodeRecoveryKey(encoded: string): Uint8Array {
    const cleaned = String(encoded)
        .toUpperCase()
        .replace(/[\s-]/g, "")
        .replace(/O/g, "0")
        .replace(/[IL]/g, "1");
    if (cleaned.length !== RECOVERY_TOTAL_CHARS) {
        throw new V3Error("INVALID_ARGUMENT", "Invalid recovery key");
    }
    const bits: number[] = [];
    for (const c of cleaned.slice(0, RECOVERY_BODY_CHARS)) {
        const v = CROCKFORD.indexOf(c);
        if (v < 0) throw new V3Error("INVALID_ARGUMENT", "Invalid recovery key");
        for (let i = 4; i >= 0; i -= 1) bits.push((v >> i) & 1);
    }
    if (bits.slice(KEY_LENGTH * 8).some(b => b !== 0)) {
        throw new V3Error("INVALID_ARGUMENT", "Invalid recovery key");
    }
    const secret = new Uint8Array(KEY_LENGTH);
    for (let i = 0; i < KEY_LENGTH; i += 1) {
        let byte = 0;
        for (let j = 0; j < 8; j += 1) byte = (byte << 1) | bits[i * 8 + j];
        secret[i] = byte;
    }
    if (checksumChars(secret) !== cleaned.slice(RECOVERY_BODY_CHARS)) {
        throw new V3Error("INVALID_ARGUMENT", "Recovery key checksum mismatch");
    }
    return secret;
}

// ------------------------------------------------------- X-Wing key pairs

export interface XWingKeyPair {
    /** 1216 bytes - safe to share / store in the vault's slot list */
    publicKey: Uint8Array;
    /** 32-byte seed - keep secret on the device */
    secretKey: Uint8Array;
}

export function generateXWingKeyPair(): XWingKeyPair {
    const { publicKey, secretKey } = ml_kem768_x25519.keygen(randomBytes(KEY_LENGTH));
    return { publicKey, secretKey };
}

export function xwingPublicKeyFromSecret(secretKey: Uint8Array): Uint8Array {
    if (!(secretKey instanceof Uint8Array) || secretKey.length !== KEY_LENGTH) {
        throw new V3Error("INVALID_ARGUMENT", "X-Wing secret key must be 32 bytes");
    }
    return ml_kem768_x25519.keygen(secretKey).publicKey;
}
