import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes as nobleRandomBytes } from "@noble/hashes/utils.js";
import { EPOCH_ID_LENGTH, KEY_LENGTH, KID_LENGTH, LABEL_PREFIX, RecipientRole } from "./constants";
import { concatBytes, utf8 } from "./encoding";

export function label(name: string): Uint8Array {
    return utf8(`${LABEL_PREFIX}${name}`);
}

export function derive(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array): Uint8Array {
    return hkdf(sha256, ikm, salt, info, KEY_LENGTH);
}

export function deriveContentKeys(dek: Uint8Array, fid: Uint8Array) {
    return {
        kEnc: derive(dek, fid, label("enc")),
        kCommit: derive(dek, fid, label("commit")),
        kRcpt: derive(dek, fid, label("rcpt"))
    };
}

/**
 * Key epoch id: one-way from the DEK, so it identifies the key generation
 * without revealing it. Every rekey makes a new DEK and so a new epoch; anyone
 * replaying an old DEK reproduces that old epoch (spec §4.7).
 */
export function epochIdOf(dek: Uint8Array, fid: Uint8Array): Uint8Array {
    return derive(dek, fid, label("epoch")).slice(0, EPOCH_ID_LENGTH);
}

export function computeCommit(kCommit: Uint8Array, H: Uint8Array): Uint8Array {
    return hmac(sha256, kCommit, H);
}

export function slotAAD(fid: Uint8Array): Uint8Array {
    return concatBytes(label("slot"), fid);
}

export function rcptAAD(fid: Uint8Array): Uint8Array {
    return concatBytes(label("rcpt"), fid);
}

export function kekPassword(argon: Uint8Array, fid: Uint8Array): Uint8Array {
    return derive(argon, fid, label("slot password"));
}

export function kekPasswordKeyfile(
    argon: Uint8Array,
    keyfile: Uint8Array,
    fid: Uint8Array
): Uint8Array {
    return derive(concatBytes(argon, keyfile), fid, label("slot password+keyfile"));
}

export function kekXWing(
    sharedSecret: Uint8Array,
    fid: Uint8Array,
    role: RecipientRole,
    kid: Uint8Array,
    ct: Uint8Array
): Uint8Array {
    return derive(sharedSecret, fid, concatBytes(label(`slot xwing-d10 ${role}`), kid, ct));
}

/** Per-file key id: does not link the same recipient across vaults. */
export function kidOf(fid: Uint8Array, publicKey: Uint8Array): Uint8Array {
    return hmac(sha256, fid, concatBytes(label("kid"), publicKey)).slice(0, KID_LENGTH);
}

// Randomness source - overridable only for deterministic test vectors
let __random: (length: number) => Uint8Array = length => nobleRandomBytes(length);

export function randomBytes(length: number): Uint8Array {
    const out = __random(length);
    if (!(out instanceof Uint8Array) || out.length !== length) {
        throw new Error("Random source returned invalid output");
    }
    return out;
}

/**
 * @internal TESTING ONLY: replace the randomness source to generate
 * deterministic test vectors. Never use in production.
 */
export function __setRandomSourceForTesting(fn: ((length: number) => Uint8Array) | null): void {
    __random = fn ?? (length => nobleRandomBytes(length));
}
