import { ARGON2_PROFILES, KdfParams, SALT_LENGTH } from "./constants";
import { constantTimeEqual, utf8 } from "./encoding";
import { V3Error } from "./errors";
import { Header, parseContainer, validateKdfParams } from "./header";
import { deriveArgon2id } from "./kdf";
import { randomBytes } from "./keys";

// Spec §4.12: one Argon2id result may unlock several containers that share
// the same salt and parameters. Each container derives its own key-encryption
// key with HKDF over its file id, so the containers stay independent.

interface PasswordKeyState {
    argon: Uint8Array;
    kdf: KdfParams & { salt: Uint8Array };
}

const LIVE_KEYS = new WeakMap<PasswordKey, PasswordKeyState>();
const KEY_TOKEN = Symbol("PasswordKey");

/**
 * Opaque result of running Argon2id over a password with one salt and one set
 * of parameters. It unlocks (and seals) every container whose header uses
 * exactly that salt and those parameters, without running Argon2 again. Key
 * material is not reachable from the object. Keep it in memory only and call
 * destroy() when done.
 */
export class PasswordKey {
    constructor(token: symbol) {
        if (token !== KEY_TOKEN)
            argError("Password keys are created by derivePasswordKey/newPasswordKey");
        Object.freeze(this);
    }

    get kdf(): KdfParams {
        const { m, t, p } = passwordKeyState(this).kdf;
        return { m, t, p };
    }

    get isValid(): boolean {
        return LIVE_KEYS.has(this);
    }

    /** Wipe the key: it can no longer be used */
    destroy(): void {
        const state = LIVE_KEYS.get(this);
        if (state) {
            state.argon.fill(0);
            LIVE_KEYS.delete(this);
        }
    }

    toJSON(): string {
        return "[PasswordKey]";
    }
}

function argError(message: string): never {
    throw new V3Error("INVALID_ARGUMENT", message);
}

function hasLoneSurrogate(str: string): boolean {
    for (let i = 0; i < str.length; i += 1) {
        const c = str.charCodeAt(i);
        if (c >= 0xd800 && c <= 0xdbff) {
            const next = str.charCodeAt(i + 1);
            if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
            i += 1;
        } else if (c >= 0xdc00 && c <= 0xdfff) {
            return true;
        }
    }
    return false;
}

/** NFC-normalise and UTF-8 encode; rejects empty and ill-formed (lone surrogate) strings. */
export function normalisePassword(password: unknown): Uint8Array {
    if (typeof password !== "string" || password.length === 0) {
        argError("Password must be a non-empty string");
    }
    if (hasLoneSurrogate(password)) argError("Password contains invalid Unicode (lone surrogate)");
    return utf8(password.normalize("NFC"));
}

/** @internal */
export function passwordKeyState(key: PasswordKey): PasswordKeyState {
    const state = key instanceof PasswordKey ? LIVE_KEYS.get(key) : undefined;
    if (!state) argError("Invalid password key (destroyed, copied, or not from this library)");
    return state;
}

/** @internal Run Argon2id and wrap the result (also used by buildState) */
export async function makePasswordKey(
    password: string,
    kdf: KdfParams,
    salt: Uint8Array
): Promise<PasswordKey> {
    const passwordBytes = normalisePassword(password);
    validateKdfParams(kdf);
    if (!(salt instanceof Uint8Array) || salt.length !== SALT_LENGTH) argError("Invalid salt");
    const argon = await deriveArgon2id(passwordBytes, salt, kdf);
    const key = new PasswordKey(KEY_TOKEN);
    LIVE_KEYS.set(key, { argon, kdf: { m: kdf.m, t: kdf.t, p: kdf.p, salt: salt.slice() } });
    return key;
}

/** @internal Does this key fit the header's KDF salt and parameters? */
export function passwordKeyFits(key: PasswordKey, kdf: Header["kdf"]): boolean {
    const own = passwordKeyState(key).kdf;
    return (
        own.m === kdf.m &&
        own.t === kdf.t &&
        own.p === kdf.p &&
        constantTimeEqual(own.salt, kdf.salt)
    );
}

export interface DerivePasswordKeyOptions {
    /** As OpenOptions.maxKdf: refuse (KDF_LIMIT_EXCEEDED) before running Argon2 */
    maxKdf?: KdfParams;
}

/**
 * Run Argon2id over the password with the salt and parameters of an existing
 * container (one run). The key opens that container, and any other container
 * sealed with the same key, through the "password-key" unlocker.
 */
export async function derivePasswordKey(
    data: Uint8Array,
    password: string,
    options: DerivePasswordKeyOptions = {}
): Promise<PasswordKey> {
    const { header } = parseContainer(data);
    if (options.maxKdf) {
        validateKdfParams(options.maxKdf);
        const { m, t, p } = header.kdf;
        if (m > options.maxKdf.m || t > options.maxKdf.t || p > options.maxKdf.p) {
            throw new V3Error(
                "KDF_LIMIT_EXCEEDED",
                `File requests Argon2id m=${m} KiB, t=${t}, p=${p}, above the allowed limit`
            );
        }
    }
    return makePasswordKey(password, header.kdf, header.kdf.salt);
}

/** Run Argon2id over the password with a fresh random salt (e.g. for a new password). */
export function newPasswordKey(
    password: string,
    kdf: KdfParams = ARGON2_PROFILES.standard
): Promise<PasswordKey> {
    return makePasswordKey(password, kdf, randomBytes(SALT_LENGTH));
}

/** True if the container's header uses this key's salt and parameters (no KDF run). */
export function passwordKeyMatches(key: PasswordKey, data: Uint8Array): boolean {
    return passwordKeyFits(key, parseContainer(data).header.kdf);
}
