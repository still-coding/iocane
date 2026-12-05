import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import {
    ARGON2_PROFILES,
    CONTENT_TYPE_MAX_LENGTH,
    FID_LENGTH,
    KdfParams,
    KEY_LENGTH,
    NONCE_LENGTH,
    SALT_LENGTH,
    SlotType,
    XWING_PUBLIC_KEY_LENGTH
} from "./constants";
import { concatBytes, constantTimeEqual, utf8 } from "./encoding";
import { V3Error } from "./errors";
import {
    Header,
    SlotRecord,
    buildH,
    parseContainer,
    validateKdfParams,
    validateSlotTypes
} from "./header";
import { deriveArgon2id } from "./kdf";
import {
    computeCommit,
    deriveContentKeys,
    kekPassword,
    kekPasswordKeyfile,
    kekRecovery,
    kekXWing,
    kidOf,
    randomBytes,
    slotAAD
} from "./keys";
import { xwingPublicKeyFromSecret } from "./secrets";

/** Describes a key slot to create. */
export type SlotSpec =
    | { type: "password"; password: string }
    | { type: "password+keyfile"; password: string; keyfile: Uint8Array }
    | { type: "recovery"; secret: Uint8Array }
    | { type: "xwing-d10"; publicKey: Uint8Array };

/** Credentials used to open a container. */
export type Unlocker =
    | { type: "password"; password: string; keyfile?: Uint8Array }
    | { type: "recovery"; secret: Uint8Array }
    | { type: "xwing-d10"; secretKey: Uint8Array };

/**
 * Keys and slot records of an opened container. Holding a session allows
 * re-sealing new content without re-running Argon2. It contains the DEK:
 * treat it like the master password (memory only, never persist).
 */
export interface V3Session {
    readonly dek: Uint8Array;
    readonly fid: Uint8Array;
    readonly kdf: KdfParams & { salt: Uint8Array };
    readonly slots: ReadonlyArray<SlotRecord>;
    readonly contentType: string;
}

export interface SlotInfo {
    type: SlotType;
    /** recovery / xwing-d10 key id */
    kid?: Uint8Array;
}

export interface CreateOptions {
    slots: SlotSpec[];
    kdf?: KdfParams;
    contentType?: string;
}

export interface UpdateCredentialsOptions {
    /** New slots to create (password-based slots must always be provided again) */
    slots: SlotSpec[];
    /**
     * Key ids of existing recovery / xwing-d10 slots to keep unchanged.
     * Defaults to keeping all of them.
     */
    keepKids?: Uint8Array[];
    /** New KDF parameters (defaults to the session's) */
    kdf?: KdfParams;
}

function argError(message: string): never {
    throw new V3Error("INVALID_ARGUMENT", message);
}

function assertBytes(value: unknown, length: number, name: string): asserts value is Uint8Array {
    if (!(value instanceof Uint8Array) || value.length !== length) {
        argError(`${name} must be ${length} bytes`);
    }
}

function normalisePassword(password: unknown): Uint8Array {
    if (typeof password !== "string" || password.length === 0)
        argError("Password must be a non-empty string");
    return utf8(password.normalize("NFC"));
}

function validateSpec(spec: SlotSpec): void {
    switch (spec?.type) {
        case "password":
            normalisePassword(spec.password);
            return;
        case "password+keyfile":
            normalisePassword(spec.password);
            assertBytes(spec.keyfile, KEY_LENGTH, "Keyfile secret");
            return;
        case "recovery":
            assertBytes(spec.secret, KEY_LENGTH, "Recovery secret");
            return;
        case "xwing-d10":
            assertBytes(spec.publicKey, XWING_PUBLIC_KEY_LENGTH, "X-Wing public key");
            return;
        default:
            argError("Unknown slot type");
    }
}

function wrapDEK(kek: Uint8Array, dek: Uint8Array, fid: Uint8Array) {
    const nonce = randomBytes(NONCE_LENGTH);
    const wrapped = xchacha20poly1305(kek, nonce, slotAAD(fid)).encrypt(dek);
    return { nonce, wrapped };
}

function unwrapDEK(kek: Uint8Array, slot: SlotRecord, fid: Uint8Array): Uint8Array | null {
    try {
        const dek = xchacha20poly1305(kek, slot.nonce, slotAAD(fid)).decrypt(slot.wrapped);
        return dek.length === KEY_LENGTH ? dek : null;
    } catch (err) {
        return null;
    }
}

async function buildSlots(
    dek: Uint8Array,
    fid: Uint8Array,
    salt: Uint8Array,
    kdf: KdfParams,
    specs: SlotSpec[]
): Promise<SlotRecord[]> {
    // One Argon2 run per distinct password
    const argonCache = new Map<string, Uint8Array>();
    const argonFor = async (password: string) => {
        const key = password.normalize("NFC");
        if (!argonCache.has(key)) {
            argonCache.set(key, await deriveArgon2id(normalisePassword(password), salt, kdf));
        }
        return argonCache.get(key);
    };
    const records: SlotRecord[] = [];
    for (const spec of specs) {
        switch (spec.type) {
            case "password": {
                const kek = kekPassword(await argonFor(spec.password), fid);
                records.push({ type: "password", ...wrapDEK(kek, dek, fid) });
                break;
            }
            case "password+keyfile": {
                const kek = kekPasswordKeyfile(await argonFor(spec.password), spec.keyfile, fid);
                records.push({ type: "password+keyfile", ...wrapDEK(kek, dek, fid) });
                break;
            }
            case "recovery": {
                const kid = kidOf(spec.secret);
                const kek = kekRecovery(spec.secret, fid, kid);
                records.push({ type: "recovery", kid, ...wrapDEK(kek, dek, fid) });
                break;
            }
            case "xwing-d10": {
                const kid = kidOf(spec.publicKey);
                const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(
                    spec.publicKey,
                    randomBytes(64)
                );
                const kek = kekXWing(sharedSecret, fid, kid, cipherText);
                records.push({ type: "xwing-d10", kid, ct: cipherText, ...wrapDEK(kek, dek, fid) });
                break;
            }
        }
    }
    return records;
}

/** Encrypt new content with an existing session (fresh content nonce). */
export function sealWithSession(session: V3Session, plaintext: Uint8Array): Uint8Array {
    if (!(plaintext instanceof Uint8Array)) argError("Plaintext must be bytes");
    const header: Header = {
        fid: session.fid,
        kdf: session.kdf,
        slots: [...session.slots],
        nonce: randomBytes(NONCE_LENGTH),
        content: { type: session.contentType }
    };
    const H = buildH(header);
    const { kEnc, kCommit } = deriveContentKeys(session.dek, session.fid);
    const commit = computeCommit(kCommit, H);
    const ciphertext = xchacha20poly1305(kEnc, header.nonce, H).encrypt(plaintext);
    const output = concatBytes(H, commit, ciphertext);
    // Never emit a container our own parser would reject (cheap: no KDF)
    parseContainer(output);
    return output;
}

/** Create a new container with a fresh DEK and file id. */
export async function createContainer(
    plaintext: Uint8Array,
    options: CreateOptions
): Promise<{ data: Uint8Array; session: V3Session }> {
    const {
        slots: specs,
        kdf = ARGON2_PROFILES.standard,
        contentType = "buttercup-vault"
    } = options ?? ({} as CreateOptions);
    if (!Array.isArray(specs)) argError("Slots must be provided");
    specs.forEach(validateSpec);
    validateSlotTypes(specs.map(s => s.type));
    validateKdfParams(kdf);
    if (
        typeof contentType !== "string" ||
        contentType.length < 1 ||
        contentType.length > CONTENT_TYPE_MAX_LENGTH
    ) {
        argError(`Content type must be 1-${CONTENT_TYPE_MAX_LENGTH} characters`);
    }
    const dek = randomBytes(KEY_LENGTH);
    const fid = randomBytes(FID_LENGTH);
    const salt = randomBytes(SALT_LENGTH);
    const slots = await buildSlots(dek, fid, salt, kdf, specs);
    const session: V3Session = {
        dek,
        fid,
        kdf: { m: kdf.m, t: kdf.t, p: kdf.p, salt },
        slots,
        contentType
    };
    return { data: sealWithSession(session, plaintext), session };
}

function candidateSlots(header: Header, unlocker: Unlocker): SlotRecord[] {
    switch (unlocker?.type) {
        case "password":
            return header.slots.filter(s =>
                unlocker.keyfile ? s.type === "password+keyfile" : s.type === "password"
            );
        case "recovery":
            assertBytes(unlocker.secret, KEY_LENGTH, "Recovery secret");
            return header.slots.filter(
                s => s.type === "recovery" && constantTimeEqual(s.kid, kidOf(unlocker.secret))
            );
        case "xwing-d10": {
            const kid = kidOf(xwingPublicKeyFromSecret(unlocker.secretKey));
            return header.slots.filter(
                s => s.type === "xwing-d10" && constantTimeEqual(s.kid, kid)
            );
        }
        default:
            argError("Unknown unlocker type");
    }
}

async function tryUnlock(header: Header, unlocker: Unlocker): Promise<Uint8Array | null> {
    const candidates = candidateSlots(header, unlocker);
    if (candidates.length === 0) return null;
    const { fid } = header;
    if (unlocker.type === "password") {
        if (unlocker.keyfile) assertBytes(unlocker.keyfile, KEY_LENGTH, "Keyfile secret");
        const argon = await deriveArgon2id(
            normalisePassword(unlocker.password),
            header.kdf.salt,
            header.kdf
        );
        const kek = unlocker.keyfile
            ? kekPasswordKeyfile(argon, unlocker.keyfile, fid)
            : kekPassword(argon, fid);
        for (const slot of candidates) {
            const dek = unwrapDEK(kek, slot, fid);
            if (dek) return dek;
        }
        return null;
    }
    for (const slot of candidates) {
        let kek: Uint8Array;
        if (unlocker.type === "recovery") {
            kek = kekRecovery(unlocker.secret, fid, slot.kid);
        } else {
            let sharedSecret: Uint8Array;
            try {
                sharedSecret = ml_kem768_x25519.decapsulate(slot.ct, unlocker.secretKey);
            } catch (err) {
                continue;
            }
            kek = kekXWing(sharedSecret, fid, slot.kid, slot.ct);
        }
        const dek = unwrapDEK(kek, slot, fid);
        if (dek) return dek;
    }
    return null;
}

/** Open (decrypt) a container. */
export async function openContainer(
    data: Uint8Array,
    unlocker: Unlocker
): Promise<{ plaintext: Uint8Array; session: V3Session }> {
    const { H, header, commit, ciphertext } = parseContainer(data);
    const dek = await tryUnlock(header, unlocker);
    if (!dek) throw new V3Error("WRONG_CREDENTIALS", "Unable to unlock: wrong credentials");
    const { kEnc, kCommit } = deriveContentKeys(dek, header.fid);
    if (!constantTimeEqual(computeCommit(kCommit, H), commit)) {
        throw new V3Error("CORRUPT", "Container is corrupt or has been tampered with");
    }
    let plaintext: Uint8Array;
    try {
        plaintext = xchacha20poly1305(kEnc, header.nonce, H).decrypt(ciphertext);
    } catch (err) {
        throw new V3Error("CORRUPT", "Container is corrupt or has been tampered with");
    }
    return {
        plaintext,
        session: {
            dek,
            fid: header.fid,
            kdf: header.kdf,
            slots: header.slots,
            contentType: header.content.type
        }
    };
}

/**
 * Replace a session's credentials (change password, add/remove a keyfile,
 * recovery key or device). Password-based slots are always rebuilt from the
 * given specs (with a new salt); recovery/xwing-d10 slots listed in keepKids
 * (default: all) are kept as-is. The DEK and file id are unchanged.
 */
export async function updateCredentials(
    session: V3Session,
    options: UpdateCredentialsOptions
): Promise<V3Session> {
    const { slots: specs, kdf = session.kdf } = options ?? ({} as UpdateCredentialsOptions);
    if (!Array.isArray(specs)) argError("Slots must be provided");
    specs.forEach(validateSpec);
    validateKdfParams(kdf);
    const kept = session.slots.filter(slot => {
        if (slot.type !== "recovery" && slot.type !== "xwing-d10") return false;
        if (!options.keepKids) return true;
        return options.keepKids.some(kid => constantTimeEqual(kid, slot.kid));
    });
    validateSlotTypes([...kept.map(s => s.type), ...specs.map(s => s.type)]);
    const salt = randomBytes(SALT_LENGTH);
    const created = await buildSlots(session.dek, session.fid, salt, kdf, specs);
    return {
        dek: session.dek,
        fid: session.fid,
        kdf: { m: kdf.m, t: kdf.t, p: kdf.p, salt },
        slots: [...kept, ...created],
        contentType: session.contentType
    };
}

export function describeSlots(session: Pick<V3Session, "slots">): SlotInfo[] {
    return session.slots.map(slot =>
        slot.kid ? { type: slot.type, kid: slot.kid.slice() } : { type: slot.type }
    );
}

/** Read slot types and KDF parameters without credentials (unauthenticated!). */
export function inspectContainer(data: Uint8Array): {
    kdf: KdfParams;
    slots: SlotInfo[];
    contentType: string;
} {
    const { header } = parseContainer(data);
    return {
        kdf: { m: header.kdf.m, t: header.kdf.t, p: header.kdf.p },
        slots: describeSlots(header),
        contentType: header.content.type
    };
}
