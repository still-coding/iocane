import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import {
    ARGON2_PROFILES,
    FID_LENGTH,
    FORMAT_VERSION,
    FORMAT_VERSION_LINKS,
    FormatVersion,
    KdfParams,
    KEY_LENGTH,
    KID_LENGTH,
    LINKS_MAX,
    NONCE_LENGTH,
    RECIPIENT_ROLES,
    RecipientRole,
    SALT_LENGTH,
    SLOTS_MAX,
    SlotType,
    XWING_PUBLIC_KEY_LENGTH
} from "./constants";
import { concatBytes, constantTimeEqual, toBase64, utf8 } from "./encoding";
import { V3Error } from "./errors";
import {
    CONTENT_TYPE_PATTERN,
    Header,
    SlotRecord,
    buildH,
    parseContainer,
    validateKdfParams,
    validateSlotTypes
} from "./header";
import { deriveArgon2id } from "./kdf";
import {
    PasswordKey,
    makePasswordKey,
    normalisePassword,
    passwordKeyFits,
    passwordKeyState
} from "./passwordKey";
import {
    computeCommit,
    deriveContentKeys,
    epochIdOf,
    kekPassword,
    kekPasswordKeyfile,
    kekXWing,
    kidOf,
    randomBytes,
    rcptAAD,
    slotAAD
} from "./keys";
import {
    LinkRecord,
    linkKeyIdOf,
    linkPublicKeyOf,
    makeLink,
    sameLinks,
    verifyLinkChain
} from "./links";

// ------------------------------------------------------------------ types

/**
 * Password (and optional generated keyfile secret) for the password slot.
 * Give either the password, or a PasswordKey already derived from it: with a
 * key the container takes the key's salt and KDF parameters and no Argon2 runs
 * (spec §4.12).
 */
export type PasswordCredential =
    | {
          password: string;
          key?: undefined;
          /** 32-byte keyfile secret (see parseKeyfile); makes the slot password+keyfile */
          keyfile?: Uint8Array;
      }
    | { key: PasswordKey; password?: undefined; keyfile?: Uint8Array };

/** An X-Wing recipient: a device key pair or a printed recovery key. */
export interface RecipientSpec {
    publicKey: Uint8Array;
    role: RecipientRole;
}

/** Credentials used to open a container. */
export type Unlocker =
    | { type: "password"; password: string; keyfile?: Uint8Array }
    /**
     * A PasswordKey (derivePasswordKey): opens the container without running
     * Argon2 if its header uses the key's salt and parameters, else KDF_MISMATCH
     */
    | { type: "password-key"; key: PasswordKey; keyfile?: Uint8Array }
    /** Device secret key, or a recovery key's secret (decodeRecoveryKey) */
    | { type: "xwing-d10"; secretKey: Uint8Array };

export interface SlotInfo {
    type: SlotType;
    role?: RecipientRole;
    kid?: Uint8Array;
}

export interface RecipientInfo {
    kid: Uint8Array;
    role: RecipientRole;
    publicKey: Uint8Array;
}

export interface CreateOptions {
    password?: PasswordCredential;
    recipients?: RecipientSpec[];
    kdf?: KdfParams;
    contentType?: string;
}

export interface OpenOptions {
    /**
     * Refuse (KDF_LIMIT_EXCEEDED) before running Argon2 if the file asks for
     * more than this - e.g. DEVICE_KDF_LIMITS.mobile. Ask the user, then retry
     * with a higher limit if they agree.
     */
    maxKdf?: KdfParams;
    /** Reject containers of another content type (UNEXPECTED_CONTENT_TYPE) */
    expectedContentType?: string;
}

export interface OpenResult {
    plaintext: Uint8Array;
    session: V3Session;
    /** Which credential opened the container (authenticated) */
    unlockedWith: SlotInfo;
    /** Authenticated save counter - compare with the last value seen for this vault */
    seq: number;
    /** Authenticated file id (base64) - stable across saves and rekeys; key rollback records by it */
    fileId: string;
    /**
     * Key epoch (base64): changes on every rekey. Check it with assessKeyEpoch
     * against the epochs this device has seen for fileId (spec §4.7).
     */
    epochId: string;
    /** This epoch's link key id (base64): pin it with the epoch (spec §4.11) */
    linkKeyId: string;
    /**
     * Link key ids on the file's verified link chain, oldest first, ending
     * with linkKeyId. Check with assessOpenedEpoch.
     */
    linkedKeyIds: string[];
}

export interface RekeyOptions {
    /** New password credential, or null for no password slot. Required (explicit). */
    password: PasswordCredential | null;
    /** Recipients to add */
    addRecipients?: RecipientSpec[];
    /** Key ids (from listRecipients) of recipients to remove */
    removeKids?: Uint8Array[];
    /** New KDF parameters (default: keep the current ones) */
    kdf?: KdfParams;
    /**
     * Link the new epoch to the current one (format version 2, spec §4.11).
     * Only readers that understand version 2 can open the result. A vault that
     * is already version 2 always keeps linking, whatever this says.
     */
    writeLinks?: boolean;
}

// ------------------------------------------------------------- sessions

interface SessionState {
    dek: Uint8Array;
    fid: Uint8Array;
    kdf: KdfParams & { salt: Uint8Array };
    slots: SlotRecord[];
    rcpt: Header["rcpt"];
    /** Recipient public keys, aligned with the xwing-d10 slots in order */
    recipientKeys: Uint8Array[];
    contentType: string;
    seq: number;
    version: FormatVersion;
    /** Version 2 only */
    links?: LinkRecord[];
    /** Verified link key ids, oldest first, ending with this epoch's (cached) */
    linkedKeyIds?: Uint8Array[];
}

const LIVE_SESSIONS = new WeakMap<V3Session, SessionState>();
const SESSION_TOKEN = Symbol("V3Session");

/**
 * Opaque handle to an opened container's keys. Holding a session allows
 * re-sealing without re-running Argon2. Key material is not reachable from
 * the object (no properties, not serialisable or cloneable); a session becomes
 * invalid after rekey(). Keep it in memory only.
 */
export class V3Session {
    constructor(token: symbol) {
        if (token !== SESSION_TOKEN)
            argError("Sessions are created by createContainer/openContainer");
        Object.freeze(this);
    }

    get contentType(): string {
        return stateOf(this).contentType;
    }

    /** Counter of the last container sealed or opened with this session */
    get seq(): number {
        return stateOf(this).seq;
    }

    get kdf(): KdfParams {
        const { m, t, p } = stateOf(this).kdf;
        return { m, t, p };
    }

    /** File id (base64), stable across saves and rekeys */
    get fileId(): string {
        return toBase64(stateOf(this).fid);
    }

    /** Key epoch (base64): changes on every rekey */
    get epochId(): string {
        const { dek, fid } = stateOf(this);
        return toBase64(epochIdOf(dek, fid));
    }

    /** This epoch's link key id (base64), spec §4.11 */
    get linkKeyId(): string {
        const ids = linkedKeyIdsOf(stateOf(this));
        return toBase64(ids[ids.length - 1]);
    }

    get isValid(): boolean {
        return LIVE_SESSIONS.has(this);
    }

    toJSON(): string {
        return "[V3Session]";
    }
}

function linkedKeyIdsOf(state: SessionState): Uint8Array[] {
    if (!state.linkedKeyIds) {
        state.linkedKeyIds = [
            ...(state.links ?? []).map(link => linkKeyIdOf(link.pk)),
            linkKeyIdOf(linkPublicKeyOf(state.dek, state.fid))
        ];
    }
    return state.linkedKeyIds;
}

function newSession(state: SessionState): V3Session {
    const session = new V3Session(SESSION_TOKEN);
    LIVE_SESSIONS.set(session, state);
    return session;
}

function stateOf(session: V3Session): SessionState {
    const state = session instanceof V3Session ? LIVE_SESSIONS.get(session) : undefined;
    if (!state) argError("Invalid session (stale after rekey, copied, or not from this library)");
    return state;
}

// ----------------------------------------------------------- validation

function argError(message: string): never {
    throw new V3Error("INVALID_ARGUMENT", message);
}

function assertBytes(value: unknown, length: number, name: string): asserts value is Uint8Array {
    if (!(value instanceof Uint8Array) || value.length !== length) {
        argError(`${name} must be ${length} bytes`);
    }
}

function validatePasswordCredential(credential: PasswordCredential): void {
    if (typeof credential !== "object" || credential === null)
        argError("Invalid password credential");
    if ((credential.password === undefined) === (credential.key === undefined)) {
        argError("Give either a password or a password key");
    }
    if (credential.key !== undefined) passwordKeyState(credential.key);
    else normalisePassword(credential.password);
    if (credential.keyfile !== undefined)
        assertBytes(credential.keyfile, KEY_LENGTH, "Keyfile secret");
}

function validateRecipients(recipients: RecipientSpec[]): void {
    if (!Array.isArray(recipients)) argError("Recipients must be an array");
    recipients.forEach((recipient, index) => {
        if (typeof recipient !== "object" || recipient === null) argError("Invalid recipient");
        assertBytes(recipient.publicKey, XWING_PUBLIC_KEY_LENGTH, "X-Wing public key");
        if (!RECIPIENT_ROLES.includes(recipient.role)) argError("Unknown recipient role");
        for (let j = 0; j < index; j += 1) {
            if (constantTimeEqual(recipients[j].publicKey, recipient.publicKey)) {
                argError("Duplicate recipient");
            }
        }
    });
}

function validateContentType(contentType: unknown): asserts contentType is string {
    if (typeof contentType !== "string" || !CONTENT_TYPE_PATTERN.test(contentType)) {
        argError("Content type must be 1-64 printable ASCII characters without spaces");
    }
}

// ------------------------------------------------------------- building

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

async function buildState(
    fid: Uint8Array,
    kdf: KdfParams,
    password: PasswordCredential | null,
    recipients: RecipientSpec[],
    contentType: string,
    seq: number,
    previous: SessionState | null = null,
    writeLinks = false
): Promise<SessionState> {
    const types: SlotType[] = [
        ...(password ? [password.keyfile ? "password+keyfile" : "password"] : []),
        ...recipients.map(() => "xwing-d10")
    ] as SlotType[];
    validateSlotTypes(types, "INVALID_ARGUMENT");
    validateKdfParams(kdf);
    const dek = randomBytes(KEY_LENGTH);
    // A password key brings its own salt (and kdf, see resolveKdf)
    // Plain statements: the web build's transpiler mishandled an await on
    // the right of ?? (it took the password path even when a key was given)
    let key: PasswordKey | null = null;
    if (password && password.key !== undefined) {
        key = password.key;
    } else if (password) {
        key = await makePasswordKey(password.password, kdf, randomBytes(SALT_LENGTH));
    }
    const salt = key ? passwordKeyState(key).kdf.salt.slice() : randomBytes(SALT_LENGTH);
    const slots: SlotRecord[] = [];
    if (password) {
        const { argon } = passwordKeyState(key);
        if (password.keyfile) {
            const kek = kekPasswordKeyfile(argon, password.keyfile, fid);
            slots.push({ type: "password+keyfile", ...wrapDEK(kek, dek, fid) });
        } else {
            slots.push({ type: "password", ...wrapDEK(kekPassword(argon, fid), dek, fid) });
        }
        // A key made here for a plain password is not kept
        if (!password.key) key.destroy();
    }
    for (const { publicKey, role } of recipients) {
        const kid = kidOf(fid, publicKey);
        let encapsulated: { cipherText: Uint8Array; sharedSecret: Uint8Array };
        try {
            encapsulated = ml_kem768_x25519.encapsulate(publicKey, randomBytes(64));
        } catch (err) {
            argError("Invalid X-Wing public key");
        }
        const recipientKek = kekXWing(
            encapsulated.sharedSecret,
            fid,
            role,
            kid,
            encapsulated.cipherText
        );
        slots.push({
            type: "xwing-d10",
            role,
            kid,
            ct: encapsulated.cipherText,
            ...wrapDEK(recipientKek, dek, fid)
        });
    }
    const recipientKeys = recipients.map(r => r.publicKey.slice());
    const { kRcpt } = deriveContentKeys(dek, fid);
    const rcptNonce = randomBytes(NONCE_LENGTH);
    const rcpt = {
        nonce: rcptNonce,
        ct: xchacha20poly1305(kRcpt, rcptNonce, rcptAAD(fid)).encrypt(concatBytes(...recipientKeys))
    };
    const state: SessionState = {
        dek,
        fid,
        kdf: { m: kdf.m, t: kdf.t, p: kdf.p, salt },
        slots,
        rcpt,
        recipientKeys,
        contentType,
        seq,
        version: FORMAT_VERSION
    };
    // Spec §4.11: a version-2 vault keeps linking; a version-1 one starts on request
    if (previous && (previous.version === FORMAT_VERSION_LINKS || writeLinks)) {
        const link = makeLink(previous.dek, fid, linkPublicKeyOf(dek, fid));
        state.version = FORMAT_VERSION_LINKS;
        state.links = [...(previous.links ?? []), link].slice(-LINKS_MAX);
    }
    return state;
}

/** KDF parameters for a new state: a password key fixes them */
function resolveKdf(
    password: PasswordCredential | null,
    explicit: KdfParams | undefined,
    fallback: KdfParams
): KdfParams {
    if (password?.key === undefined) return explicit ?? fallback;
    const own = password.key.kdf;
    if (explicit && (explicit.m !== own.m || explicit.t !== own.t || explicit.p !== own.p)) {
        argError("KDF parameters differ from the password key's");
    }
    return own;
}

function seal(state: SessionState, plaintext: Uint8Array, seq: number): Uint8Array {
    if (!(plaintext instanceof Uint8Array)) argError("Plaintext must be bytes");
    if (!Number.isSafeInteger(seq) || seq < 0) argError("Save counter overflow");
    const header: Header = {
        version: state.version,
        fid: state.fid,
        seq,
        kdf: state.kdf,
        slots: state.slots,
        rcpt: state.rcpt,
        ...(state.links ? { links: state.links } : {}),
        nonce: randomBytes(NONCE_LENGTH),
        content: { type: state.contentType }
    };
    const H = buildH(header);
    const { kEnc, kCommit } = deriveContentKeys(state.dek, state.fid);
    const commit = computeCommit(kCommit, H);
    const ciphertext = xchacha20poly1305(kEnc, header.nonce, H).encrypt(plaintext);
    const output = concatBytes(H, commit, ciphertext);
    // Never emit a container our own parser would reject (cheap: no KDF)
    parseContainer(output);
    state.seq = seq;
    return output;
}

// ------------------------------------------------------------------ API

/**
 * Create a new container (fresh DEK and file id). Needs a password and/or at
 * least one recipient. The first save has seq 0.
 */
export async function createContainer(
    plaintext: Uint8Array,
    options: CreateOptions
): Promise<{ data: Uint8Array; session: V3Session }> {
    if (typeof options !== "object" || options === null) argError("Options must be provided");
    const { password = null, recipients = [], contentType = "buttercup-vault" } = options;
    if (password !== null) validatePasswordCredential(password);
    validateRecipients(recipients);
    validateContentType(contentType);
    const state = await buildState(
        randomBytes(FID_LENGTH),
        resolveKdf(password, options.kdf, ARGON2_PROFILES.standard),
        password,
        recipients,
        contentType,
        0
    );
    const data = seal(state, plaintext, 0);
    return { data, session: newSession(state) };
}

/** Encrypt new content with a session: fresh content nonce, seq incremented. */
export function sealWithSession(session: V3Session, plaintext: Uint8Array): Uint8Array {
    const state = stateOf(session);
    return seal(state, plaintext, state.seq + 1);
}

function exceedsLimit(kdf: KdfParams, limit: KdfParams): boolean {
    return kdf.m > limit.m || kdf.t > limit.t || kdf.p > limit.p;
}

async function unlockDEK(
    header: Header,
    unlocker: Unlocker,
    options: OpenOptions
): Promise<{ dek: Uint8Array; slot: SlotRecord } | null> {
    const { fid } = header;
    if (unlocker?.type === "password") {
        const passwordBytes = normalisePassword(unlocker.password);
        if (unlocker.keyfile !== undefined)
            assertBytes(unlocker.keyfile, KEY_LENGTH, "Keyfile secret");
        const wanted: SlotType = unlocker.keyfile ? "password+keyfile" : "password";
        const slot = header.slots.find(s => s.type === wanted);
        if (!slot) return null;
        if (options.maxKdf && exceedsLimit(header.kdf, options.maxKdf)) {
            const { m, t, p } = header.kdf;
            throw new V3Error(
                "KDF_LIMIT_EXCEEDED",
                `File requests Argon2id m=${m} KiB, t=${t}, p=${p}, above the allowed limit`
            );
        }
        const argon = await deriveArgon2id(passwordBytes, header.kdf.salt, header.kdf);
        const kek = unlocker.keyfile
            ? kekPasswordKeyfile(argon, unlocker.keyfile, fid)
            : kekPassword(argon, fid);
        const dek = unwrapDEK(kek, slot, fid);
        return dek ? { dek, slot } : null;
    }
    if (unlocker?.type === "password-key") {
        passwordKeyState(unlocker.key);
        if (unlocker.keyfile !== undefined)
            assertBytes(unlocker.keyfile, KEY_LENGTH, "Keyfile secret");
        const wanted: SlotType = unlocker.keyfile ? "password+keyfile" : "password";
        const slot = header.slots.find(s => s.type === wanted);
        if (!slot) return null;
        if (!passwordKeyFits(unlocker.key, header.kdf)) {
            throw new V3Error(
                "KDF_MISMATCH",
                "The password key was made for a different KDF salt or parameters"
            );
        }
        const { argon } = passwordKeyState(unlocker.key);
        const kek = unlocker.keyfile
            ? kekPasswordKeyfile(argon, unlocker.keyfile, fid)
            : kekPassword(argon, fid);
        const dek = unwrapDEK(kek, slot, fid);
        return dek ? { dek, slot } : null;
    }
    if (unlocker?.type === "xwing-d10") {
        assertBytes(unlocker.secretKey, KEY_LENGTH, "X-Wing secret key");
        const kid = kidOf(fid, ml_kem768_x25519.keygen(unlocker.secretKey).publicKey);
        for (const slot of header.slots) {
            if (slot.type !== "xwing-d10" || !constantTimeEqual(slot.kid, kid)) continue;
            let sharedSecret: Uint8Array;
            try {
                sharedSecret = ml_kem768_x25519.decapsulate(slot.ct, unlocker.secretKey);
            } catch (err) {
                continue;
            }
            const dek = unwrapDEK(
                kekXWing(sharedSecret, fid, slot.role, slot.kid, slot.ct),
                slot,
                fid
            );
            if (dek) return { dek, slot };
        }
        return null;
    }
    argError("Unknown unlocker type");
}

function corrupt(): never {
    throw new V3Error("CORRUPT", "Container is corrupt or has been tampered with");
}

/** Open (decrypt) a container. */
export async function openContainer(
    data: Uint8Array,
    unlocker: Unlocker,
    options: OpenOptions = {}
): Promise<OpenResult> {
    const { H, header, commit, ciphertext } = parseContainer(data);
    if (
        options.expectedContentType !== undefined &&
        header.content.type !== options.expectedContentType
    ) {
        throw new V3Error("UNEXPECTED_CONTENT_TYPE", "Container holds a different content type");
    }
    if (options.maxKdf) validateKdfParams(options.maxKdf);
    const unlocked = await unlockDEK(header, unlocker, options);
    if (!unlocked) throw new V3Error("WRONG_CREDENTIALS", "Unable to unlock: wrong credentials");
    const { dek, slot } = unlocked;
    if (!constantTimeEqual(computeCommit(deriveContentKeys(dek, header.fid).kCommit, H), commit)) {
        corrupt();
    }
    const { plaintext, state } = decryptWithDEK(H, header, ciphertext, dek);
    // Spec §4.11: the whole chain must verify and end at this epoch's link key
    const linkedKeyIds = verifyLinkChain(
        state.links ?? [],
        header.fid,
        linkPublicKeyOf(dek, header.fid)
    );
    if (!linkedKeyIds) corrupt();
    state.linkedKeyIds = linkedKeyIds;
    return {
        plaintext,
        session: newSession(state),
        unlockedWith: slot.role
            ? { type: slot.type, role: slot.role, kid: slot.kid.slice() }
            : { type: slot.type },
        seq: header.seq,
        fileId: toBase64(header.fid),
        epochId: toBase64(epochIdOf(dek, header.fid)),
        ...linkInfo(linkedKeyIds)
    };
}

function linkInfo(linkedKeyIds: Uint8Array[]): { linkKeyId: string; linkedKeyIds: string[] } {
    const ids = linkedKeyIds.map(id => toBase64(id));
    return { linkKeyId: ids[ids.length - 1], linkedKeyIds: ids };
}

/** Decrypt content and recipient list with a DEK whose commitment was already verified. */
function decryptWithDEK(
    H: Uint8Array,
    header: Header,
    ciphertext: Uint8Array,
    dek: Uint8Array
): { plaintext: Uint8Array; state: SessionState } {
    const { kEnc, kRcpt } = deriveContentKeys(dek, header.fid);
    let plaintext: Uint8Array;
    let rcptPlain: Uint8Array;
    try {
        plaintext = xchacha20poly1305(kEnc, header.nonce, H).decrypt(ciphertext);
        rcptPlain = xchacha20poly1305(kRcpt, header.rcpt.nonce, rcptAAD(header.fid)).decrypt(
            header.rcpt.ct
        );
    } catch (err) {
        corrupt();
    }
    // Recipient keys must match their slots' key ids
    const recipientSlots = header.slots.filter(s => s.type === "xwing-d10");
    const recipientKeys = recipientSlots.map((s, i) =>
        rcptPlain.slice(i * XWING_PUBLIC_KEY_LENGTH, (i + 1) * XWING_PUBLIC_KEY_LENGTH)
    );
    recipientSlots.forEach((s, i) => {
        if (!constantTimeEqual(kidOf(header.fid, recipientKeys[i]), s.kid)) corrupt();
    });
    return {
        plaintext,
        state: {
            dek,
            fid: header.fid,
            kdf: header.kdf,
            slots: header.slots,
            rcpt: header.rcpt,
            recipientKeys,
            contentType: header.content.type,
            seq: header.seq,
            version: header.version ?? FORMAT_VERSION,
            ...(header.links ? { links: header.links } : {})
        }
    };
}

function sameKeyEpoch(state: SessionState, header: Header): boolean {
    const a = state.kdf;
    const b = header.kdf;
    if (a.m !== b.m || a.t !== b.t || a.p !== b.p || !constantTimeEqual(a.salt, b.salt))
        return false;
    if (!constantTimeEqual(state.rcpt.nonce, header.rcpt.nonce)) return false;
    if (state.version !== (header.version ?? FORMAT_VERSION)) return false;
    if (!sameLinks(state.links ?? [], header.links ?? [])) return false;
    if (state.slots.length !== header.slots.length) return false;
    return state.slots.every(
        (slot, i) =>
            slot.type === header.slots[i].type &&
            constantTimeEqual(slot.nonce, header.slots[i].nonce) &&
            constantTimeEqual(slot.wrapped, header.slots[i].wrapped)
    );
}

export interface SessionOpenResult {
    plaintext: Uint8Array;
    /** New session for the opened file (the given session stays valid) */
    session: V3Session;
    seq: number;
    fileId: string;
    /** Always the session's epoch: a file from another epoch doesn't open this way */
    epochId: string;
    /** As in OpenResult (the links are the session's, already verified) */
    linkKeyId: string;
    linkedKeyIds: string[];
}

/**
 * Open a newer save of the SAME file with an existing session - no KDF.
 * Succeeds only if the file has the same id, the same key slots, KDF salt and
 * recipient list (i.e. no rekey happened since), and the session's DEK
 * verifies the commitment. Otherwise throws WRONG_CREDENTIALS: fall back to
 * openContainer with the user's credentials.
 */
export function openWithSession(
    session: V3Session,
    data: Uint8Array,
    options: Pick<OpenOptions, "expectedContentType"> = {}
): SessionOpenResult {
    const state = stateOf(session);
    const { H, header, commit, ciphertext } = parseContainer(data);
    if (
        options.expectedContentType !== undefined &&
        header.content.type !== options.expectedContentType
    ) {
        throw new V3Error("UNEXPECTED_CONTENT_TYPE", "Container holds a different content type");
    }
    const keyEpochMatches =
        constantTimeEqual(state.fid, header.fid) &&
        header.content.type === state.contentType &&
        sameKeyEpoch(state, header) &&
        constantTimeEqual(
            computeCommit(deriveContentKeys(state.dek, header.fid).kCommit, H),
            commit
        );
    if (!keyEpochMatches) {
        throw new V3Error("WRONG_CREDENTIALS", "Session does not match this file (rekeyed?)");
    }
    const { plaintext, state: next } = decryptWithDEK(H, header, ciphertext, state.dek);
    next.linkedKeyIds = linkedKeyIdsOf(state);
    return {
        plaintext,
        session: newSession(next),
        seq: header.seq,
        fileId: toBase64(header.fid),
        epochId: toBase64(epochIdOf(state.dek, header.fid)),
        ...linkInfo(next.linkedKeyIds)
    };
}

export interface KnownKeyEpochs {
    /** The newest epoch this device accepted for the file */
    current: string;
    /** Epochs replaced by a rekey this device saw or made */
    retired: string[];
}

export type KeyEpochAssessment = "first-seen" | "current" | "new" | "retired";

/**
 * Classify an opened file's key epoch against what this device has seen for
 * its fileId (spec §4.7):
 * - "retired": a replay of a key generation that was rotated away. REFUSE the
 *   file (a removed recipient or an old password slot can produce this).
 * - "new": a rekey this device hasn't seen. Accept it when a password slot
 *   opened the file. When an X-Wing slot opened it, use assessOpenedEpoch,
 *   which checks the epoch links: such a file can be forged from the
 *   recipient's public key (spec §4.6, §4.11).
 *   On accepting, retire the previous current epoch.
 * - "current" / "first-seen": accept (and remember it when first seen).
 */
export function assessKeyEpoch(
    known: KnownKeyEpochs | null | undefined,
    epochId: string
): KeyEpochAssessment {
    if (typeof epochId !== "string" || epochId.length === 0) argError("Invalid epoch id");
    if (!known || typeof known.current !== "string") return "first-seen";
    if (known.current === epochId) return "current";
    if (Array.isArray(known.retired) && known.retired.includes(epochId)) return "retired";
    return "new";
}

export interface KnownEpoch extends KnownKeyEpochs {
    /** Link key id of the current epoch (from OpenResult.linkKeyId), once known */
    linkKeyId?: string;
    /**
     * Link key ids of epochs this device knows to be superseded: the ancestors
     * (linkedKeyIds without the last) of every chain it accepted, and the link
     * key ids of epochs it retired. A file whose own link key id is listed is
     * "retired" even if this device never opened that epoch (spec §4.11).
     */
    retiredLinkKeyIds?: string[];
}

export type OpenedEpochAssessment =
    | "first-seen"
    | "current"
    | "retired"
    | "new-linked"
    | "new-unlinked";

/**
 * Classify an opened file against what this device trusts for its fileId
 * (spec §4.7, §4.11):
 * - "retired": REFUSE (a replayed old key generation, including one this
 *   device skipped but saw named as an ancestor: retiredLinkKeyIds).
 * - "new-linked": a rekey chained from the epoch this device trusts. Accept,
 *   retire the previous epoch and pin the new epoch and link key id.
 * - "new-unlinked": a new epoch with no link from the trusted one. Accept only
 *   if a password slot opened the file (that re-anchors the device); if an
 *   X-Wing slot opened it, REFUSE and ask for the password.
 * - "first-seen": nothing known. If an X-Wing slot opened it, ask the user.
 * - "current": accept.
 */
export function assessOpenedEpoch(
    known: KnownEpoch | null | undefined,
    opened: Pick<OpenResult, "epochId" | "linkedKeyIds">
): OpenedEpochAssessment {
    const base = assessKeyEpoch(known, opened?.epochId);
    if (base !== "new") return base;
    if (!Array.isArray(opened.linkedKeyIds) || opened.linkedKeyIds.length === 0)
        argError("Invalid linked key ids");
    const own = opened.linkedKeyIds[opened.linkedKeyIds.length - 1];
    if (Array.isArray(known.retiredLinkKeyIds) && known.retiredLinkKeyIds.includes(own)) {
        return "retired";
    }
    const anchor = known.linkKeyId;
    // The last id is the file's own epoch; the anchor must be an earlier signer
    const signers = opened.linkedKeyIds.slice(0, -1);
    return typeof anchor === "string" && signers.includes(anchor) ? "new-linked" : "new-unlinked";
}

/**
 * Change credentials. ALWAYS rotates the DEK, so removed credentials (and old
 * passwords/keyfiles) cannot decrypt anything sealed afterwards. Recipients not
 * removed are re-encapsulated using their stored public keys. The given session
 * becomes invalid; seal the content with the returned session to persist.
 * Note: copies of the file sealed BEFORE the rekey stay readable by the old
 * credentials - that cannot be undone.
 */
export async function rekey(session: V3Session, options: RekeyOptions): Promise<V3Session> {
    const state = stateOf(session);
    if (typeof options !== "object" || options === null || !("password" in options)) {
        argError("Rekey requires an explicit password credential (or null for none)");
    }
    const { password, addRecipients = [], removeKids = [], writeLinks = false } = options;
    if (typeof writeLinks !== "boolean") argError("writeLinks must be a boolean");
    if (password !== null) validatePasswordCredential(password);
    validateRecipients(addRecipients);
    if (!Array.isArray(removeKids)) argError("removeKids must be an array");
    const recipientSlots = state.slots.filter(s => s.type === "xwing-d10");
    for (const kid of removeKids) {
        assertBytes(kid, KID_LENGTH, "Key id");
        if (!recipientSlots.some(s => constantTimeEqual(s.kid, kid))) argError("Unknown key id");
    }
    const kept: RecipientSpec[] = recipientSlots
        .map((slot, i) => ({ slot, publicKey: state.recipientKeys[i] }))
        .filter(({ slot }) => !removeKids.some(kid => constantTimeEqual(kid, slot.kid)))
        .map(({ slot, publicKey }) => ({ publicKey, role: slot.role }));
    const recipients = [...kept, ...addRecipients];
    validateRecipients(recipients);
    if (recipients.length + (password ? 1 : 0) > SLOTS_MAX) argError("Too many slots");
    const kdf = resolveKdf(password, options.kdf, state.kdf);
    const next = await buildState(
        state.fid,
        kdf,
        password,
        recipients,
        state.contentType,
        state.seq,
        state,
        writeLinks
    );
    LIVE_SESSIONS.delete(session);
    return newSession(next);
}

/** Authenticated list of recipients (key ids, roles, public keys). */
export function listRecipients(session: V3Session): RecipientInfo[] {
    const state = stateOf(session);
    return state.slots
        .filter(s => s.type === "xwing-d10")
        .map((slot, i) => ({
            kid: slot.kid.slice(),
            role: slot.role,
            publicKey: state.recipientKeys[i].slice()
        }));
}

/** Authenticated slot list of an opened session. */
export function describeSlots(session: V3Session): SlotInfo[] {
    return stateOf(session).slots.map(slot =>
        slot.role
            ? { type: slot.type, role: slot.role, kid: slot.kid.slice() }
            : { type: slot.type }
    );
}

/**
 * Read KDF parameters, slot types and content type WITHOUT credentials.
 * UNAUTHENTICATED: anyone with write access to the file controls these. Use
 * only for UI hints (e.g. "this vault needs a keyfile"), never for security
 * decisions.
 */
export function inspectContainer(data: Uint8Array): {
    kdf: KdfParams;
    slots: Array<{ type: SlotType; role?: RecipientRole }>;
    contentType: string;
    seq: number;
    fileId: string;
} {
    const { header } = parseContainer(data);
    return {
        kdf: { m: header.kdf.m, t: header.kdf.t, p: header.kdf.p },
        slots: header.slots.map(s => (s.role ? { type: s.type, role: s.role } : { type: s.type })),
        contentType: header.content.type,
        seq: header.seq,
        fileId: toBase64(header.fid)
    };
}

/**
 * @internal TESTING ONLY (vectors / revocation tests): read a session's DEK.
 * Not exported from the package entry point. Never use in production.
 */
export function __exportDEKForTesting(session: V3Session): Uint8Array {
    return stateOf(session).dek.slice();
}
