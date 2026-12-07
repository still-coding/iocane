import {
    COMMIT_LENGTH,
    CONTENT_TYPE_MAX_LENGTH,
    FID_LENGTH,
    FORMAT_VERSION,
    FORMAT_VERSION_LINKS,
    FormatVersion,
    HEADER_MAX_LENGTH,
    HEADER_MAX_LENGTH_LINKS,
    KDF_BOUNDS,
    KdfParams,
    KID_LENGTH,
    LINK_PUBLIC_KEY_LENGTH,
    LINK_SIGNATURE_LENGTH,
    LINKS_MAX,
    MAGIC,
    NONCE_LENGTH,
    PREAMBLE_LENGTH,
    SALT_LENGTH,
    SLOTS_MAX,
    SLOT_TYPES,
    SlotType,
    RECIPIENT_ROLES,
    RecipientRole,
    XWING_PUBLIC_KEY_LENGTH,
    TAG_LENGTH,
    WRAPPED_LENGTH,
    XWING_CIPHERTEXT_LENGTH
} from "./constants";
import {
    concatBytes,
    constantTimeEqual,
    fromBase64,
    fromUtf8,
    readU32be,
    toBase64,
    u32be,
    utf8
} from "./encoding";
import { V3Error } from "./errors";
import type { LinkRecord } from "./links";

export interface SlotRecord {
    type: SlotType;
    nonce: Uint8Array;
    wrapped: Uint8Array;
    /** xwing-d10 only */
    role?: RecipientRole;
    /** xwing-d10 only: per-file key id */
    kid?: Uint8Array;
    /** xwing-d10 only: X-Wing ciphertext */
    ct?: Uint8Array;
}

export interface Header {
    /** Container format version (default 1); version 2 carries `links` */
    version?: FormatVersion;
    fid: Uint8Array;
    /** Save counter: authenticated, incremented on every seal (rollback detection) */
    seq: number;
    kdf: KdfParams & { salt: Uint8Array };
    slots: SlotRecord[];
    /** Recipient public keys, encrypted under a DEK-derived key (§4.5) */
    rcpt: { nonce: Uint8Array; ct: Uint8Array };
    /** Version 2 only: epoch links, oldest first (spec §4.11) */
    links?: LinkRecord[];
    nonce: Uint8Array;
    content: { type: string };
}

export interface ParsedContainer {
    /** magic ‖ version ‖ header_len ‖ header — exactly as read */
    H: Uint8Array;
    header: Header;
    commit: Uint8Array;
    ciphertext: Uint8Array;
}

const TOP_KEYS: Record<FormatVersion, string[]> = {
    [FORMAT_VERSION]: ["fid", "seq", "kdf", "slots", "rcpt", "nonce", "content"],
    [FORMAT_VERSION_LINKS]: ["fid", "seq", "kdf", "slots", "rcpt", "links", "nonce", "content"]
};
const LINK_KEYS = ["pk", "sig"];
const RCPT_KEYS = ["nonce", "ct"];
const KDF_KEYS = ["alg", "m", "t", "p", "salt"];
const CONTENT_KEYS = ["type"];
const SLOT_KEYS: Record<SlotType, string[]> = {
    password: ["type", "nonce", "wrapped"],
    "password+keyfile": ["type", "nonce", "wrapped"],
    "xwing-d10": ["type", "role", "kid", "ct", "nonce", "wrapped"]
};

/** content.type: 1-64 printable ASCII characters, no spaces */
export const CONTENT_TYPE_PATTERN = new RegExp(
    // printable ASCII except '"' and '\\' so the canonical JSON never needs escapes
    `^[\\x21\\x23-\\x5b\\x5d-\\x7e]{1,${CONTENT_TYPE_MAX_LENGTH}}$`
);

function invalid(message: string): never {
    throw new V3Error("INVALID_FORMAT", message);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertExactKeys(obj: Record<string, unknown>, allowed: string[], where: string): void {
    const keys = Object.keys(obj);
    for (const key of keys) {
        if (!allowed.includes(key)) invalid(`Unknown key in ${where}: ${key}`);
    }
    for (const key of allowed) {
        if (!(key in obj)) invalid(`Missing key in ${where}: ${key}`);
    }
}

function boundedInt(value: unknown, min: number, max: number, name: string): number {
    if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
        invalid(`Parameter out of bounds: ${name}`);
    }
    return value;
}

export function validateKdfParams(params: KdfParams): void {
    boundedInt(params.m, KDF_BOUNDS.m.min, KDF_BOUNDS.m.max, "kdf.m");
    boundedInt(params.t, KDF_BOUNDS.t.min, KDF_BOUNDS.t.max, "kdf.t");
    boundedInt(params.p, KDF_BOUNDS.p.min, KDF_BOUNDS.p.max, "kdf.p");
}

export function validateSlotTypes(
    types: SlotType[],
    code: "INVALID_FORMAT" | "INVALID_ARGUMENT" = "INVALID_FORMAT"
): void {
    if (types.length < 1 || types.length > SLOTS_MAX) {
        throw new V3Error(code, "Invalid slot count");
    }
    const passwordSlots = types.filter(t => t === "password" || t === "password+keyfile").length;
    if (passwordSlots > 1) {
        throw new V3Error(code, "A vault can have at most one password-based slot");
    }
}

function parseSlot(raw: unknown): SlotRecord {
    if (!isPlainObject(raw)) invalid("Invalid slot");
    const type = raw.type as SlotType;
    if (typeof type !== "string" || !SLOT_TYPES.includes(type)) invalid("Unknown slot type");
    assertExactKeys(raw, SLOT_KEYS[type], "slot");
    const slot: SlotRecord = {
        type,
        nonce: fromBase64(raw.nonce, NONCE_LENGTH),
        wrapped: fromBase64(raw.wrapped, WRAPPED_LENGTH)
    };
    if (type === "xwing-d10") {
        if (!RECIPIENT_ROLES.includes(raw.role as RecipientRole)) invalid("Unknown recipient role");
        slot.role = raw.role as RecipientRole;
        slot.kid = fromBase64(raw.kid, KID_LENGTH);
        slot.ct = fromBase64(raw.ct, XWING_CIPHERTEXT_LENGTH);
    }
    return slot;
}

function parseLink(raw: unknown): LinkRecord {
    if (!isPlainObject(raw)) invalid("Invalid link");
    assertExactKeys(raw, LINK_KEYS, "link");
    return {
        pk: fromBase64(raw.pk, LINK_PUBLIC_KEY_LENGTH),
        sig: fromBase64(raw.sig, LINK_SIGNATURE_LENGTH)
    };
}

function parseHeaderJSON(headerBytes: Uint8Array, version: FormatVersion): Header {
    let raw: unknown;
    try {
        raw = JSON.parse(fromUtf8(headerBytes));
    } catch (err) {
        invalid("Header is not valid UTF-8 JSON");
    }
    if (!isPlainObject(raw)) invalid("Header is not an object");
    assertExactKeys(raw, TOP_KEYS[version], "header");
    // kdf
    if (!isPlainObject(raw.kdf)) invalid("Invalid kdf");
    assertExactKeys(raw.kdf, KDF_KEYS, "kdf");
    if (raw.kdf.alg !== "argon2id") invalid("Unsupported kdf");
    const kdf = {
        m: raw.kdf.m as number,
        t: raw.kdf.t as number,
        p: raw.kdf.p as number,
        salt: fromBase64(raw.kdf.salt, SALT_LENGTH)
    };
    validateKdfParams(kdf);
    // slots
    if (!Array.isArray(raw.slots)) invalid("Invalid slots");
    if (raw.slots.length < 1 || raw.slots.length > SLOTS_MAX) invalid("Invalid slot count");
    const slots = raw.slots.map(parseSlot);
    validateSlotTypes(slots.map(s => s.type));
    // rcpt: encrypted list of recipient public keys (one per xwing-d10 slot)
    if (!isPlainObject(raw.rcpt)) invalid("Invalid rcpt");
    assertExactKeys(raw.rcpt, RCPT_KEYS, "rcpt");
    const recipientCount = slots.filter(s => s.type === "xwing-d10").length;
    const rcpt = {
        nonce: fromBase64(raw.rcpt.nonce, NONCE_LENGTH),
        ct: fromBase64(raw.rcpt.ct, recipientCount * XWING_PUBLIC_KEY_LENGTH + TAG_LENGTH)
    };
    // links (version 2)
    let links: LinkRecord[] | undefined;
    if (version === FORMAT_VERSION_LINKS) {
        if (!Array.isArray(raw.links)) invalid("Invalid links");
        if (raw.links.length > LINKS_MAX) invalid("Parameter out of bounds: links");
        links = raw.links.map(parseLink);
    }
    // content
    if (!isPlainObject(raw.content)) invalid("Invalid content");
    assertExactKeys(raw.content, CONTENT_KEYS, "content");
    const contentType = raw.content.type;
    if (typeof contentType !== "string" || !CONTENT_TYPE_PATTERN.test(contentType)) {
        invalid("Invalid content type");
    }
    return {
        version,
        fid: fromBase64(raw.fid, FID_LENGTH),
        seq: boundedInt(raw.seq, 0, Number.MAX_SAFE_INTEGER, "seq"),
        kdf,
        slots,
        rcpt,
        ...(links ? { links } : {}),
        nonce: fromBase64(raw.nonce, NONCE_LENGTH),
        content: { type: contentType }
    };
}

function isKnownVersion(version: number): version is FormatVersion {
    return version === FORMAT_VERSION || version === FORMAT_VERSION_LINKS;
}

function maxHeaderLength(version: FormatVersion): number {
    return version === FORMAT_VERSION_LINKS ? HEADER_MAX_LENGTH_LINKS : HEADER_MAX_LENGTH;
}

/** Magic + a known version byte (0x01/0x02 never occur in legacy base64 text payloads). */
export function isV3Container(data: Uint8Array): boolean {
    if (!(data instanceof Uint8Array) || data.length < PREAMBLE_LENGTH) return false;
    for (let i = 0; i < MAGIC.length; i += 1) {
        if (data[i] !== MAGIC[i]) return false;
    }
    return isKnownVersion(data[4]);
}

export function parseContainer(data: Uint8Array): ParsedContainer {
    if (!(data instanceof Uint8Array)) invalid("Container must be bytes");
    if (data.length < PREAMBLE_LENGTH || !MAGIC.every((b, i) => data[i] === b)) {
        invalid("Not an iocane/3 container");
    }
    const version = data[4];
    if (!isKnownVersion(version)) invalid("Unsupported iocane/3 format version");
    const headerLength = readU32be(data, 5);
    if (headerLength < 1 || headerLength > maxHeaderLength(version)) {
        invalid("Invalid header length");
    }
    const headerEnd = PREAMBLE_LENGTH + headerLength;
    if (data.length < headerEnd + COMMIT_LENGTH + TAG_LENGTH) invalid("Container truncated");
    const header = parseHeaderJSON(data.subarray(PREAMBLE_LENGTH, headerEnd), version);
    // Canonical form: the header must be byte-identical to what buildH() emits.
    // Removes all JSON ambiguity (duplicate keys, BOM, whitespace, number
    // spellings, escapes) so every implementation reads the same fields.
    if (!constantTimeEqual(buildH(header), data.subarray(0, headerEnd))) {
        invalid("Header is not in canonical form");
    }
    return {
        H: data.slice(0, headerEnd),
        header,
        commit: data.slice(headerEnd, headerEnd + COMMIT_LENGTH),
        ciphertext: data.slice(headerEnd + COMMIT_LENGTH)
    };
}

function slotToJSON(slot: SlotRecord): Record<string, string> {
    const out: Record<string, string> = { type: slot.type };
    if (slot.role) out.role = slot.role;
    if (slot.kid) out.kid = toBase64(slot.kid);
    if (slot.ct) out.ct = toBase64(slot.ct);
    out.nonce = toBase64(slot.nonce);
    out.wrapped = toBase64(slot.wrapped);
    return out;
}

/** Serialise a header and build H = magic ‖ version ‖ header_len ‖ header. */
export function buildH(header: Header): Uint8Array {
    const version = header.version ?? FORMAT_VERSION;
    if (!isKnownVersion(version)) throw new V3Error("INVALID_ARGUMENT", "Unknown format version");
    const hasLinks = version === FORMAT_VERSION_LINKS;
    if (hasLinks !== Array.isArray(header.links)) {
        throw new V3Error("INVALID_ARGUMENT", "Links belong in format version 2 headers only");
    }
    if (hasLinks && header.links.length > LINKS_MAX) {
        throw new V3Error("INVALID_ARGUMENT", "Too many epoch links");
    }
    const json = JSON.stringify({
        fid: toBase64(header.fid),
        seq: header.seq,
        kdf: {
            alg: "argon2id",
            m: header.kdf.m,
            t: header.kdf.t,
            p: header.kdf.p,
            salt: toBase64(header.kdf.salt)
        },
        slots: header.slots.map(slotToJSON),
        rcpt: { nonce: toBase64(header.rcpt.nonce), ct: toBase64(header.rcpt.ct) },
        ...(hasLinks
            ? { links: header.links.map(l => ({ pk: toBase64(l.pk), sig: toBase64(l.sig) })) }
            : {}),
        nonce: toBase64(header.nonce),
        content: { type: header.content.type }
    });
    const headerBytes = utf8(json);
    if (headerBytes.length > maxHeaderLength(version)) {
        throw new V3Error("INVALID_ARGUMENT", "Header too large");
    }
    return concatBytes(MAGIC, new Uint8Array([version]), u32be(headerBytes.length), headerBytes);
}
