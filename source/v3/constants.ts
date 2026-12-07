// iocane/3 constants - see spec/FORMAT-v3.md

export const MAGIC = new Uint8Array([0x49, 0x4f, 0x43, 0x33]); // "IOC3"
/** Version 1: no epoch links. Still read, and written until links are asked for */
export const FORMAT_VERSION = 0x01;
/** Version 2: the header carries epoch links (spec §4.11) */
export const FORMAT_VERSION_LINKS = 0x02;
export type FormatVersion = typeof FORMAT_VERSION | typeof FORMAT_VERSION_LINKS;
export const PREAMBLE_LENGTH = 9; // magic(4) + version(1) + header_len(4)

export const KEY_LENGTH = 32;
export const NONCE_LENGTH = 24;
export const TAG_LENGTH = 16;
export const COMMIT_LENGTH = 32;
export const FID_LENGTH = 16;
export const SALT_LENGTH = 32;
export const KID_LENGTH = 8;
export const WRAPPED_LENGTH = KEY_LENGTH + TAG_LENGTH;
export const XWING_PUBLIC_KEY_LENGTH = 1216;
export const XWING_SECRET_KEY_LENGTH = 32;
export const XWING_CIPHERTEXT_LENGTH = 1120;

export const HEADER_MAX_LENGTH = 65536;
export const HEADER_MAX_LENGTH_LINKS = 131072;
export const SLOTS_MAX = 16;
export const EPOCH_ID_LENGTH = 16;
export const CONTENT_TYPE_MAX_LENGTH = 64;

// Epoch links (spec §4.11): Ed25519 + ML-DSA-65, both required
export const LINKS_MAX = 8;
export const ED25519_PUBLIC_KEY_LENGTH = 32;
export const ED25519_SIGNATURE_LENGTH = 64;
export const ML_DSA_65_PUBLIC_KEY_LENGTH = 1952;
export const ML_DSA_65_SIGNATURE_LENGTH = 3309;
export const LINK_PUBLIC_KEY_LENGTH = ED25519_PUBLIC_KEY_LENGTH + ML_DSA_65_PUBLIC_KEY_LENGTH;
export const LINK_SIGNATURE_LENGTH = ED25519_SIGNATURE_LENGTH + ML_DSA_65_SIGNATURE_LENGTH;
export const LINK_KEY_ID_LENGTH = 16;

export interface KdfParams {
    /** Memory in KiB */
    m: number;
    /** Iterations */
    t: number;
    /** Parallelism */
    p: number;
}

export const KDF_BOUNDS = {
    m: { min: 19456, max: 1048576 },
    t: { min: 2, max: 16 },
    p: { min: 1, max: 8 }
} as const;

export const ARGON2_PROFILES: Record<"standard" | "mobile", KdfParams> = {
    standard: { m: 262144, t: 3, p: 4 },
    mobile: { m: 65536, t: 3, p: 4 }
};

export type SlotType = "password" | "password+keyfile" | "xwing-d10";
export const SLOT_TYPES: ReadonlyArray<SlotType> = ["password", "password+keyfile", "xwing-d10"];

/** Role of an X-Wing recipient slot: a device key pair, or a printed recovery key */
export type RecipientRole = "device" | "recovery";
export const RECIPIENT_ROLES: ReadonlyArray<RecipientRole> = ["device", "recovery"];

/**
 * Suggested per-device ceilings for KDF parameters read from a file. Pass as
 * `maxKdf` to openContainer; anything above requires user confirmation.
 */
export const DEVICE_KDF_LIMITS: Record<"mobile" | "desktop", KdfParams> = {
    mobile: { m: 262144, t: 4, p: 8 },
    desktop: { m: 1048576, t: 8, p: 8 }
};

export const LABEL_PREFIX = "iocane/3 ";
