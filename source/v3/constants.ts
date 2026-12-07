// iocane/3 constants - see spec/FORMAT-v3.md

export const MAGIC = new Uint8Array([0x49, 0x4f, 0x43, 0x33]); // "IOC3"
export const FORMAT_VERSION = 0x01;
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
export const SLOTS_MAX = 16;
export const EPOCH_ID_LENGTH = 16;
export const CONTENT_TYPE_MAX_LENGTH = 64;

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
