import { argon2idAsync } from "@noble/hashes/argon2.js";
import { KdfParams, KEY_LENGTH } from "./constants";
import { validateKdfParams } from "./header";
import { V3Error } from "./errors";

/**
 * Argon2id backend: must return the 32-byte raw tag for Argon2id v1.3
 * (RFC 9106) with memory `m` KiB, `t` passes and `p` lanes.
 */
export type Argon2idFunction = (
    password: Uint8Array,
    salt: Uint8Array,
    params: KdfParams
) => Promise<Uint8Array>;

let __implementation: Argon2idFunction | null = null;

/**
 * Override the Argon2id backend (e.g. hash-wasm on desktop, a native module
 * on mobile). Pass null to restore the default pure-JS implementation.
 * Any backend MUST pass the RFC 9106 and IOC3 test vectors.
 */
export function setArgon2idImplementation(fn: Argon2idFunction | null): void {
    __implementation = fn;
}

const nobleArgon2id: Argon2idFunction = (password, salt, { m, t, p }) =>
    argon2idAsync(password, salt, {
        m,
        t,
        p,
        dkLen: KEY_LENGTH,
        // allow the full bounded range (1 GiB) plus working overhead
        maxmem: m * 1024 + 64 * 1024 * 1024
    });

export async function deriveArgon2id(
    password: Uint8Array,
    salt: Uint8Array,
    params: KdfParams
): Promise<Uint8Array> {
    validateKdfParams(params);
    const fn = __implementation ?? nobleArgon2id;
    const output = await fn(password, salt, { m: params.m, t: params.t, p: params.p });
    if (!(output instanceof Uint8Array) || output.length !== KEY_LENGTH) {
        throw new V3Error("INVALID_ARGUMENT", "Argon2id backend returned an invalid result");
    }
    return output;
}
