import { argon2idAsync } from "@noble/hashes/argon2.js";
import { KdfParams, KEY_LENGTH } from "./constants";
import { constantTimeEqual, utf8 } from "./encoding";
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

const nobleArgon2id: Argon2idFunction = (password, salt, { m, t, p }) =>
    argon2idAsync(password, salt, {
        m,
        t,
        p,
        dkLen: KEY_LENGTH,
        // allow the full bounded range (1 GiB) plus working overhead
        maxmem: m * 1024 + 64 * 1024 * 1024
    });

let __implementation: Argon2idFunction = nobleArgon2id;

function fromHex(hex: string): Uint8Array {
    return new Uint8Array(hex.match(/../g).map(byte => parseInt(byte, 16)));
}

// Known answers at the minimum allowed parameters, cross-checked between
// @noble/hashes and hash-wasm. Each case varies exactly one input so a
// backend that ignores the password, salt or parallelism is rejected.
const SELF_TEST_PASSWORD = "iocane/3 argon2id self-test";
const SELF_TESTS: Array<{ password: string; saltByte: number; p: number; expected: string }> = [
    {
        password: SELF_TEST_PASSWORD,
        saltByte: 1,
        p: 1,
        expected: "232f886ea3f17a19e7dab69914bcca1e66ec5cc749e2f98879d15110fabf71f1"
    },
    {
        password: `${SELF_TEST_PASSWORD}!`,
        saltByte: 1,
        p: 1,
        expected: "eb8361504ee7d25ecbcfb47c89979561136448f7be81e244d98c203a8fe7184a"
    },
    {
        password: SELF_TEST_PASSWORD,
        saltByte: 2,
        p: 1,
        expected: "bf2bae59eae25e3a3271290b37f027602c9fd5f5277868006c6b0300ab82d8de"
    },
    {
        password: SELF_TEST_PASSWORD,
        saltByte: 1,
        p: 4,
        expected: "d8516f8f1da649c7b3b7a57a567cafefd3c2f65b5a1e03bee5a94f5258737056"
    }
];

/**
 * Install an Argon2id backend (e.g. hash-wasm on desktop, a native module on
 * mobile) after verifying it against known answers. Rejects (and keeps the
 * current backend) if any self-test fails. Pass null to restore the default
 * pure-JS implementation.
 */
export async function setArgon2idImplementation(fn: Argon2idFunction | null): Promise<void> {
    if (fn === null) {
        __implementation = nobleArgon2id;
        return;
    }
    if (typeof fn !== "function") {
        throw new V3Error("INVALID_ARGUMENT", "Argon2id backend must be a function");
    }
    for (const test of SELF_TESTS) {
        let output: Uint8Array;
        try {
            output = await fn(utf8(test.password), new Uint8Array(32).fill(test.saltByte), {
                m: 19456,
                t: 2,
                p: test.p
            });
        } catch (err) {
            throw new V3Error("INVALID_ARGUMENT", "Argon2id backend failed its self-test");
        }
        if (!(output instanceof Uint8Array) || !constantTimeEqual(output, fromHex(test.expected))) {
            throw new V3Error("INVALID_ARGUMENT", "Argon2id backend failed its self-test");
        }
    }
    __implementation = fn;
}

export async function deriveArgon2id(
    password: Uint8Array,
    salt: Uint8Array,
    params: KdfParams
): Promise<Uint8Array> {
    validateKdfParams(params);
    const output = await __implementation(password, salt, {
        m: params.m,
        t: params.t,
        p: params.p
    });
    if (!(output instanceof Uint8Array) || output.length !== KEY_LENGTH) {
        throw new V3Error("INVALID_ARGUMENT", "Argon2id backend returned an invalid result");
    }
    return output;
}

/**
 * @internal TESTING ONLY: install a backend without the self-test (used to
 * count or block calls in tests). Never use in production.
 */
export function __setArgon2idImplementationUncheckedForTesting(fn: Argon2idFunction | null): void {
    __implementation = fn ?? nobleArgon2id;
}
