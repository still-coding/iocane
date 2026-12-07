import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
    ED25519_PUBLIC_KEY_LENGTH,
    ED25519_SIGNATURE_LENGTH,
    LINK_KEY_ID_LENGTH,
    LINK_PUBLIC_KEY_LENGTH,
    LINK_SIGNATURE_LENGTH,
    LINKS_MAX
} from "./constants";
import { concatBytes, constantTimeEqual } from "./encoding";
import { derive, label, randomBytes } from "./keys";

// Epoch links (spec §4.11). Each key epoch has a hybrid signing key derived
// from its DEK; a rekey signs the next epoch's public key with the previous
// one. Readers verify the whole chain and report the link key ids on it.

export interface LinkRecord {
    /** Link public key of the signing (older) epoch: Ed25519 ‖ ML-DSA-65 */
    pk: Uint8Array;
    /** Ed25519 ‖ ML-DSA-65 signature over the next epoch's link public key */
    sig: Uint8Array;
}

interface LinkKeyPair {
    publicKey: Uint8Array;
    edSecret: Uint8Array;
    dsaSecret: Uint8Array;
}

function linkKeyPair(dek: Uint8Array, fid: Uint8Array): LinkKeyPair {
    const edSecret = derive(dek, fid, label("link ed25519"));
    const dsa = ml_dsa65.keygen(derive(dek, fid, label("link ml-dsa-65")));
    return {
        publicKey: concatBytes(ed25519.getPublicKey(edSecret), dsa.publicKey),
        edSecret,
        dsaSecret: dsa.secretKey
    };
}

export function linkPublicKeyOf(dek: Uint8Array, fid: Uint8Array): Uint8Array {
    return linkKeyPair(dek, fid).publicKey;
}

export function linkKeyIdOf(linkPublicKey: Uint8Array): Uint8Array {
    return sha256(concatBytes(label("link key"), linkPublicKey)).slice(0, LINK_KEY_ID_LENGTH);
}

function linkMessage(fid: Uint8Array, target: Uint8Array): Uint8Array {
    return concatBytes(label("epoch link"), fid, target);
}

/** The link a rekey appends: the old epoch's key signs the new epoch's key. */
export function makeLink(
    oldDEK: Uint8Array,
    fid: Uint8Array,
    newPublicKey: Uint8Array
): LinkRecord {
    const signer = linkKeyPair(oldDEK, fid);
    const message = linkMessage(fid, newPublicKey);
    const sig = concatBytes(
        ed25519.sign(message, signer.edSecret),
        // Hedged signing; the entropy comes from the (test-overridable) random source
        ml_dsa65.sign(message, signer.dsaSecret, { extraEntropy: randomBytes(32) })
    );
    return { pk: signer.publicKey, sig };
}

function verifyLink(link: LinkRecord, fid: Uint8Array, target: Uint8Array): boolean {
    if (link.pk.length !== LINK_PUBLIC_KEY_LENGTH || link.sig.length !== LINK_SIGNATURE_LENGTH) {
        return false;
    }
    const message = linkMessage(fid, target);
    try {
        // Both halves must verify (no short-circuit on the result)
        const edOk = ed25519.verify(
            link.sig.subarray(0, ED25519_SIGNATURE_LENGTH),
            message,
            link.pk.subarray(0, ED25519_PUBLIC_KEY_LENGTH)
        );
        const dsaOk = ml_dsa65.verify(
            link.sig.subarray(ED25519_SIGNATURE_LENGTH),
            message,
            link.pk.subarray(ED25519_PUBLIC_KEY_LENGTH)
        );
        return edOk && dsaOk;
    } catch (err) {
        return false;
    }
}

/**
 * Verify a chain ending at the current epoch's link public key. Returns the
 * link key ids on it, oldest first, ending with the current one; null if any
 * link fails.
 */
export function verifyLinkChain(
    links: LinkRecord[],
    fid: Uint8Array,
    currentPublicKey: Uint8Array
): Uint8Array[] | null {
    if (links.length > LINKS_MAX) return null;
    for (let i = links.length - 1; i >= 0; i -= 1) {
        const target = i === links.length - 1 ? currentPublicKey : links[i + 1].pk;
        if (!verifyLink(links[i], fid, target)) return null;
    }
    return [...links.map(link => linkKeyIdOf(link.pk)), linkKeyIdOf(currentPublicKey)];
}

export function sameLinks(a: LinkRecord[], b: LinkRecord[]): boolean {
    return (
        a.length === b.length &&
        a.every(
            (link, i) =>
                constantTimeEqual(link.pk, b[i].pk) && constantTimeEqual(link.sig, b[i].sig)
        )
    );
}
