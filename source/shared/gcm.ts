/**
 * AES-GCM authentication tag length in bytes. Every iocane release has
 * written full 128-bit tags, so anything shorter is rejected: Node otherwise
 * accepts truncated tags (down to 4 bytes), which weakens forgery resistance.
 */
export const GCM_TAG_LENGTH_BYTES = 16;

const TAG_HEX_PATTERN = new RegExp(`^[0-9a-fA-F]{${GCM_TAG_LENGTH_BYTES * 2}}$`);

/**
 * Strictly parse a hex-encoded GCM tag (Buffer.from(..., "hex") silently
 * truncates at the first invalid character, so validate first).
 */
export function parseGCMTag(tagHex: string): Buffer {
    if (typeof tagHex !== "string" || !TAG_HEX_PATTERN.test(tagHex)) {
        throw new Error("Authentication failed while decrypting content: invalid tag");
    }
    return Buffer.from(tagHex, "hex");
}
