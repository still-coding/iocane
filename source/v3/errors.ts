export type V3ErrorCode =
    /** Not an IOC3 container, malformed/non-canonical header, or a bound exceeded */
    | "INVALID_FORMAT"
    /** No slot could be opened with the provided credentials */
    | "WRONG_CREDENTIALS"
    /** A slot opened but the commitment or content authentication failed */
    | "CORRUPT"
    /** Invalid arguments passed by the caller (incl. stale/foreign sessions) */
    | "INVALID_ARGUMENT"
    /** The file's KDF parameters exceed the caller's `maxKdf`: ask the user first */
    | "KDF_LIMIT_EXCEEDED"
    /** A PasswordKey was used on a container with another KDF salt or parameters */
    | "KDF_MISMATCH"
    /** The container's content type differs from `expectedContentType` */
    | "UNEXPECTED_CONTENT_TYPE";

export class V3Error extends Error {
    readonly code: V3ErrorCode;

    constructor(code: V3ErrorCode, message: string) {
        super(message);
        this.name = "V3Error";
        this.code = code;
        Object.setPrototypeOf(this, V3Error.prototype);
    }
}
