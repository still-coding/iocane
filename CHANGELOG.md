# iocane changelog

## v6.0.0 (still-coding fork, `@still-coding/iocane`)
_2026-12-09_

 * **Breaking:** the Node adapter's `createEncryptStream` and `createDecryptStream` are removed. The legacy
   stream format passed plaintext on before the file was authenticated, and nothing in Buttercup used it.
   Use `encrypt`/`decrypt` (they authenticate before returning anything) or the v3 container API.
   Files written by the stream API are the same legacy binary format and still open with `decrypt`.
 * Dev: five stream-only test dependencies removed.

## v5.7.3 (still-coding fork, `@still-coding/iocane`)
_2026-12-09_

Legacy decrypt stream (`createDecryptStream`) only; the buffer API and v3 containers are unchanged.
Neither Buttercup app uses decrypt streams.

 * **Fix:** the round count from a file's header was not checked, so a crafted file could ask for billions
   of PBKDF2 rounds and hang the process. It now has the same 10,000,000-round limit as `decrypt`.
 * **Fix:** a header, border or footer size field was trusted (up to 4 GiB buffered). Header and footer are
   now limited to 64 KiB and the border to its fixed size.
 * **Fix:** decrypting a stream no longer changes the adapter's algorithm and round count for later
   encryptions; the file's values apply only to that decryption, as with `decrypt`.
 * **Fix** (5.7.2 regression): a decrypt stream that failed before its input ended raised a second,
   uncaught `AbortError` besides its `error` event.
 * README: decrypt streams emit plaintext before the file is authenticated; how to handle that.

## v5.7.2 (still-coding fork, `@still-coding/iocane`)
_2026-12-09_

 * **Fix** (also in earlier versions): a legacy decrypt stream (`createDecryptStream`) given a truncated or
   damaged file waited forever instead of failing. It now emits an error.
 * Dependencies: `duplexer` and `stream-each` (unmaintained since 2018/2020) replaced by Node's own
   `stream.Duplex.from` and async iteration. The package now depends only on the four `@noble` libraries.
 * Dev tooling: puppeteer 26, `prettier --check` instead of `prettier-check`, `npm audit fix`
   (0 advisories across all dependencies). Nothing in the published package changes from this.

## v5.7.1 (still-coding fork, `@still-coding/iocane`)
_2026-12-08_

 * **Fix:** the web build (`iocane/web`) of 5.7.0 could not create or rekey v3 containers: `createContainer`
   failed with "Password must be a non-empty string" for every password credential. The browser build's
   async transform mistranslated an `await` inside a `??` expression. The Node build was not affected.
   New browser tests run against the built bundle.

## v5.7.0 (still-coding fork, `@still-coding/iocane`)
_2026-12-08_

 * **Password keys** (spec v0.7, §4.12): `v3.derivePasswordKey(container, password)` and
   `v3.newPasswordKey(password, kdf)` return an opaque `PasswordKey`: one Argon2id run that opens, through the
   new `{ type: "password-key", key }` unlocker, and seals (`password: { key }` in `createContainer` and `rekey`)
   every container sharing its salt and parameters. A key for another salt fails with the new `KDF_MISMATCH`.
   Lets Buttercup seal its device record with the vault's own Argon2id cost (audit 2026-12-08, finding 1).
 * **Security** (audit 2026-12-08, finding 6): `KnownEpoch.retiredLinkKeyIds`. `assessOpenedEpoch` returns
   `"retired"` for a file whose link key id is listed, so an epoch the device skipped but saw named as an
   ancestor cannot be replayed.
 * **Security** (finding 13): legacy decrypt refuses PBKDF2 round counts outside 1..10,000,000 before deriving,
   and no longer leaves the payload's algorithm and round count on the adapter.
 * Node build uses the built-in `crypto.pbkdf2`; the `pbkdf2` package (and its `sha.js` / `cipher-base`
   advisories) is gone. CI actions pinned by commit, publish uses a fixed npm version.

## v5.6.0 (still-coding fork, `@still-coding/iocane`)
_2026-12-07_

 * **Security** (audit 2026-12-06, finding 2): **epoch links**, container format version 2 (spec v0.6, §4.11).
   Each key epoch has a hybrid Ed25519 + ML-DSA-65 link key derived from its data key; with
   `rekey(..., { writeLinks: true })` the old epoch signs the new one, and files carry the last 8 links.
   `openContainer` verifies the chain and reports `linkKeyId` / `linkedKeyIds`; the new
   `v3.assessOpenedEpoch(known, opened)` tells a linked rekey (`"new-linked"`) from a file forged from a
   recipient's public key (`"new-unlinked"`). The known-issue test is now a passing test.
 * Version-1 files are read and written as before; nothing writes version 2 unless asked
   (`writeLinks`), or the vault is already version 2. Readers older than 5.6.0 cannot open version 2.
 * New frozen vectors `test/fixtures/v3/vectors-v2.json`; the version-1 vectors are unchanged.

## v5.5.0 (still-coding fork, `@still-coding/iocane`)
_2026-12-07_

 * **Security** (audit 2026-12-06): key epochs. `OpenResult`, `SessionOpenResult` and `V3Session` expose
   `epochId`, which changes on every rekey, and `v3.assessKeyEpoch()` classifies it. Applications must refuse
   retired epochs: otherwise a removed recipient holding the old data key can replay the old password slot
   with a higher save counter (spec v0.5, §4.7).
 * **Security**: documented that `xwing-d10` slots don't authenticate the writer (a file can be forged from a
   recipient's public key). A new epoch opened via X-Wing must be confirmed by the user; header signatures are
   planned (§4.6, §9.9).
 * Test vectors carry `intermediates.epochId`.

## v5.4.1 (still-coding fork, `@still-coding/iocane`)
_2026-12-07_

 * First published release of the 5.4 line (5.4.0 was tagged but never published).
 * Releases are now staged on npm and need maintainer approval (passkey).

## v5.4.0 (still-coding fork, `@still-coding/iocane`)
_2026-12-07_

 * **New**: experimental `iocane/3` container format (`v3` namespace, node + web), spec v0.4 in
   `spec/FORMAT-v3.md`: Argon2id (self-tested pluggable backend, bounded parameters, device
   ceilings), a random DEK with key slots (password or password+keyfile, plus hybrid
   X25519+ML-KEM-768 `xwing-d10` recipients for devices and recovery keys),
   XChaCha20-Poly1305 with a canonical header as AAD, and an HMAC key commitment.
   `rekey` rotates the DEK on every credential change (real revocation), recipients are
   stored by public key, sessions are opaque, and an authenticated `seq` counter enables
   rollback warnings. Deterministic positive and negative vectors are in
   `test/fixtures/v3/vectors.json`.
   `openWithSession` re-opens newer saves of the same file without running the KDF,
   and `fileId` is exposed for per-vault rollback records.
 * Legacy (iocane/2 text, v5 binary) formats unchanged.

## v5.3.0 (still-coding fork, `@still-coding/iocane`)

 * **Security**: Reject truncated or malformed AES-GCM authentication tags (Node).
   Previously tags as short as 4 bytes were accepted (and non-hex characters
   silently truncated the tag), reducing forgery resistance from 2^128 to 2^32.
   All payloads written by iocane 1.x-5.x use 16-byte tags and remain readable.
 * Frozen legacy fixtures (text payloads from 1.0.2, 2.0.0, 3.0.0, 4.2.1, 5.2.0;
   binary from 5.2.0) with decrypt, wrong-password and tamper tests

## v5.2.0
_2023-12-09_

 * Dependency updates / audit

## v5.1.1
_2021-06-27_

 * Export symbols

## v5.1.0
_2021-06-27_

 * Exposed additional properties on adapter for:
   * Encryption
   * Decryption
   * Packing
   * Unpacking
   * IV generation
   * Salt generation

## v5.0.0
_2021-05-30_

 * Major upgrade:
   * Streams support
   * New API
   * New buffer/stream encryption method **(incompatible with previous versions)**

 * **Breaking Changes**:
   * New API
     * `createSession` -> `createAdapter`
     * `adapter.use(encMethod)` -> `adapter.setAlgorithm(encMethod)`
     * No method overrides (pending new structure)
     * _Check readme for usage_
   * Encrypted buffers from **v4** are **not compatible with v5** decryption, just as v5 encrypted buffers/streams are not compatible with v4 decryption.

## v4.2.1
_2021-05-18_

 * **Bugfix**:
   * New lines in encrypted payloads would cause decryption failures

## v4.2.0
_2020-10-04_

 * Export types

## v4.1.0
_2020-05-31_

 * `overridePBKDF2` session method for overriding the PBKDF2 implementation
 * Deprecated `overrideKeyDerivation`

## v4.0.0
_2020-01-30_

 * Data encryption and decryption, via buffers

## v3.0.0
_2020-01-01_

 * First-party **web version**
 * `deriveKey` override split into `deriveKey` (wrapper) and `pbkdf2`

## v2.0.0
_2019-12-16_

 * Migrate to TypeScript
 * Drop support for Node v6
 * Remove global `configure`
 * **Bugfix**:
   * Several payload parameters misnamed, such as `mode` instead of `method`

## v1.0.2
_2018-10-09_

 * Update dependencies (detected vulnerabilities)

## v1.0.1
_2018-09-11_

 * Re-release to fix latest version

## **1.0.0** (1.0.0-rc1, 1.0.0-rc2)
_2018-04-02_

 * New, simpler API
   * Easier overriding of crypto methods
 * AES-GCM support
 * Global configuration with session-level overrides (eg. key derivation rounds)
 * Increased salt entropy (base64)
 * Dropped features
   * Encryption using key files has been removed

## 0.10.2
_2018-05-27_

 * Future proofing

## 0.10.1
_2017-11-17_

**Security update**

 * [#21 Fix for `debug` package vulnerability](https://github.com/perry-mitchell/iocane/pull/21) (as described in the security issue [here](https://nodesecurity.io/advisories/534))

## 0.10.0
_2017-09-03_

 * Overrides for salt and IV generation

## 0.9.0
_2017-08-28_

 * Core encryption methods now async

## 0.8.0
_2017-08-24_

 * Add support for overriding built in encryption and decryption methods

## 0.7.0
_2017-04-27_

 * Add support for configuring PBKDF2 round boundaries externally

## 0.6.0
_2017-03-06_

 * Increase PBKDF2 rounds to 200-250k

## 0.5.0

 * [Debug](https://github.com/visionmedia/debug) support
 * Improved error message when decrypting with wrong password
