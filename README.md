# iocane (ButtercuPQ fork)

**The encryption library behind [ButtercuPQ](https://github.com/still-coding/buttercupq-desktop): a hardened, actively maintained fork of [perry-mitchell/iocane](https://github.com/perry-mitchell/iocane), published as [`@still-coding/iocane`](https://www.npmjs.com/package/@still-coding/iocane).**

![iocane](https://raw.githubusercontent.com/perry-mitchell/iocane/master/iocane_header.jpg)

A powerful and easy-to-use **text** and **data** encryption library for **NodeJS** and the **web**.

[![npm version](https://img.shields.io/npm/v/@still-coding/iocane.svg)](https://www.npmjs.com/package/@still-coding/iocane)

## In honour of the original

iocane was written by [Perry Mitchell](https://github.com/perry-mitchell) for the [Buttercup](https://github.com/buttercup) password manager, which he created with Sallar Kaboli. Buttercup [has ended](https://gist.github.com/perry-mitchell/43ebfcec4d874b77a704be1d4f2262e6); this fork keeps iocane alive for ButtercuPQ, its post-quantum hardened successor. The legacy format and API are his design and stay fully compatible with upstream iocane 1.x–5.x.

This is an independent fork, not affiliated with or endorsed by the original author. Please report problems [here](https://github.com/still-coding/iocane/issues).

## What this fork adds

* **iocane/3** ([spec](spec/FORMAT-v3.md)): Argon2id key derivation, XChaCha20-Poly1305, key slots for passwords, keyfiles and hybrid post-quantum recipients (X-Wing: X25519 + ML-KEM-768), signed key epochs, and bounds on attacker-controlled parameters. Described [below](#iocane3-experimental-fork-only).
* **Security fixes** from independent audits (see the [CHANGELOG](CHANGELOG.md)), and current, non-deprecated dependencies.
* **Removed**: the legacy streaming API (v6.0.0), which released plaintext before authentication.

## About

iocane makes text and data encryption and decryption easy by bundling all the complicated processes into one succinct library. Encrypt and decrypt **strings** and **buffers** easily by using iocane's encryption format - string->string / buffer->buffer. 

This library uses "sessions" for encryption and decryption. A session describes one encryption/decryption action, and can also have options be further overridden at the time of execution. Check the examples below for a better idea of how this process works.

iocane works in the browser, too. Both a **node version** and a **web version** are available:

```javascript
const iocane = require("iocane"); // node
```

```javascript
import * as iocane from "iocane/web" // web
```

### Features

**iocane** by default boasts the following features:

 * AES-CBC / AES-GCM encryption:
   * Text
   * Buffers
 * 256bit keys
 * PBKDF2 key derivation (with 250k/custom iterations)
 * 35KB minified web version (10KB gzipped)
 * Overridable encryption/derivation/packing functionality to allow for adaptation to yet-unsupported environments

## Installation

Install `iocane` as a dependency using `npm`:

```shell
npm install iocane@npm:@still-coding/iocane
```

## Usage

**iocane** can be easily used to encrypt text:

```typescript
import { createAdapter } from "iocane";

createAdapter()
    .encrypt("some secret text", "myPassword")
    .then(encryptedString => {
        // do something with the encrypted text
    });
```

Decryption is even simpler, as instructions on _how_ to decrypt the payload is included in the payload itself:

```typescript
import { createAdapter } from "iocane";

createAdapter()
    .decrypt(encryptedString, "myPassword")
    .then(decryptedString => {
        // ...
    });
```

During encryption, you can override a variety of options:

```typescript
import { EncryptionAlgorithm, createAdapter } from "iocane";

const encrypted = await createAdapter()
    .setAlgorithm(EncryptionAlgorithm.GCM) // use GCM encryption
    .setDerivationRounds(300000)
    .encrypt(target, password);
```

Each cryptographic function can be overridden by simply replacing it on the adapter

```typescript
import { createAdapter } from "iocane";

const adapter = createAdapter();
adapter.deriveKey = async (password: string, salt: string) => { /* ... */ };

await adapter.encrypt(/* ... */);
```

_Note that the default encryption mode is `EncryptionAlgorithm.CBC` (AES-CBC encryption)._

### Encrypting and decrypting data buffers

Iocane can handle buffers the same way it handles strings - just pass them into the same encrypt/decrypt functions:

```typescript
import { createAdapter } from "iocane";
import fs from "fs";

createAdapter()
    .setAlgorithm(EncryptionAlgorithm.CBC)
    .encrypt(fs.readFileSync("./test.bin"), "passw0rd")
    .then(data => fs.writeFileSync("./test.bin.enc", data));
```

_The same can be performed on the web, with array buffers in place of standard buffers._

### Web usage

When building a project for the web, make sure to use the web-based version of iocane. Bundling the node version will create super-large bundles and result in slow encryption and decryption. iocane for the web uses UMD so it can be imported or simply loaded straight in the browser as a `<script>`.

If you load iocane directly in the browser, it will create a global namespace at `window.iocane` (eg. `window.iocane.createAdapter`).

## Supported environments

This fork is tested on current Node.js (20 and later), Electron and React Native. Older Node versions were supported by upstream releases.

iocane is used in the browser as well - it works everywhere that `SubtleCrypto`, `ArrayBuffer` and `Promise` are available.

_Note: iocane is written in TypeScript, though versions before v2 were written in JavaScript._

## Buttercup and ButtercuPQ

iocane was originally part of the [Buttercup](https://github.com/buttercup) suite. This fork is maintained for [ButtercuPQ](https://github.com/still-coding/buttercupq-core), and its platforms (Node.js, Electron, React Native) are the ones it is tested on.

## iocane/3 (experimental, fork only)

A new container format with a memory-hard KDF and key slots, designed to stay safe once quantum computers arrive. The spec is in [spec/FORMAT-v3.md](spec/FORMAT-v3.md). It lives under the `v3` namespace, and the legacy API above is unchanged:

```javascript
const { v3 } = require("@still-coding/iocane");

const recovery = v3.generateRecoveryKey(); // show recovery.encoded to the user once
const phone = v3.generateXWingKeyPair(); // secretKey stays on the phone
const { data, session } = await v3.createContainer(plaintextBytes, {
    password: { password: "correct horse battery staple" },
    recipients: [
        { publicKey: recovery.publicKey, role: "recovery" },
        { publicKey: phone.publicKey, role: "device" }
    ],
    kdf: v3.ARGON2_PROFILES.standard
});

// Open (refuses hostile KDF parameters before running Argon2)
const opened = await v3.openContainer(
    data,
    { type: "password", password: "correct horse battery staple" },
    { maxKdf: v3.DEVICE_KDF_LIMITS.desktop, expectedContentType: "buttercup-vault" }
);
// opened.seq / opened.fileId: remember the highest seq per fileId and warn if it goes down
// Key epochs (see "Key epochs" below): known = { current, retired, linkKeyId } for this fileId
const verdict = v3.assessOpenedEpoch(knownEpochs[opened.fileId], opened);
if (verdict === "retired") throw new Error("Replayed old key epoch");
if (verdict === "new-unlinked" && opened.unlockedWith.type !== "password") {
    throw new Error("Unverified rekey: unlock with the password");
}
// Accepting: pin opened.epochId and opened.linkKeyId, retire the previous epoch

const next = v3.sealWithSession(opened.session, updatedBytes); // re-save without Argon2

// Revoke the phone and change the password: rotates the data key.
// Retire the old epoch and make rekeyed.epochId current before writing.
const phoneKid = v3.listRecipients(opened.session).find(r => r.role === "device").kid;
// writeLinks: link the new epoch to this one (format version 2, see below)
const rekeyed = await v3.rekey(opened.session, {
    password: { password: "new password" },
    removeKids: [phoneKid],
    writeLinks: true
});
const revoked = v3.sealWithSession(rekeyed, updatedBytes);

// Recovery: the printed key unlocks without the password
await v3.openContainer(revoked, { type: "xwing-d10", secretKey: v3.decodeRecoveryKey(recovery.encoded) });
```

### Key epochs and what revocation protects

Every `rekey` makes a new data key, and with it a new key epoch (`epochId`). Revocation only holds on devices that keep, per `fileId`, the current epoch and the retired ones, and refuse retired epochs (`assessKeyEpoch` returns `"retired"`). Otherwise a removed recipient that kept the old data key can serve an old-epoch file with a higher save counter, and the victim would go back to the old key. A device that never saw the rekey can't detect this.

**X-Wing slots (`xwing-d10`) don't authenticate who wrote the file.** A slot can be built from the recipient's public key alone, and every past member of the vault knows those keys. A forged file always has a **new** epoch, and **epoch links** tell it apart from a real rekey:

- Every epoch has a link key (Ed25519 + ML-DSA-65) derived from its data key. With `writeLinks: true`, a rekey signs the new epoch's link key with the old one and the file becomes format version 2, which carries the last 8 links. Once a vault is version 2 it keeps linking.
- `openContainer` verifies the whole chain (any bad signature is `CORRUPT`) and reports `linkKeyId` and `linkedKeyIds`. `linkKeyId` exists for version-1 files too, so pin it now.
- `assessOpenedEpoch(known, opened)` returns `"new-linked"` when the chain reaches the link key you pinned, and `"new-unlinked"` otherwise. Refuse an unlinked new epoch opened through a device or recovery key, and ask for the password instead. A file opened with a password is fine: a password slot can't be made without the password.

Limits: a device with nothing pinned for the file (first open, e.g. recovery on a new phone) has no anchor, so ask the user. A removed member can still link from an epoch they were in; devices that saw their removal refuse that, devices that didn't can't tell. A device that missed more than 8 rekeys must re-anchor with the password.

Only readers from 5.6.0 open version 2: update every app that reads a vault before any of them writes links.

**Retire skipped epochs too.** Each time you accept a chain, add its ancestors (`linkedKeyIds` without the last) and the link key id of the epoch you retire to `retiredLinkKeyIds`; `assessOpenedEpoch` then refuses an epoch this device never opened but has seen superseded. Version-1 vaults have no chain to learn from, so write links before any rekey that keeps the password.

### Password keys: one Argon2 run for several containers

```js
const key = await v3.derivePasswordKey(vaultBytes, password);              // the only Argon2id run
const vault = await v3.openContainer(vaultBytes, { type: "password-key", key });
const { data: record } = await v3.createContainer(recordBytes, {
    password: { key },                                                     // same salt and parameters
    contentType: "buttercup-source-record"
});
key.destroy();
```

A `PasswordKey` opens and seals every container whose header uses its salt and KDF parameters; for any other it throws `KDF_MISMATCH` (derive a new key then). Each container still has its own key-encryption key (spec §4.12). `v3.newPasswordKey(password, kdf)` makes one with a fresh salt, for example for a password change: `rekey(session, { password: { key } })`.

## Licence

MIT, unchanged from the original: copyright (c) 2016 Perry Mitchell, with fork changes by still-coding. See [LICENSE](LICENSE).
