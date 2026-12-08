# iocane/3 container format

Status: **v0.7 draft** (pre-release). v0.6 added format version `0x02`, which
carries signed **epoch links** (§4.11) so that a reader can tell a legitimate
rekey from a forged file. v0.7 adds retired ancestors (§4.11, skipped epochs)
and password keys shared by several containers (§4.12); the byte format is
unchanged. Version `0x01` files stay readable and keep their
meaning. Implemented in `source/v3`, with frozen vectors for version 1 in
`test/fixtures/v3/vectors.json`. Design decisions are in §9, and the review
findings that shaped v0.4 to v0.6 are in §10.
Chunked content (§5.1) is **reserved, not implemented**.

Target consumers: `@still-coding/iocane` (Node, web), `@still-coding/buttercup-core`,
Buttercup desktop and the Buttercup mobile fork (React Native).

## 1. Goals and non-goals

**Goals**

1. **Resist offline cracking** of vault files taken from cloud storage. This is
   the realistic "harvest now, decrypt later" threat to a password vault, and it
   is a *classical* threat. Answer: a memory-hard KDF (Argon2id) and an optional
   keyfile factor.
2. **Stay post-quantum safe.** Content and password wrapping are symmetric only:
   256-bit keys, with Grover's attack leaving ≥128-bit security. Recipient slots
   (devices, recovery keys) use hybrid X25519 + ML-KEM-768 (X-Wing), which holds
   up as long as either half is unbroken.
3. **Make revocation real.** Every credential change rotates the data key (DEK).
   Recipients are stored by public key, so the vault can be re-keyed for all
   remaining recipients without their secrets.
4. **Be robust by construction:**
   - a canonical header, used as AEAD associated data;
   - a key-commitment tag;
   - strict parsing with bounded parameters that are checked before any KDF work;
   - fixed tag lengths (see the GCM truncation fix in 5.3.0);
   - an authenticated save counter for rollback detection.
5. **Run the same everywhere.** Every primitive is available in pure JS (noble)
   for web and React Native. Faster native/WASM Argon2 backends are allowed once
   they pass a built-in self-test.

**Non-goals**

- Replacing the legacy formats. iocane 1.x–5.x payloads stay readable forever
  (see `test/fixtures/legacy`).
- Hiding the vault's size or modification time.
- Protecting a vault on a compromised device.
- Undoing past access. A copy of the file saved *before* a rekey stays readable
  with the credentials that were valid then.

## 2. Primitives

| Purpose | Primitive | Reference implementation |
|---|---|---|
| Password KDF | Argon2id v1.3 (RFC 9106) | `@noble/hashes/argon2`; `hash-wasm` in Node/Electron; native module on mobile |
| Key derivation | HKDF-SHA-256 (RFC 5869) | `@noble/hashes/hkdf` |
| Key commitment, key ids | HMAC-SHA-256 | `@noble/hashes/hmac` |
| AEAD | XChaCha20-Poly1305: 32-byte key, 24-byte nonce, 16-byte tag | `@noble/ciphers/chacha` |
| Hybrid KEM | X-Wing = ML-KEM-768 + X25519 (draft-connolly-cfrg-xwing-kem-10): pk 1216 B, sk = 32-byte seed, ct 1120 B, ss 32 B, encapsulation randomness 64 B | `@noble/post-quantum/hybrid` `ml_kem768_x25519` |
| Randomness | OS CSPRNG | `crypto.getRandomValues` |

Why XChaCha20-Poly1305 rather than AES-256-GCM:
- Its 192-bit random nonces never realistically collide over a vault's lifetime
  of saves.
- It runs in constant time in pure JS on phones without AES hardware.
- Its tag length is fixed.

## 3. Encoding

All integers are big-endian. `b64` means RFC 4648 base64 **with** padding, in
canonical form (re-encoding the decoded bytes gives the same string). Text is UTF-8.

### 3.1 Binary container

```
offset  size       field
0       4          magic        = "IOC3" (0x49 0x4F 0x43 0x33)
4       1          format_ver   = 0x01 or 0x02
5       4          header_len   (u32, 1 ≤ header_len ≤ 65536 for 0x01, ≤ 131072 for 0x02)
9       header_len header       UTF-8 JSON (§3.2), canonical
…       32         commit       HMAC-SHA-256 commitment (§4.6)
…       rest       ciphertext   XChaCha20-Poly1305 output (ciphertext ‖ 16-byte tag)
```

`H` = `magic ‖ format_ver ‖ header_len ‖ header`, the raw bytes. `H` is the
content AEAD's associated data and the commitment input.

The two versions differ only in the header: `0x02` adds the `links` field
(§3.2, §4.11). Everything else, including the key schedule and the
commitment, is the same.

`isV3Container` matches the first 5 bytes (magic and a known version) of a binary
input. Legacy iocane payloads are base64 text, so they never match.

### 3.2 Header JSON and the canonical rule

```json
{"fid":"<b64 16>","seq":0,
 "kdf":{"alg":"argon2id","m":262144,"t":3,"p":4,"salt":"<b64 32>"},
 "slots":[{"type":"password","nonce":"<b64 24>","wrapped":"<b64 48>"},
          {"type":"xwing-d10","role":"recovery","kid":"<b64 8>","ct":"<b64 1120>","nonce":"<b64 24>","wrapped":"<b64 48>"}],
 "rcpt":{"nonce":"<b64 24>","ct":"<b64 n×1216+16>"},
 "nonce":"<b64 24>","content":{"type":"buttercup-vault"}}
```

**Canonical rule.** After parsing, the reader re-serialises the header and
MUST reject the file unless the result is byte-identical to `header`. The
canonical serialisation is:
- no whitespace, no BOM;
- keys in exactly the order shown (top level: `fid, seq, kdf, slots, rcpt, nonce, content`
  for version 1, and `fid, seq, kdf, slots, rcpt, links, nonce, content` for version 2;
  kdf: `alg, m, t, p, salt`; slot: `type, [role, kid, ct], nonce, wrapped`; rcpt: `nonce, ct`;
  link: `pk, sig`);
- integers in shortest decimal form;
- strings with no escape sequences (every value is base64, ASCII from a fixed
  set, or printable ASCII without `"` or `\`).

This rule removes every JSON parser differential: duplicate keys, number
spellings such as `2.0` or `1E0`, `\u` escapes, BOMs, whitespace. Two readers
can never see different headers in the same authenticated bytes. Unknown keys,
missing keys and wrong types are errors.

| Field | Meaning |
|---|---|
| `fid` | File id. Random; created with the container and kept across saves and rekeys |
| `seq` | Save counter: 0 on creation, +1 on every save, carried across rekeys (§4.7). Integer 0…2⁵³−1 |
| `kdf.m` / `t` / `p` | Argon2id memory (KiB), passes, lanes |
| `kdf.salt` | Random; new on every rekey |
| `slots` | Key slots (§4.4), at most one of them password-based |
| `rcpt` | Encrypted recipient public keys (§4.5) |
| `links` | Version 2 only: the epoch link chain, oldest first (§4.11). May be empty |
| `nonce` | Content AEAD nonce. Fresh random value on **every** save |
| `content.type` | 1–64 printable ASCII characters (0x21–0x7E). Buttercup uses `buttercup-vault` or `buttercup-attachment` |

### 3.3 Parameter bounds (a reader MUST enforce these before any KDF work)

| Field | Min | Max | Write default |
|---|---|---|---|
| `kdf.m` (KiB) | 19456 (19 MiB, OWASP floor) | 1048576 (1 GiB) | 262144 `standard`; 65536 `mobile` |
| `kdf.t` | 2 | 16 | 3 |
| `kdf.p` | 1 | 8 | 4 |
| `slots` | 1 | 16 | — |
| password-based slots | 0 | 1 | — |
| `links` (version 2) | 0 | 8 | — |
| header_len | 1 | 65536 (v1), 131072 (v2) | — |

The format bounds are the outer limit. A file inside them can still be
expensive (1 GiB × 16 passes). Readers SHOULD therefore apply a **device
ceiling** (§4.8) before running Argon2.

## 4. Key schedule

Notation:
- `HKDF(ikm, salt, info)` is HKDF-SHA-256 with a 32-byte output.
- `AEAD(k, n, pt, aad)` is XChaCha20-Poly1305.
- `LBL(x)` is the ASCII string `"iocane/3 " + x`.
- `‖` is concatenation.

### 4.1 Data encryption key

`DEK` is 32 random bytes. It stays the same across saves, and is **replaced on
every rekey** (§4.7).

```
K_enc    = HKDF(DEK, salt = fid, info = LBL("enc"))
K_commit = HKDF(DEK, salt = fid, info = LBL("commit"))
K_rcpt   = HKDF(DEK, salt = fid, info = LBL("rcpt"))
```

### 4.2 Password input

```
pw = UTF-8(NFC(password))
A  = Argon2id(pw, kdf.salt, m, t, p, taglen = 32)
```

The password MUST be a non-empty, **well-formed** Unicode string. Strings
containing lone UTF-16 surrogates are rejected: otherwise different invalid
strings would encode to the same U+FFFD bytes and collide. NFC normalisation is
new in v3; legacy formats are unchanged.

### 4.3 Keyfile

A keyfile is a **generated** file of exactly 62 or 63 bytes:

```
iocane-keyfile-v1\n<44 b64 characters encoding 32 random bytes>[\n]
```

Readers MUST check the length before decoding, then match the exact format
(no CR, no other trailing data). `KF` is the decoded 32 bytes.

### 4.4 Slots

Every slot wraps the DEK:

```
wrapped = AEAD(KEK, slot.nonce, DEK, aad = LBL("slot") ‖ fid)
```

`slot.nonce` is 24 fresh random bytes. Because `fid` is bound into the AAD and
into every KEK, slots cannot be moved to another file.

| `type` | Extra fields | KEK |
|---|---|---|
| `password` | — | `HKDF(A, fid, LBL("slot password"))` |
| `password+keyfile` | — | `HKDF(A ‖ KF, fid, LBL("slot password+keyfile"))` |
| `xwing-d10` (experimental) | `role`, `kid` (b64 8), `ct` (b64 1120) | `ss = XWing.Decaps(sk, ct)`; `HKDF(ss, fid, LBL("slot xwing-d10 " + role) ‖ kid ‖ ct)` |

- `role` is `device` (a device key pair whose secret stays on the device) or
  `recovery` (a printed recovery key, §6). The role is bound into the KEK, so
  relabelling a slot makes it fail to open.
- `kid = HMAC-SHA-256(key = fid, LBL("kid") ‖ pk)[0..8]`. It is **per file**,
  so the same device key cannot be linked across vaults. It is only a hint for
  choosing a slot. Its binding to the stored public key is checked on open (§4.5).
- X-Wing encapsulation uses 64 fresh random bytes.
- A vault has at most one password-based slot (`password` *or*
  `password+keyfile`). A password-only slot alongside a keyfile slot would make
  the keyfile pointless.

### 4.5 Recipient list (`rcpt`)

Rekeying needs every remaining recipient's public key, so the keys are stored,
encrypted so they don't leak who can open the vault:

```
rcpt.ct = AEAD(K_rcpt, rcpt.nonce, pk_1 ‖ … ‖ pk_n, aad = LBL("rcpt") ‖ fid)
```

`pk_i` belongs to the i-th `xwing-d10` slot, in slot order. `rcpt.ct` MUST be
exactly `n × 1216 + 16` bytes, which the parser checks. With no recipients it is
the 16-byte tag of an empty plaintext. On open, after the DEK is recovered, the
reader decrypts `rcpt` and MUST check `kid_i == kid(fid, pk_i)` for every
recipient slot. Any mismatch is `CORRUPT`. `rcpt.nonce` is new on every rekey.

### 4.6 Commitment and content

```
commit     = HMAC-SHA-256(K_commit, H)
ciphertext = AEAD(K_enc, header.nonce, plaintext, aad = H)
```

To open:
1. Parse, enforce the canonical rule and the bounds (§3), then any
   `expectedContentType` and device ceiling (§4.8).
2. Find the slot that matches the credential. For a password, that is the one
   password-based slot of the right type. For an X-Wing secret, it is the slot
   whose `kid` equals the kid of `XWing.PublicKey(sk)`. Derive the KEK and
   unwrap. An AEAD failure means `WRONG_CREDENTIALS`.
3. Recompute `commit` and compare it in **constant time**. Then decrypt the
   content, decrypt `rcpt` and check the kids (§4.5). Any failure means `CORRUPT`.

**What the commitment buys.** A slot can only open with the key it was made
for, so slot-level partitioning oracles do not apply. The commitment binds `H`,
and so the slot list, `seq` and the content type, to a single DEK. That makes
the *content layer* committing: no ciphertext decrypts validly under two DEKs.
The commitment does **not** make Poly1305 committing for the slot wraps, and it
is not a defence against an attacker who knows the DEK: such an attacker can
build any header, with any slots and any `seq`, that commits correctly. That
case is handled by rotation plus the key-epoch rule (§4.7).

**X-Wing slots do not authenticate the writer.** Making an `xwing-d10` slot
needs only the recipient's *public* key, and every recipient can read the
others' public keys from `rcpt`. So anyone who ever opened the vault, including
a removed recipient, can build a valid file with a DEK of their choosing that a
device or recovery key opens. Such a file is always in a **new key epoch**, and
epoch links (§4.11) are what tell a legitimate rekey apart from it: a reader
that opened a file through an X-Wing slot MUST NOT accept a new epoch unless it
is linked from the epoch the reader trusts (§4.7). A password slot cannot be
made without the password, so files opened with a password are not affected.

Error codes reveal only `INVALID_FORMAT`, `WRONG_CREDENTIALS` or `CORRUPT`, plus
the two caller-policy codes (`KDF_LIMIT_EXCEEDED`, `UNEXPECTED_CONTENT_TYPE`).

### 4.7 Saves, rekey and rollback

- **Save** (`sealWithSession`): same DEK and slots, a fresh content nonce,
  `seq ← seq + 1`.
- **Rekey** (`rekey`): this is the **only** way to change credentials. It
  generates a new DEK, a new `kdf.salt`, new slot nonces, new X-Wing
  encapsulations for every remaining recipient (using the stored public keys)
  and a new `rcpt`. `fid` and `seq` carry over. The caller must state the
  password credential explicitly (`null` means no password slot), and removing
  an unknown kid is an error. The old session becomes invalid.

  Effect: a removed device or recovery key, or an old password or keyfile,
  cannot decrypt anything saved after the rekey **on devices that apply the
  key-epoch rule below and have seen the new epoch**. A holder of the old DEK
  can still forge a "newer" file in the old epoch (old slots, high `seq`); a
  device that has never seen the rekey cannot tell it apart and would open it,
  and its next saves would use the old DEK again.
- **Key epoch**: `epochId = HKDF-SHA-256(ikm = DEK, salt = fid,
  info = LBL("epoch"))[0..16]`, base64 in the API (`OpenResult.epochId`,
  `SessionOpenResult.epochId`, `V3Session.epochId`). It is one-way from the DEK,
  so it identifies a key generation without revealing it, and anyone replaying
  an old DEK reproduces the old epoch. Applications MUST keep, per `fid`, the
  current epoch and the set of **retired** epochs, and check every opened file
  (`assessKeyEpoch`):
  - a **retired** epoch is a hard error (refuse the file, do not save over it);
  - a **new** epoch is a rekey from another device. Accept it if a password
    slot opened the file, or if the file's link chain (§4.11) contains the
    current epoch's link key. Otherwise (opened through an X-Wing slot, no
    verifiable link) refuse it and ask for the vault password: a password open
    accepts the epoch and re-anchors the device. On accepting, the previous
    current epoch becomes retired;
  - a **first-seen** file (nothing known for its `fid`) opened through an
    X-Wing slot has nothing to check a link against; the application SHOULD
    tell the user and ask before accepting it;
  - after its own `rekey`, a device makes the new epoch current and retires the
    old one before writing.
- **Rollback detection**: `seq` is authenticated (it is in `H`, under the
  commitment and the AEAD). Applications SHOULD store the highest `seq` seen per
  `fid`, and warn when an opened file has a lower one. That is the signature of
  a sync provider or an attacker serving an older copy (for example, one from
  before a revocation).

### 4.8 Device KDF ceiling

Before running Argon2, a reader SHOULD compare the file's `m/t/p` with a device
ceiling, and stop with `KDF_LIMIT_EXCEEDED` if any value is higher. The
application then asks the user, and retries with a higher ceiling if they agree.
Suggested ceilings (`DEVICE_KDF_LIMITS`):

| Device | m | t | p |
|---|---|---|---|
| mobile | 256 MiB | 4 | 8 |
| desktop | 1 GiB | 8 | 8 |

Applications SHOULD also confirm with the user when the parameters are higher
than the last ones seen for that `fid`.

### 4.9 Argon2 backend self-test

An alternative Argon2id backend is installed only after it reproduces four
known answers at m = 19456, t = 2. Each case varies one input: the base case,
then the password, the salt and `p = 4`. The expected values were cross-checked
between noble and hash-wasm. A backend that returns constants, ignores an input,
or returns the wrong length is rejected, and the current backend stays in place.

### 4.10 Re-opening with a session (no KDF)

Sync clients re-read the remote file before every save. To avoid an Argon2 run
each time, a holder of an opened session MAY open a newer save of the same file
with the session's DEK (`openWithSession`). It MUST first check that `fid`,
`content.type`, the KDF parameters and salt, every slot (type, nonce, wrapped),
and `rcpt.nonce` are identical to the session's, and that the commitment
verifies under the session's DEK. Otherwise it fails with `WRONG_CREDENTIALS`,
and the caller falls back to a normal open with the user's credentials.

This gives nobody new abilities. Anyone holding the DEK could already produce
files that pass the password path, by reusing the existing slots. Requiring
identical slots also means a DEK holder cannot use this path to swap in its
own password slot. Slots only change on a rekey, and a rekey always changes the
DEK, so a legitimate save from another device always matches.

### 4.11 Epoch links (version 2)

Every key epoch has a **link key**, a hybrid signing key derived from its DEK,
so that every holder of the DEK can sign with it and nothing extra is stored:

```
seed_ed  = HKDF(DEK, salt = fid, info = LBL("link ed25519"))
seed_dsa = HKDF(DEK, salt = fid, info = LBL("link ml-dsa-65"))
LPK      = Ed25519.PublicKey(seed_ed) ‖ ML-DSA-65.KeyGen(seed_dsa).pk   (32 + 1952 bytes)
linkKeyId = SHA-256(LBL("link key") ‖ LPK)[0..16]
```

`linkKeyId` is defined for **every** file, version 1 included, because it only
needs the DEK. Readers report it with `epochId`, so applications can pin it
before any version-2 file exists.

**Writing.** On a rekey, the writer still holds the old DEK. It appends one link
and keeps the last 8:

```
M    = LBL("epoch link") ‖ fid ‖ LPK_new
link = { pk:  LPK_old,
         sig: Ed25519.Sign(sk_ed_old, M) ‖ ML-DSA-65.Sign(sk_dsa_old, M) }   (64 + 3309 bytes)
links_new = last 8 of (links_old ‖ link)
```

ML-DSA signing is hedged (the default randomised variant); readers do not
depend on it being deterministic. A rekey of a version-1 file starts with an
empty list. Ordinary saves copy `links` unchanged, and `openWithSession`
(§4.10) requires it to be identical.

**Reading.** After the commitment and content checks (§4.6), the reader derives
`LPK_cur` from the DEK and verifies the chain. For `i` from the last link down
to the first, the target is `LPK_cur` for the last link and `links[i+1].pk`
otherwise; `links[i].sig` MUST verify, **both** halves, over
`LBL("epoch link") ‖ fid ‖ target` under `links[i].pk`. Any failure is
`CORRUPT`. The reader then reports `linkedKeyIds`: the `linkKeyId` of every
`links[i].pk`, oldest first, followed by that of `LPK_cur`.

**What a valid chain proves.** A chain that verifies only shows it is
internally consistent; anyone can build one from keys they made up. What
matters is the anchor: when the application's current epoch has link key
`K`, and `K` appears in `linkedKeyIds`, then every link from `K` onwards was
signed by someone who held a DEK of an epoch the device already trusted.
Someone who only knows a recipient's public key cannot produce that.

**What it does not prove.**
- A former member still holds the old link key of every epoch they were in.
  They can sign a link from that epoch to one of their own. A device that has
  already seen the rekey that removed them refuses it, because their epoch is
  retired and is not the device's current one. A device that never saw that
  rekey cannot tell the difference: this is the same limit as for key epochs
  (§4.7).
- A device with no state for the `fid` (first open, for example on a new phone
  with a recovery key) has no anchor (§4.7, first-seen).
- A device that missed more than 8 rekeys cannot find its anchor and must
  re-anchor with the password.

**Skipped epochs.** Retiring only the epochs a device opened is not enough.
Suppose epochs 0 → 1 → 2 share one password, a device opened 0 and then 2,
and a recipient removed at epoch 2 still holds epoch 1's DEK. That recipient
can serve an epoch-1 file with any content; the device never saw epoch 1, so
by `epochId` alone it is merely new, and a password slot opens it. Therefore,
whenever a device accepts a chain, it MUST also remember the `linkKeyId`s of
its ancestors (`linkedKeyIds` without the last) and of every epoch it retires,
and MUST treat a file whose own `linkKeyId` is among them as **retired**
(`KnownEpoch.retiredLinkKeyIds`). Version-1 vaults carry no chain and cannot
be protected this way: an application MUST write links (version 2) before any
rekey that keeps the password, such as adding or removing a device or
recovery key.

**Why signatures and not a MAC.** The anchor that devices store is a public
key id. A MAC would need a secret key on every device, and anyone who copied it
from a device's storage could forge links without ever opening the vault.

### 4.12 Password keys (one Argon2 run, several containers)

`k_pw = Argon2id(P, salt, m, t, p)` (§4.2) depends only on the password, the
salt and the parameters, never on the container. A reader that already holds
`k_pw` for a given `(salt, m, t, p)` can open, and a writer can seal, any
container whose `kdf` has exactly those values, without running Argon2 again.
The library offers this as an opaque `PasswordKey`
(`derivePasswordKey(container, P)`, `newPasswordKey(P, kdf)`) and the unlocker
`{type: "password-key"}`, which fails with `KDF_MISMATCH` when the salt or any
parameter differs.

Sharing `k_pw` across containers is safe because each slot's KEK is
`HKDF(k_pw, salt = fid, info = LBL("slot password"))` with a fresh random
`fid` per container (§4.4): the KEKs are independent, and opening one
container reveals nothing about another's DEK. An attacker who holds several
such containers still needs one Argon2id run per password guess, the same as
for any one of them.

Buttercup uses this for the record that stores a vault's connection settings
on the device: it is an iocane/3 container (content type
`buttercup-source-record`) sealed with the vault's own `k_pw`. Guessing the
master password through the record costs as much as guessing it through the
vault, and an unlock still runs Argon2 once.

## 5. Buttercup integration

| | Legacy (unchanged) | v3 |
|---|---|---|
| Vault file | `b~>buttercup/a` or `/b` + iocane/2 text payload | `b~>buttercup/c` + b64(IOC3 container) |
| Attachments | iocane 5 binary | raw IOC3 container, `content.type = buttercup-attachment` |

- The plaintext is the raw gzip bytes of the format-B history string (the core
  already produces it; it is not base64-encoded a second time).
- The core reads all formats, and writes v3 only for vaults the user has
  upgraded. The upgrade is one way per vault, and the desktop makes a backup and
  verifies the new file by reopening it first.
- Readers pass `expectedContentType` so a vault and an attachment cannot be
  swapped for each other.

### 5.1 Chunked content: RESERVED

A STREAM construction (Hoang–Reyhanitabar–Rogaway–Vizár) is planned for large
attachments. Until it is specified and implemented, a `content.chunk` field is
an **unknown key**, so the file is rejected. A future version adds it, together
with its own vectors.

## 6. Recovery keys

A recovery key is an X-Wing key pair whose 32-byte seed `R` is shown to the
user once. The vault stores only the public key `XWing.KeyGen(R).pk`, in an
`xwing-d10` slot with `role = "recovery"`. Because the public key is stored, the
vault can be rekeyed without the printed key.

**Encoding.**
- Write `R` as 256 bits, append 4 zero bits, and encode the 260 bits as 52
  Crockford base32 characters (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`).
- Append a 2-character checksum: the first 10 bits of SHA-256(R), as 2 Crockford
  characters.
- The result is 54 characters, shown in groups of 4 separated by `-`
  (67 characters).

Decoding is lenient about input: it ignores case, whitespace and dashes, reads
`O` as `0` and `I`/`L` as `1`. It then MUST require exactly 54 characters, zero
padding bits and a matching checksum.

**Recovery-use policy (applications).** When `openContainer` reports
`unlockedWith.role === "recovery"`, the application MUST NOT continue normally.
It must:
1. require a new password (and a new keyfile, if one was used);
2. `rekey` with that password, removing the used recovery kid and adding a newly
   generated recovery key;
3. show the new recovery key once, and seal.

The old printed key then stops working for every later save.

## 7. Test vectors

`test/fixtures/v3/vectors.json` (format version 1, spec 0.4) contains:
- **Positive vectors**: `password`, `password-nfc`, `password+keyfile`,
  `all-slot-types`, `recipients-only`, `mobile-profile`. Each one has the
  container, plaintext, DEK, unlockers, and intermediates (`A`, the KEKs,
  the X-Wing shared secrets and kids, `K_enc`, `K_commit`, `K_rcpt`).
  Containers are generated from a deterministic randomness stream:
  block *i* = SHA-256(`rngSeed` ‖ u32(i)), consumed in order as
  fid(16), DEK(32), salt(32), [password slot nonce(24)],
  for each recipient: encapsulation randomness(64) then slot nonce(24),
  rcpt nonce(24), content nonce(24).
  A conforming writer that can inject randomness MUST reproduce each container
  byte-for-byte.
- **Negative vectors**: bad magic or version, non-canonical headers (BOM,
  duplicate key), unknown key, bounds, two password slots, `rcpt` length,
  tampered nonce/`seq`/`rcpt`/wrapped DEK, a relabelled role, flipped
  commitment/ciphertext/tag bits, truncation. Each lists its required error code.
- Every Argon2 backend in use (noble, hash-wasm, mobile native) must pass both sets.

Vectors are frozen once a release ships. Until then (pre-release), they are
regenerated when the format changes. The version-1 vectors are frozen (5.4.1
shipped). Version 2 gets its own file, `test/fixtures/v3/vectors-v2.json`: a
chain of rekeys with fixed link signatures (verification is deterministic even
though signing is hedged), `linkKeyId` intermediates, and negative vectors for
a flipped bit in each signature half, a reordered or truncated chain, more than
8 links, and a version-2 `links` field in a version-1 file.

## 8. Error codes

| Code | Meaning |
|---|---|
| `INVALID_FORMAT` | Not IOC3, unknown version, non-canonical or malformed header, bound exceeded |
| `WRONG_CREDENTIALS` | No slot opened with the given credential |
| `CORRUPT` | A slot opened, but the commitment, content, `rcpt` or kid check failed |
| `INVALID_ARGUMENT` | Caller error: bad password, keyfile, public key, options, or a stale or foreign session |
| `KDF_LIMIT_EXCEEDED` | The file's KDF exceeds the caller's `maxKdf` |
| `KDF_MISMATCH` | A password key was used on a container with another KDF salt or parameters (§4.12) |
| `UNEXPECTED_CONTENT_TYPE` | `content.type` differs from `expectedContentType` |

## 9. Decisions

1. **Argon2 memory is chosen per vault**, from two profiles: `standard`
   (256 MiB, t = 3, p = 4) and `mobile` (64 MiB, t = 3, p = 4).
2. **Passwords are NFC-normalised** in v3 only, and must be well-formed.
3. **Keyfiles must be generated** (§4.3).
4. **X-Wing is experimental**, under slot type `xwing-d10`, pinned to
   draft-connolly-cfrg-xwing-kem-10. If the final RFC changes the combiner, it
   gets a new type, and readers keep supporting `xwing-d10`.
5. **Revocation through public-key slots** (2026-12-06): recipients are stored
   by public key, recovery keys are X-Wing seeds, and every credential change
   rotates the DEK.
6. **Rollback: warn.** Applications store the last `seq` per `fid` and warn
   when it goes backwards. **A retired key epoch is refused**, not warned
   about (§4.7, added in v0.5).
7. **KDF ceiling**: a per-device profile plus a warning (§4.8).
8. **Recovery use forces a new password and a new recovery key** (§6).
9. **X-Wing integrity, staged** (2026-12-06, after the audit): until headers
   are signed, a new key epoch opened through an X-Wing slot needs the user's
   confirmation. Header signatures come before any application enrols devices
   or recovery keys.
10. **Epoch links** (2026-12-07, replaces the signature sketch in 9): rather than
   signing every save, each epoch's link key is derived from its DEK and signs
   only the next epoch's link key. Within an epoch a signature would add
   nothing, since every DEK holder could make it. Hybrid Ed25519 + ML-DSA-65,
   both required (ML-DSA-65 matches the ML-KEM-768 strength inside X-Wing).
   Files carry the last **8** links. A new epoch that a device or recovery key
   opened without a verifiable link is **refused**, and the user unlocks with
   the password to re-anchor; there is no "accept anyway" dialog an attacker
   could talk the user past. Readers that understand version 2 ship (iocane,
   core, desktop, mobile) before any writer produces it.

## 10. Review history

v0.6 closes the X-Wing finding that v0.5 left open, with epoch links (§4.11,
decision 10). The known-issue test becomes a real one: a file forged from a
recipient's public key is refused by any device that has seen the vault.

v0.5 follows a security audit of the fork (2026-12-06) whose proof-of-concept
showed both attacks below against v0.4. They are reproduced as tests in
`test/specs/v3-epochs.spec.js`.

| Finding | Fix in v0.5 |
|---|---|
| A removed recipient replays the old password slot with the old DEK and a higher `seq`; the victim opens it and keeps saving under the old DEK | Key epochs (§4.7): retired epochs are refused |
| Anyone with a recipient's public key forges a file that the recipient opens | Documented (§4.6); a new epoch opened via X-Wing needs confirmation; header signatures planned (§9.9). Known-issue test kept as `skip` |

v0.4 incorporates two independent reviews of v0.3 (a Claude adversarial
"grilling" review and a Kimi k3.1-pro review). All of their proof-of-concept
attacks were reproduced before fixing.

| Finding | Fix in v0.4 |
|---|---|
| Removing a credential did not revoke it (DEK never rotated) | §4.7 rekey always rotates; public-key slots |
| Mutable/serialisable session exposed the DEK; stale sessions usable | Opaque frozen session, invalidated on rekey |
| Rollback and content-type substitution | Authenticated `seq`, `expectedContentType` |
| Pluggable Argon2 backend trusted blindly | Self-test (§4.9) |
| Maximum KDF parameters cause DoS; `inspectContainer` spoofable | Device ceiling (§4.8); documented as unauthenticated |
| JSON parser differentials | Canonical rule (§3.2) |
| `keepKids` footguns (silent drops, implicit keep-all) | Explicit `rekey` options; unknown kids rejected |
| Lone-surrogate password collisions | Well-formed check (§4.2) |
| Error-code misclassification | §8; caller errors are `INVALID_ARGUMENT` |
| `isV3Container` matched magic only | Version byte checked too |
| Overstated commitment claim | Reworded (§4.6) |
| Stable kids linked recipients across vaults | Per-file kids (§4.4) |
| Non-deterministic vectors, no intermediates or negatives | §7 |
| Spec drift (title, recovery key length, checksum) | §6 exact |
| Unbounded keyfile decoding | §4.3 length check first |
| Raw noble errors on invalid X-Wing public keys | Wrapped as `INVALID_ARGUMENT` |
| Skipped epoch replayed after a chain named it (audit 2026-12-08, 6) | Retired ancestors (§4.11) |
| Device record encrypted with PBKDF2 under the master password (audit 2026-12-08, 1) | Record sealed with the vault's password key (§4.12) |
