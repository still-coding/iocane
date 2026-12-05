# iocane/3 container format — DRAFT v0.1

Status: **v0.3**. Implemented in `source/v3` with frozen vectors in `test/fixtures/v3/vectors.json`. Design decisions are recorded in §8. Chunked content (§5.1) is not implemented yet.
Target consumers: `@still-coding/iocane` (Node, web), `@still-coding/buttercup-core`,
Buttercup desktop and the Buttercup mobile fork (React Native).

## 1. Goals and non-goals

**Goals**

1. **Resist offline cracking** of vault files taken from cloud storage. This is
   the realistic "harvest now, decrypt later" threat to a password vault, and it
   is a *classical* threat. Answer: a memory-hard KDF (Argon2id) and an optional
   keyfile factor.
2. **Stay post-quantum safe.** Content and key wrapping are symmetric only:
   256-bit keys, with Grover's attack leaving ≥128-bit security. The only
   public-key part is an *optional* recipient slot, and it uses hybrid
   X25519 + ML-KEM-768 (X-Wing), so it holds up as long as either half is unbroken.
3. **Allow key changes without touching content.** A random data key (DEK)
   encrypts the content, and key slots wrap that DEK. Changing the password
   rewraps the slots only, which allows recovery keys, extra devices and later sharing.
4. **Be robust by construction:**
   - AEAD with the whole header as associated data;
   - a key-commitment tag;
   - strict parsing with bounded parameters;
   - fixed tag lengths (see the GCM truncation fix in 5.3.0).
5. **Run the same everywhere.** Every primitive is available in pure JS (noble)
   for web and React Native, with faster native/WASM versions allowed as long as
   they match the test vectors.

**Non-goals**

- Replacing the legacy formats. iocane 1.x–5.x payloads stay readable forever
  (see `test/fixtures/legacy`), and writers keep producing them for vaults that
  have not been upgraded.
- Hiding the vault's size or modification time.
- Protecting a vault on a compromised device. A device that is already
  compromised is out of scope.

## 2. Primitives

| Purpose | Primitive | Reference implementation |
|---|---|---|
| Password KDF | Argon2id v1.3 (RFC 9106) | `@noble/hashes/argon2` (`argon2idAsync`); `hash-wasm` in Node/Electron; native module on mobile |
| Key derivation | HKDF-SHA-256 (RFC 5869) | `@noble/hashes/hkdf` |
| Key commitment | HMAC-SHA-256 | `@noble/hashes/hmac` |
| AEAD (content and wrapping) | XChaCha20-Poly1305: 32-byte key, 24-byte nonce, 16-byte tag | `@noble/ciphers/chacha` |
| Hybrid KEM (optional slot) | X-Wing = ML-KEM-768 + X25519 (draft-connolly-cfrg-xwing-kem-10) | `@noble/post-quantum/hybrid` `ml_kem768_x25519` |
| Randomness | OS CSPRNG | `crypto.getRandomValues` / `crypto.randomBytes` |

Why XChaCha20-Poly1305 rather than AES-256-GCM:
- Its 192-bit random nonces never realistically collide over a vault's lifetime
  of saves.
- It runs in constant time in pure JS on phones without AES hardware.
- Its tag length is fixed.

Both are post-quantum safe at a 256-bit key.

## 3. Encoding

All integers are big-endian. `b64` means RFC 4648 base64 **with** padding.
Text fields are UTF-8.

### 3.1 Binary container

```
offset  size      field
0       4         magic        = "IOC3" (0x49 0x4F 0x43 0x33)
4       1         format_ver   = 0x01
5       4         header_len   (u32, 1 ≤ header_len ≤ 65536)
9       header_len header      UTF-8 JSON object (§3.2)
…       32        commit       HMAC-SHA-256 commitment (§4.4)
…       rest      ciphertext   XChaCha20-Poly1305 output (ciphertext ‖ 16-byte tag)
```

`H` is the raw bytes `magic ‖ format_ver ‖ header_len ‖ header`, exactly as
read from or written to the file. It is never re-serialized. `H` is the AEAD
associated data and the commitment input, so the JSON does not need to be
canonical: readers authenticate the bytes they actually parsed.

### 3.2 Header JSON

```json
{
  "fid": "<b64 16 bytes>",
  "kdf": { "alg": "argon2id", "m": 262144, "t": 3, "p": 4, "salt": "<b64 32 bytes>" },
  "slots": [ { "type": "password", "nonce": "<b64 24>", "wrapped": "<b64 48>" } ],
  "nonce": "<b64 24 bytes>",
  "content": { "type": "buttercup-vault" }
}
```

| Field | Meaning |
|---|---|
| `fid` | File id. Random, generated once when the container is first created and kept across saves |
| `kdf.m` | Memory in KiB |
| `kdf.t` | Iterations |
| `kdf.p` | Parallelism |
| `kdf.salt` | Random. Regenerated whenever any password-based slot is rewrapped |
| `nonce` | Content AEAD nonce. Fresh random value on **every** save |
| `content.type` | Opaque label for the payload. Buttercup uses `buttercup-vault` or `buttercup-attachment` |

Unknown top-level keys are an **error**. This prevents ambiguity, since the
whole header is authenticated anyway.

### 3.3 Parameter bounds (reader MUST enforce before any KDF work)

| Field | Min | Max | Write default |
|---|---|---|---|
| `kdf.m` (KiB) | 19456 (19 MiB, OWASP floor) | 1048576 (1 GiB) | 262144 (256 MiB) desktop; 65536 (64 MiB) "mobile-friendly" profile |
| `kdf.t` | 2 | 16 | 3 |
| `kdf.p` | 1 | 8 | 4 |
| `slots` count | 1 | 16 | — |
| header_len | 1 | 65536 | — |

These bounds stop a malicious file from causing excessive memory use or very
long runtimes, and from silently downgrading the KDF. Readers SHOULD warn when
the values are below the write defaults.

## 4. Key schedule

Notation:
- `HKDF(ikm, salt, info, L)` is HKDF-SHA-256.
- `AEAD(k, n, pt, aad)` is XChaCha20-Poly1305.
- `LBL(x)` is the ASCII string `"iocane/3 " + x`.

### 4.1 Data encryption key

`DEK` is 32 random bytes, generated when the container is created. It stays the
same across saves and password changes. A separate, explicit "rotate DEK" action
generates a new DEK and rewraps every slot. Subkeys:

```
K_enc    = HKDF(DEK, salt = fid, info = LBL("enc"),    32)
K_commit = HKDF(DEK, salt = fid, info = LBL("commit"), 32)
```

### 4.2 Password and keyfile input

```
pw      = UTF-8( NFC(password) )                 // Unicode NFC normalisation
A       = Argon2id(pw, kdf.salt, m, t, p, taglen = 32)
```

> NFC normalisation is new in v3. Legacy payloads did not normalise, so readers
> do not apply it to legacy formats.

A keyfile is a **generated** text file. Arbitrary files are not accepted.

```
iocane-keyfile-v1
<b64 of 32 random bytes>
```

`KF` is the decoded 32 bytes. Readers MUST reject anything else: a different
first line, the wrong length, or trailing data other than one final newline.

### 4.3 Slots

Every slot wraps the same DEK:

```
wrapped = AEAD(KEK, slot.nonce, DEK, aad = LBL("slot") ‖ fid)
```

`slot.nonce` is 24 fresh random bytes every time the slot is written.
Binding `fid` into the AAD (and into every KEK) stops slots from being
transplanted between files. The slot position is deliberately *not* bound:
every slot independently wraps the same DEK, so reordering has no effect.
Leaving it unbound means recovery and `xwing-d10` slots can be kept unchanged
while password slots are rebuilt.

Changing credentials (`updateCredentials`):
- Password-based slots are always rebuilt from the supplied password and
  keyfile, under a new `kdf.salt`.
- Recovery and `xwing-d10` slots are kept as they are unless the caller
  removes them.
- The DEK and `fid` stay the same.

| `type` | Extra fields | KEK |
|---|---|---|
| `password` | — | `HKDF(A, salt = fid, info = LBL("slot password"), 32)` |
| `password+keyfile` | — | `HKDF(A ‖ KF, salt = fid, info = LBL("slot password+keyfile"), 32)` |
| `recovery` | `kid`: b64 8 bytes | `HKDF(R, salt = fid, info = LBL("slot recovery") ‖ kid, 32)`, where `R` is a 32-byte random recovery secret shown to the user once (§6) |
| `xwing-d10` (experimental) | `kid`: b64 8 bytes, `ct`: b64 1120 bytes | `ss = XWing.Decaps(sk, ct)`; `KEK = HKDF(ss, salt = fid, info = LBL("slot xwing-d10") ‖ kid ‖ ct, 32)` |

`kid` is the first 8 bytes of SHA-256 over the recipient's public key (xwing-d10)
or over `R` (recovery). It only helps pick the right slot and is never trusted
for security.

Rules:
- A vault with a `password+keyfile` slot MUST NOT also have a plain `password`
  slot. Otherwise the keyfile would add nothing.
- `recovery` and `xwing-d10` slots don't depend on the password, so their security
  is that of a 256-bit random secret or of X-Wing.

**Why both `recovery` and `xwing-d10`?** For a secret you keep yourself, a symmetric
256-bit `recovery` slot is just as post-quantum safe as a KEM and much simpler.
An `xwing-d10` slot adds one thing: a device (or another person) can be **granted
access using only its public key**. For example, the desktop can add your phone
as a recipient without the phone's secret ever leaving the phone. That is the
foundation for device unlock without storing the master password, and for
sharing later.

### 4.4 Commitment and content

```
commit     = HMAC-SHA-256(K_commit, H)
ciphertext = AEAD(K_enc, header.nonce, plaintext, aad = H)
```

To decrypt:
1. Parse and check the bounds.
2. For each candidate slot, derive the KEK and try to unwrap the DEK. A Poly1305
   failure means "wrong key for this slot".
3. Derive `K_commit`, recompute the commitment and compare it with `commit` in
   **constant time**. If they differ, fail.
4. Decrypt the content.

Poly1305 is not key-committing, so the separate commitment check rules out
partitioning-oracle and invisible-salamander style attacks.

Error messages MUST NOT reveal which step failed beyond "wrong credentials"
versus "corrupt file".

## 5. Buttercup integration

| | Legacy (unchanged) | v3 |
|---|---|---|
| Vault file | `b~>buttercup/a` or `b~>buttercup/b` + iocane/2 text payload | `b~>buttercup/c` + b64(IOC3 container) |
| Attachments | iocane 5 binary | raw IOC3 container with `content.type = buttercup-attachment`, in 64 KiB chunks (STREAM construction, §5.1) |

- The plaintext is the same compressed format-B JSON the core already produces.
- The core reads all formats. It writes v3 only for vaults the user has upgraded,
  and the upgrade is one way per vault.
- Before upgrading, the desktop makes a backup and verifies the new file by
  reopening it.

### 5.1 Chunked content (attachments, large vaults)

```
nonce_i = header.nonce[0..19] ‖ u32(i)
last    = 1 if i is the final chunk, else 0
chunk_i = AEAD(K_enc, nonce_i, pt_i, aad = H ‖ u32(i) ‖ u8(last))
```

When chunked, `header.content.chunk` holds the chunk size. This is the
Hoang–Reyhanitabar–Rogaway–Vizár STREAM construction. It stops chunks from
being reordered, truncated or appended.

## 6. Recovery key encoding

```
R (32 bytes) → Crockford base32, groups of 4 characters, plus a 2-character checksum (CRC-10 or 5 bits of SHA-256)
e.g. 7Q2M-9XKD-…-T4  (≈ 54 characters)
```

The key is shown once, and can be printed or shown as a QR code. Only its `kid`
is stored, never `R` itself.

## 7. Test vectors (to be produced with the reference implementation)

- RFC 9106 Argon2id vectors, run against every Argon2 backend in use (noble,
  hash-wasm, mobile native).
- Deterministic IOC3 vectors: fixed DEK, fid, salt, nonces and X-Wing seed, one
  for each slot type and for chunked content, as JSON under `test/fixtures/v3/`.
- Negative vectors. Each case MUST fail:
  - every bound exceeded;
  - an unknown header key;
  - a bit flipped in each region (H, commit, ciphertext, tag, slot `wrapped`, slot `ct`);
  - slots transplanted from another file;
  - a truncated or extended chunk stream;
  - a commitment computed under a different DEK.
- Cross-implementation: desktop (Node) ⇄ web ⇄ React Native must produce and
  accept the same vectors.

## 8. Decisions (2026-12-06)

1. **Argon2 memory is chosen per vault** when the vault is upgraded, from two
   profiles: `standard` (m = 256 MiB, t = 3, p = 4) and `mobile`
   (m = 64 MiB, t = 3, p = 4). The default is picked from the weakest device
   the user says will open the vault. The Argon2 backend is pluggable, and every
   backend must pass the RFC 9106 vectors and the IOC3 vectors.
2. **Passwords are NFC-normalised** in v3 only. Legacy formats are unchanged.
3. **Keyfiles must be generated** in the `iocane-keyfile-v1` format (§4.2).
   Arbitrary files are rejected.
4. **X-Wing ships as experimental**, under slot type `xwing-d10`, pinned to
   draft-connolly-cfrg-xwing-kem-10. If the final RFC changes the combiner, it
   gets a new type (e.g. `xwing`), and readers keep supporting `xwing-d10`.
