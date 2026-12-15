# Upgrading AesFile

AesFile is part of the [CofferFile](https://github.com/bibi21000/CofferFile)
family: the chunk format, the cipher-suite versioning and the KDF-profile rules
are defined and documented in the engine's
[UPGRADING.md](https://github.com/bibi21000/CofferFile/blob/main/UPGRADING.md).
This file only lists what is specific to the AES-OCB wrapper. The security
audit of 2026-12 lives in [AUDITS.md](AUDITS.md).

Three independent things are versioned:

| what | where stored | written by default | read |
|------|--------------|--------------------|------|
| chunk format (integrity of the sequence) | header word 1 of every chunk | `CURRENT_FORMAT_VERSION` (1, set by the engine) | all versions |
| cipher suite (algorithm, nonce layout, header authentication) | header word 2 of every chunk | `AesCryptor.SUITE_VERSION` (1) | all versions |
| key derivation profile | **nowhere** - your application keeps it | strongest profile (3) | all profiles, `derive(profile=n)` |

## What changed

### In 2.0 (coming from 1.0.x)

2.0 is a major release: the files it writes use cipher suite 1 and **can not be
read by 1.0.x** (`UnsupportedVersionError`), while 2.0 reads every file written
by 1.0.x. Keys derived from a password are unchanged (same default profile, same
frozen profiles). Upgrade the programs which read the files first, together with
`cofferfile` (this package requires `cofferfile>=2.0.0,<3`).

* **Suite 1 (header authentication)** — the 32-byte header of every chunk is
  the *associated data* of AES-OCB: a modified header fails the authentication
  and raises `AuthenticationError`. Files written by 1.0.x (suite 0)
  are still readable; rewrite them to get the protection.
* **2026-12 audit** — the KDF salt is now drawn from `os.urandom` instead of
  `Crypto.Random`, and `Crypto.Random` is no longer imported at all (no
  impact on derived keys); the non-FIPS status of AES-OCB and the
  random-nonce assumption are documented in the README and
  [SECURITY.md](SECURITY.md).
* **2026-12 hardening (implemented)** — `derive()` now validates a
  caller-supplied `salt` (bytes-like, at least `salt_len` = 16 bytes, else
  `ValueError`/`TypeError`; `None` still generates a random salt) and
  refuses scrypt cost overrides below the weakest frozen profile (`N >= 2**14`, `r >= 8`,
  `p >= 1`, else `ValueError`; `allow_weak=True` accepts a weaker cost on purpose, and gives the same key). `key_len` must be 16, 24 or 32 (finding v2-A-2: a key the
  constructor refuses is refused by `derive()`). Keys derived without overrides, or with a >= 16-byte salt
  and profile-level costs, are unchanged; the frozen profiles are untouched.
* **Key copy (finding v2-A-1)** — the key is copied to immutable `bytes` when the file is opened: wiping a `bytearray` / `memoryview` key afterwards no longer changes the key used (found before the release, in unreleased code: the published 1.0.0 already copies the key, so no published version was affected).
* **`max_chunk_size`** (finding v2-C-2) — new option of `open()`, of the class and of the `zstd` and
  `tar` layers: the biggest encrypted chunk a reader accepts (default 64 MiB). Lower it for files you do
  not trust. The `atomic=True` temporary name (v2-C-5), the entry point check (F-13) and the
  `UnpatchedTarfileWarning` (v2-C-12) come from the engine: see its UPGRADING.md and [SECURITY.md](SECURITY.md).

### In 1.0 (coming from an older release)

* **KDF** — since 1.0, the default profile is 3 (AES-256, scrypt N=2^18, 256 MiB); the
  same password and salt give a different key than with the previous default.

## Keys derived from a password

The salt and the profile are not stored in the encrypted file: keep them with
your data. Explicit `key_len`, `N`, `r`, `p` override the profile; a key_len
must be 16, 24 or 32 bytes to be usable as an AES key.

| profile | parameters | notes |
|---------|-----------|-------|
| 1 | AES-128, scrypt N=2^14 | the very first releases |
| 2 | AES-256, scrypt N=2^17 | previous default |
| 3 | AES-256, scrypt N=2^18 (256 MiB) | **current default** |

```python
# Opening old data: pass the profile explicitly with the old salt
salt = load_salt_from_somewhere()
_, key = aesfile.AesCryptor.derive(password, salt, profile=2)

# Migrating: derive a new key with a new salt, rewrite the file, and store
# the profile with the salt.
salt, new_key = aesfile.AesCryptor.derive(password)
save(salt=salt, profile=aesfile.AesCryptor.KDF_PROFILES.default)
```

## Legacy files and strict mode

Read the full recipes (finding the old files with
`cofferfile.read_format_info`, streaming rewrite, deployment order) in the
engine's [UPGRADING.md](https://github.com/bibi21000/CofferFile/blob/main/UPGRADING.md).
In short: a file must be rewritten when `info.has_legacy` is true (format 0
chunks) or `0 in info.suite_versions` (written by 1.0.x: its headers are not
authenticated; `info.is_current` only looks at the chunk format). Once every
file is rewritten, refuse the legacy format with
`aesfile.open(path, "rb", aes_key=key, allow_legacy=False)`.

The engine-level hardening is implemented (files default to mode 0600,
`derive()` validates its salts and floors the KDF costs) and applies to
this wrapper too. Still planned: `allow_legacy=False` becoming the default
for reads — see the *Hardening from the security audits* section of the engine's
[UPGRADING.md](https://github.com/bibi21000/CofferFile/blob/main/UPGRADING.md).

## For maintainers

* **Add a KDF profile**: append a frozen-literal entry to `AesCryptor.KDF_PROFILES`
  and make it the `default`; never edit an existing profile. Compute the
  known-answer keys with the new profile and add them to `tests/test_kdf.py`,
  then add a row to the table above.
* **Change the cipher**: move the current `_decrypt` logic to
  `_decrypt_suite_1`, implement the new `_encrypt` / `_decrypt` and bump
  `SUITE_VERSION`. AES-OCB binds the header through its associated data
  (`AAD_SUITE = 1`), so a suite change keeps no per-chunk size overhead.
* **Key format**: a key must be exactly 16, 24 or 32 bytes; the check belongs
  in `AesCryptor.__init__`, before any file is opened.
