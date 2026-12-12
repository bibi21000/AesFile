# AUDITS — Security & Robustness audit reports for AesFile

This file accumulates the security and robustness audits of AesFile. Each
report is versioned and dated; new reports are appended below the last one,
so that reports can be archived and compared over time.

The shared engine (`cofferfile`) has its own report:
[CofferFile/AUDITS.md](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md) —
findings of the engine that also apply here are referenced by its IDs (F-n).
Sibling reports: [FernetFile](https://github.com/bibi21000/FernetFile/blob/main/AUDITS.md),
[NaclFile](https://github.com/bibi21000/NaclFile/blob/main/AUDITS.md),
[TinkFile](https://github.com/bibi21000/TinkFile/blob/main/AUDITS.md).

---

## Report v1.0 — 2026-12-12

| Field | Value |
|---|---|
| **Report version** | 1.0 |
| **Date** | 2026-12-12 (UTC) |
| **Auditor** | Vibe Code — async software-engineering agent (Mistral AI) |
| **Agent / model version** | `zai-glm-5-3-flash-vibe-free` |
| **Audited repository** | https://github.com/bibi21000/AesFile (commit `f9a0b11`, branch `main`) |
| **Package version** | `aesfile` 1.0.0 (engine: `cofferfile` 1.0.1) |
| **Scope** | `aesfile/` sources (322 LOC: `__init__.py`, `tar.py`, `zstd.py`), packaging metadata, test suite |
| **Threat model** | An attacker who can modify or provide an encrypted file without knowing the key; a caller who passes hostile or mistyped parameters; resource exhaustion via hostile files |

### 1. Executive summary

**Verdict: no critical or high vulnerability found.** AesFile is a thin,
well-structured wrapper around the hardened `cofferfile` engine. The
AES-OCB usage is sound: a fresh 15-byte CSPRNG nonce per chunk (no reuse),
the chunk header authenticated as OCB associated data since cipher suite 1,
and the key validated (16/24/32 bytes) in the constructor *before* any file
is opened. The one item specific to this project is a **bandit B413 (High)
finding on `import Crypto.Random`** — a false positive (the project uses
`pycryptodome`, the maintained fork, not the abandoned PyCrypto), but it
should be silenced properly (A-1) because the `Crypto` namespace is
ambiguous when PyCrypto or pycryptodomex is also installed.

| Severity | Count |
|---|---|
| Critical / High | 0 (bandit B413 assessed as false positive, see A-1) |
| Medium | 2 (inherited from the engine: F-3, F-5) |
| Low | 4 (A-1, F-1, F-2, F-6) |
| Info | 3 (A-2, A-3, F-4) |

### 2. Method and environment

Full read of the three modules; adversarial probing of the key handling and
of the OCB chunk format; tampering tests through the public API; full test
suite run; `ruff` and `bandit` static analysis; `pip-audit` dependency scan.
Environment: Python 3.12.14, Linux, `pycryptodome` 4.7.0, `cofferfile` 1.0.1.

### 3. Design review — what holds up

* **AES-OCB, chunk by chunk.** Each chunk is sealed with its own random
  15-byte nonce (`cipher.nonce` from pycryptodome's CSPRNG) stored in front
  of the ciphertext as `tag + nonce + ciphertext`. Verified: encrypting the
  same plaintext twice never produces the same bytes, and two files of
  identical data differ — a naive ECB-style or fixed-nonce mistake would
  have been visible here.
* **Header authentication (suite 1).** The chunk header (format version,
  cipher suite) is passed as OCB associated data: flipping any header word
  (e.g. downgrading the format version) fails the MAC → `AuthenticationError`
  (verified; covered by the new boundary tests).
* **Key handling.** `AesCryptor.__init__` refuses a missing key and a key
  whose length is not 16/24/32 bytes *before* `EncryptFile` opens anything —
  an invalid key no longer truncates an existing file (verified). `str` and
  `int` keys are refused; `bytearray`/`memoryview` are accepted. The key is
  never echoed in error messages (verified).
* **KDF.** Versioned, frozen scrypt profiles (1: AES-128/N=2¹⁴ — the
  original default; 2: AES-256/N=2¹⁷; 3: AES-256/N=2¹⁸ — the current
  default, the OWASP scrypt minimum of 128 MiB). `num_keys=N` returns N
  usable keys (verified). Known-answer equivalence between profiles and
  explicit parameters is tested in the suite.
* **Layering.** `aesfile.tar.TarFile` = tar over `aesfile.zstd.AesFile`
  (zstd) over the encrypted file, with `AbortOnErrorMixin` so an exception
  leaving a `with` block leaves an unsealed (truncated) file rather than a
  complete-looking one, and `SafeExtractionMixin` (tarfile `data_filter`)
  for extraction. Consistent with the engine.

### 4. Findings

| ID | Severity | Where | Finding |
|---|---|---|---|
| A-1 | **Low — Fixed** | `aesfile/__init__.py` (`_imp_Crypto_Random`) | **bandit B413 (High) — `import Crypto.Random`** matches the blacklist of the abandoned PyCrypto. This is a *false positive* (the dependency is `pycryptodome`), but the shared `Crypto` top-level namespace is genuinely ambiguous: a stray install of the real PyCrypto, or of `pycryptodomex` (which uses `Cryptodome`), can break or shadow imports. **Fixed:** the only use of `Crypto.Random` was the salt generation in `derive()`, now delegated to the engine's `_derive_salt` (which uses `secrets.token_bytes`, i.e. `os.urandom`-equivalent); the `_imp_Crypto_Random` lazy loader was removed, so the `Crypto.Random` module is no longer imported at all. bandit B413 no longer fires. |
| A-2 | **Info** | cipher choice | **AES-OCB is pycryptodome-specific and absent from FIPS-validated stacks.** Fine for this project's audience; worth a note in the README for users with FIPS constraints. |
| A-3 | **Info** | `AesCryptor._encrypt` | **Nonce uniqueness rests on the CSPRNG** (15 random bytes per chunk). The birthday bound is negligible for any realistic file (≈2⁶⁰ chunks); no action needed, but a hardware RNG failure would silently weaken confidentiality — standard caveat for random-nonce AEAD. |
| F-1 | **Low — Fixed** | `AesCryptor.derive` | Caller-supplied **salt not validated**: `salt=b""`, `salt=b"x"` and even a `str` salt (converted internally by pycryptodome) are accepted. **Fixed in the engine:** `derive()` now uses `Cryptor._derive_salt` — a salt must be bytes-like and at least `salt_len` (16) bytes, otherwise `ValueError`/`TypeError`. Verified by `tests/test_audit_edges.py::test_derive_refuses_short_caller_salts`. |
| F-2 | **Low — Fixed** | `AesCryptor.derive` | **Cost overrides unbounded below** (scrypt path): `N=2` derives a weak key silently. The Argon2-based wrappers have backend floors; this one does not. **Fixed in the engine:** `Cryptor._check_scrypt_costs` enforces `N >= 2**10`, `r >= 8`, `p >= 1` (`ValueError` otherwise) on the final parameters; the frozen profiles are above the floors. Verified by `tests/test_audit_edges.py::test_derive_floors_weak_scrypt_cost_overrides`. |
| F-3 | **Medium** (residual, confirmed) | engine | **Legacy downgrade via the unauthenticated chunk header** while `allow_legacy=True` (default). Applies to AesFile files exactly as to the engine. |
| F-5 | **Medium** (hygiene) | engine | **New files inherit the umask** (0644) instead of 0600. |
| F-6 | **Low** (UX) | engine | Confusing error paths (`IndexError` for an unknown cryptor, `FileNotFoundError: ''` with no filename/fileobj). |

### 5. Supply chain

`pip-audit`: **no known vulnerabilities** in `pycryptodome` 4.7.0 or
`cofferfile` 1.0.1. `pycryptodome` is actively maintained. The dependency
pin is loose (`pycryptodome`, no lower bound) — a `>= 3.x` floor and the
explicit note that `pycryptodomex` is *not* supported would remove the
namespace ambiguity of A-1.

### 6. Test suite

Full suite: **182 passed** (155 before this audit + 26 added, then the
remediation pass hardened the F-1/F-2 characterizations into negative
tests). The new `tests/test_audit_edges.py` covers key-length boundaries,
key types, error hygiene, no-truncation-on-bad-key, nonce freshness,
tamper/wrong-key detection (payload and header), `num_keys` derivation, and
the hardened F-1 (`test_derive_refuses_short_caller_salts`) and F-2
(`test_derive_floors_weak_scrypt_cost_overrides`) tests.

### 7. Prioritized recommendations

After the remediation pass, the remaining items in priority order:

1. **A-2** — note the FIPS constraint of AES-OCB in the README.
2. **F-3** — plan the `allow_legacy=False` default after a rewrite pass
   (engine).

### 8. Report history

| Version | Date | Auditor | Changes |
|---|---|---|---|
| 1.0 | 2026-12-12 | Vibe Code (`zai-glm-5-3-flash-vibe-free`, Mistral AI) | Initial full audit; 9 findings; 26 boundary tests added (`tests/test_audit_edges.py`) |
| 1.0 (updated in place) | 2026-12-12 | Vibe Code (`zai-glm-5-3-flash-vibe-free`, Mistral AI) | Remediation pass: A-1 **fixed** (`Crypto.Random` no longer imported; salt from the engine's `secrets`-based helper), F-1/F-2 **fixed** via the engine (`_derive_salt` / `_check_scrypt_costs`); suite at 182 passed |

---
*End of report v1.0.*
