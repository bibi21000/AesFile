# Change Log

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/)
and this project adheres to [Semantic Versioning](http://semver.org/).

## [Unreleased]


## [3.0.1] - 2027/01/02

### Security

- Added security audit report v8.0 to `AUDITS.md` (aligned with cofferfile 3.0 engine fixes v11-C-1, v11-C-2).


## [3.0.0] - 2027/01/01

### Breaking

- Requires Python >= 3.11 and `cofferfile>=3.0.0,<4`: chunk format 2, `allow_legacy=False`, `nofollow`
  when writing, the caller's file object is not closed. Files of 1.x and 2.x stay readable.

### Added

- `context` and `anchor` arguments; tar `'a'` mode.

### Changed

- The zstd and tar layers are those of `cofferfile`.

### Tests and documentation

- The behaviour shared by the cipher packages is tested by `cofferfile_tests`
  (`tests/test_contract.py`), with the golden files of the releases before 1.0, 1.x, 2.0 and 2.1.
- README, UPGRADING and the documented chunk sizes are updated for format 2.
- `open()` accepts `write_buffer_size`, like the constructor.


## [2.1.0] - 2026/12/30

No change of the file format, of the cipher suite or of the key derivation profiles. Includes the
work of 2.0.1, which was never published on PyPI: coming from 2.0.0, everything below is new.

### Security

- Requires `cofferfile>=2.1.0,<3`: `allow_legacy="false"` no longer leaves legacy reading enabled,
  a failed close no longer commits an atomic write, the `tarfile` warning knows the 2026
  bypasses, a source with no data yet is not taken for the end of the file.

### Changed

- `allow_legacy` and `allow_weak` must be `True` or `False`: `TypeError` otherwise.
- `UnpatchedTarfileWarning` appears before Python 3.10.22, 3.11.17, 3.12.15, 3.13.16 and 3.14.9,
  and on every 3.9.
- With `atomic=True` on a symbolic link, the new file is `0600` (or `permissions=`), it no longer
  takes the mode of the target.
- **A writer garbage collected without `close()` is aborted** (with a `ResourceWarning`): no end-of-stream marker, and with `atomic=True` the destination is left untouched. It used to be sealed, partial data included (audit A-M-1).
- `aesfile.open()` returns an `AesFile` (a subclass of `EncryptFile`) in binary mode.
- After a failed write the writer refuses further writes and `close()` raises `OSError` (audit A-M-3).
- After an error a reader raises on every later read (audit A-L-1).
- `derive()` refuses `num_keys` lower than 1.
- After an explicit `abort()`, a writer whose write had failed is silent: `write()`, `flush()` and `close()` no longer raise, and the file is never sealed.
- The handling of failed and forgotten writers is now that of `cofferfile` 2.1.0, the duplicate in `AesFile` is removed.

### Fixed

- `flush()` after a failed write raises instead of returning normally (audit B-L-2).
- Text and zstd writers report the original error (`ENOSPC`...) instead of `EIO` (audit B-L-3).
- With warnings turned into errors, a forgotten atomic writer no longer leaves its temporary file (audit B-L-7).
- An invalid zstd, tar or text argument no longer destroys the existing file (audit A-H-1).
- The key length is checked in bytes, before any file is opened (audit A-L-2).
- README: the `TarBz2AesFile` example works with `'wb'` and `'rb'`, and the key example is AES-256 (audit A-L-3, A-I-5).
- Docstrings no longer describe a gzip header.
- A test of the zstd level no longer depends on random data.

### Documentation

- `SECURITY.md`: files written by 1.0.x, `tarfile` bypasses of 2026, writers, concurrency, decompressed size, symbolic links.
- `SECURITY.md`: limits of the append mode, known issues of 2.1.0, supported versions.
- `UPGRADING.md`: 2.0.x to 2.1.0 section.
- Audit reports v6.0 and v7.0 in `AUDITS.md`.

### Tests

- `tests/test_audit_perverse_2_1_0.py`: exhaustive tampering, fault injection, hostile sources and
  archives, known-answer checks of the KDF profiles. Open findings are `xfail(strict=True)`.

### Known issues

- See *Known issues* in `SECURITY.md` (audit v7.0, B-L-1, B-L-4, B-L-5, B-L-6).


## [2.0.0] - 2026/12/17

### Added

- Cipher suite 1: the header of every chunk is the associated data of AES-OCB (no size overhead).
- New options of `open()` and of the constructors: `atomic`, `verify_append` (default `True`), `permissions` and `nofollow`.
- `max_chunk_size` option of `open()`, of the class and of the `zstd` and `tar` layers: the biggest encrypted chunk a reader accepts, 64 MiB by default (finding v2-C-2).
- `derive(allow_weak=...)` and `derive(normalize=...)` (Unicode normalization form applied to a `str` password before it is encoded; off by default, so no key changes).
- `SECURITY.md` (supported versions, private reporting of vulnerabilities, what is and is not protected).

### Changed

- Requires `cofferfile>=2.0.0,<3`.
- **Files written by 2.0 can not be read by 1.0.x** (`UnsupportedVersionError: Unsupported cipher suite 1`): cipher suite 1 is written by default. 2.0 reads every file written by 1.0.x and by the original release. Appending with 2.0 to a 1.0.x file makes it unreadable by 1.0.x. Upgrade the readers first: look at UPGRADING.md.
- New files are created with mode 0600 whatever the umask (use `permissions=` for another mode). Existing files are never touched.
- `derive()` validates its inputs: a salt must be bytes-like and at least `salt_len` bytes, an empty password is refused (`ValueError`), and explicit cost overrides are floored (see below). Keys derived with the default or the frozen profiles are unchanged.
- A wrong key or modified data raises `AuthenticationError`, which is also an instance of the error of the crypto backend (existing `except` clauses still work).
- An exception leaving the `with` block of a writer aborts the file: a reader reports it as truncated (`TruncatedError`) instead of accepting a partial file.
- Invalid zstd option keys raise `TypeError` (they were silently dropped).
- The `tar` classes honour `chunk_size` (it was replaced by the default).
- Release process: a tag `vX.Y.Z` triggers the GitHub workflow (build, TestPyPI rehearsal that never blocks, PyPI with Trusted Publishing, GitHub release). `make release` runs the checks, regenerates the doc, then pushes the commit and the tag; manual `twine upload` is refused (no provenance attestation).
- Explicit scrypt cost overrides of `derive()` below the weakest frozen profile are refused (finding v2-C-3: `N >= 2**14`); `allow_weak=True` accepts them and gives the same key. `derive(key_len=...)` must be 16, 24 or 32 (finding v2-A-2).

### Documentation

- UPGRADING.md has a 1.0.x to 2.0 section.

### Security

- Requires `pycryptodome>=3.17`. Up to 3.16, pycryptodome ignores the last byte of a 15-byte AES-OCB nonce: a modified byte was accepted and the plaintext unchanged (finding A5-1). A CI job now runs the tests with the lowest supported `cofferfile`, `pycryptodome` and Python.


## [1.0.0] - 2026/12/06

### Added

- Add support for python 3.13 and 3.14

### Changed

- Use new file format (Can break your old crypted files. Look at UPGRADING.md and test it)
- AesCryptor.derive now derives a 32-byte key by default. (Can break your old crypted files. Look at UPGRADING.md and test it)
- derive now uses N=2**17 by default (Can break your old crypted files. Look at UPGRADING.md and test it)


## [0.0.5] - 2025-03-02

### Changed

- Update derivation function


## [0.0.4] - 2025-02-24

### Added

 - Test gihub publishing


## [0.0.3] - 2025-02-23

### Added

 - Add key derivation function (experimental)


## [0.0.2] - 2025-02-20

### Changes

- Rename fernet_file to aes_file
- Update doc


## [0.0.1] - 2025-02-20

### Added

- Initial import
- Split from CofferFile
