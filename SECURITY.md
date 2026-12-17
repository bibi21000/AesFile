# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 2.0.x   | yes: security fixes are released as 2.0.y |
| < 2.0   | **no**: upgrade. The files written by 1.0.x stay readable (see [UPGRADING.md](https://github.com/bibi21000/CofferFile/blob/main/UPGRADING.md)) |

## Reporting a vulnerability

**Please do not open a public issue** for a vulnerability.

Use the private reporting of GitHub: on the page of the repository, *Security* tab, then
*Report a vulnerability*, or directly
<https://github.com/bibi21000/AesFile/security/advisories/new>.

Please give the version of the package and of Python, what you expected and what
happens, and a minimal reproduction (a file and the key to open it, when it is
about the format). Say whether it breaks confidentiality, integrity (a modified,
removed, reordered or replayed chunk read without error) or availability
(memory, disk, CPU).

This is a project maintained by one person, on a best-effort basis: expect an
acknowledgement within about a week and no fixed deadline for the fix. A confirmed
vulnerability is fixed in a new release, published with a GitHub security advisory
and an entry in [CHANGELOG.md](CHANGELOG.md); the reporter is credited unless they
prefer not to be.

## What is protected, and what is not

With the key, the library protects the **confidentiality and the integrity** of
the data, of the **order and number of the chunks**, of the **end of the stream**
(a truncated, reordered or spliced stream raises an error) and, since 2.0, of the
**chunk header** (cipher suite 1). See [FORMAT.md](https://github.com/bibi21000/CofferFile/blob/main/FORMAT.md).

It does **not** protect:

* the metadata: the size of the file, the number of chunks and the moments at
  which they were written are visible to whoever holds the file;
* the key: how you store it, rotate it and erase it is up to you. The KDF
  (`derive()`) turns a password into a key, but its **salt and profile are not
  stored in the file**: keep them with your data;
* the identity of a file: a whole stream from another file encrypted with the same
  key can be inserted, replayed or swapped. Bind a name or a record id to the data
  yourself when it matters (see *Documented limits* in [FORMAT.md](https://github.com/bibi21000/CofferFile/blob/main/FORMAT.md));
* anything against someone who holds the key.

Things to do on your side:

* **Streaming.** Data is returned as it is decrypted, and the end-of-stream marker is
  only checked at the end. Do not act on what you read (extract, parse, execute,
  delete the source) before the end was reached without error, or call `verify()`
  first.
* **Untrusted files.** A reader allocates a chunk *before* it can authenticate it.
  The default limit is 64 MiB; pass `max_chunk_size` (for example
  `max_chunk_size=1024 * 1024`) when you open files you do not trust and know the
  `chunk_size` they were written with.
* **tar archives.** `extract()` and `extractall()` use the `data` filter of
  `tarfile`, which was bypassable (CVE-2025-4517 and related CVEs) before Python
  3.9.23, 3.10.18, 3.11.13, 3.12.11 and 3.13.4. Run a patched Python when you
  extract an archive you do not fully trust. Where the interpreter has no extraction
  filter at all, `UnsafeExtractionError` is raised.
* **Permissions.** New files are created with mode 0600; `atomic=True` writes a
  temporary file in the destination directory and renames it when the file is closed.

The reports in [AUDITS.md](AUDITS.md) were produced with AI models: they record what
was checked and what was found, they are **not** the certification of an independent
audit.

## AES-OCB specifics

* The cipher is AES in OCB mode, from `pycryptodome`. **It is not part of a
  FIPS-validated module**: do not use this package where FIPS 140 validated
  cryptography is required.
* `pycryptodome>=3.17` is required. Older releases ignore the last byte of a 15-byte
  OCB nonce, so a modified nonce byte was accepted (the plaintext stayed unchanged).
* The nonce (15 bytes) is drawn at random for every chunk. A repeat under one key
  is astronomically unlikely at any realistic volume, but it is not impossible by
  construction: that is the usual assumption of random-nonce designs.
* 16 and 24 byte keys are accepted: AES-128 has a 128-bit security ceiling. `derive()`
  gives 32 bytes by default.
