# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 2.1.x   | yes: security fixes are released as 2.1.y |
| < 2.1   | **no**: upgrade. The files written by 1.0.x and 2.0.x stay readable (see [UPGRADING.md](https://github.com/bibi21000/CofferFile/blob/main/UPGRADING.md)) |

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
* **the list of appended sessions** (`'a'` mode): each session is a sealed stream of its
  own. Without the key, whole sessions can be removed (the first, the last...), reordered
  or replayed, and the file still reads without error, even with `allow_legacy=False`. For
  a log or a ledger, number your records inside the data and keep the expected count
  elsewhere, or rewrite the whole file (`'w'`, `atomic=True`);
* anything against someone who holds the key.

* **files written by 1.0.x** read with `allow_legacy=True` (the default): their chunk
  header is not authenticated, so whoever holds the file can, without the key, turn their
  chunks into legacy ones and then drop, reorder or cut them without any error. Legacy
  chunks of an old file written with the same key can also be added to a 2.x file. Pass
  `allow_legacy=False`, and rewrite 1.0.x files with 2.x.

Things to do on your side:

* **Close your writers** (`with` or `close()`). A writer of this package which is garbage
  collected while open is aborted. A wrapper of your own around `AesFile` (for example
  `io.TextIOWrapper` or `bz2.BZ2File`) closes it normally, and so seals what was written.
* **One writer at a time.** There is no lock: two writers appending to one file make it
  unreadable.
* **Compressed data.** `aesfile.zstd` sets no limit on the decompressed size: bound what
  you read from a file you do not trust.
* **`atomic=True` on a symbolic link** replaces the link by a regular file with mode
  `0600` (or `permissions=`); the target is not modified.
* `close()` also closes a `fileobj` you passed.

* **Streaming.** Data is returned as it is decrypted, and the end-of-stream marker is
  only checked at the end. Do not act on what you read (extract, parse, execute,
  delete the source) before the end was reached without error, or call `verify()`
  first.
* **Untrusted files.** A reader allocates a chunk *before* it can authenticate it.
  The default limit is 64 MiB; pass `max_chunk_size` (for example
  `max_chunk_size=1024 * 1024`) when you open files you do not trust and know the
  `chunk_size` they were written with.
* **tar archives.** `extract()` and `extractall()` use the `data` filter of
  `tarfile`. Bypasses of this filter keep being found: to extract an archive you do not
  fully trust, run Python 3.10.22, 3.11.17, 3.12.15, 3.13.16, 3.14.9 **or later** (always
  the latest patch release). Older releases, and every 3.9, emit
  `UnpatchedTarfileWarning`; its silence does not cover advisories published after this
  release. Where the interpreter has no extraction filter, `UnsafeExtractionError` is
  raised.
* **Permissions.** New files are created with mode 0600; `atomic=True` writes a
  temporary file in the destination directory and renames it when the file is closed.

## Known issues

Open in 2.1.0 (audit v7.0 in [AUDITS.md](AUDITS.md)). None lets data be read or forged.

* A **reader** keeps a reference to your key object: do not wipe a `bytearray` key before
  the reader is closed (B-L-1).
* Do not take `write_buffer_size` from untrusted input: a huge value empties the file
  opened in `'w'` mode without `atomic=True` (B-L-4).
* `aesfile.tar` does not support the `'a'` mode (B-L-5), and an exception in its `with`
  block leaves the file open until the object is dropped (B-L-6).
* Do not write from both sides of a `fork()` with one open writer: the file becomes
  unreadable.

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
