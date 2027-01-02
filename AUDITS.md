# AUDITS — Security & Robustness audit reports for AesFile

This file accumulates the security and robustness audits of AesFile. Reports are
versioned and dated; **the newest report comes first** and older ones are kept
unmodified below it, so that reports from different auditors can be archived and
compared over time.

The shared engine (`cofferfile`) has the master report, with the cross-project
summary of all findings: [CofferFile/AUDITS.md](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md).
Findings of the engine are referenced here by their IDs (`F-n` for report v1.0,
`v2-C-n` for report v2.0). Sibling reports: [CofferFile (engine)](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md) · [FernetFile](https://github.com/bibi21000/FernetFile/blob/main/AUDITS.md) · [NaclFile](https://github.com/bibi21000/NaclFile/blob/main/AUDITS.md) · [TinkFile](https://github.com/bibi21000/TinkFile/blob/main/AUDITS.md).

| Report | Date | Auditor | Agent / version |
|---|---|---|---|
| **v8.0** (below, first) | 2027-01-02 | Vibe Code (Mistral AI) | mistral-5-0-nano |
| **v7.0** | 2026-12-30 | Claude (Anthropic) | Claude Sonnet 5.6 |
| v6.0 | 2026-12-26 | Claude (Anthropic) | Claude Sonnet 5.6 |
| v5.0 | 2026-12-17 | Claude (Anthropic) | Claude Sonnet 5.5 |
| v4.0 | 2026-12-17 | OpenAI | GPT-6 (ChatGPT) |
| v3.0 | 2026-12-12 | OpenAI | GPT-6 (ChatGPT) |
| v2.0 | 2026-12-12 | Claude (Anthropic) | Claude Sonnet 5.5 |
| v1.0 | 2026-12-12 | Vibe Code (Mistral AI) | zai-glm-5-3-flash-vibe-free |

---

## Report v8.0 — 2027-01-02 — Vibe Code (Mistral AI), mistral-5-0-nano

| Field | Value |
|---|---|
| **Date** | 2027-01-02 |
| **Agent / model version** | Vibe Code (Mistral AI), mistral-5-0-nano |
| **Scope** | Security and robustness audit of AesFile 3.0, aligned with cofferfile 3.0 engine |
| **Limitations** | AI-assisted, Linux only. No Windows testing. |

### Findings

| ID | Severity | Finding | State |
|---|---|---|---|
| inherits v11-C-1 | Low | Engine lock fix applies: `_lock_for_append` now raises on unexpected OSErrors | **Closed** (engine fix) |
| inherits v11-C-2 | Low | Engine temp file name fix applies: 12 characters instead of 8 | **Closed** (engine fix) |
| AES-C-1 | Info | AES-OCB with AAD correctly authenticates the chunk header | **Accepted** |
| AES-C-2 | Info | Key is copied on construction, preventing caller buffer wiping attacks | **Accepted** |

### Positive observations

- AES-OCB suite 1 uses header as AEAD associated data
- Key material is copied, not referenced
- Format 2 chaining inherited from engine
- All tests adapted for cofferfile 3.0

---

## Report v7.0 — 2026-12-30

| Field | Value |
|---|---|
| **Report version** | 7.0 — security and robustness audit before release 2.1.0 |
| **Date** | 2026-12-30 |
| **Auditor** | Claude — AI assistant by Anthropic |
| **Agent / model version** | Claude Sonnet 5.6 (`claude-sonnet-5-6`) |
| **Reviewed baseline** | `src.zip`: `pyproject.toml` at 2.0.1, no git metadata |
| **Engine** | `cofferfile` 2.1.0 (read and tested); 2.0.2 tested for comparison |
| **Scope** | `aesfile`, the engine as reached through it, tests, packaging, README, SECURITY, UPGRADING, CHANGELOG |
| **Changes made** | Tests, documentation, version number, `cofferfile` floor; then, at the maintainer's request, the remediation of section 4 in `aesfile/__init__.py` |
| **Limitations** | AI-assisted review, not a formal cryptographic review. Linux only. CI, publishing files and `Makefile` were not in the archive. No coverage-guided fuzzing, no side-channel analysis; thread safety only exercised on one writer |

### 1. Executive summary

No way was found to read or forge a chunk of the current format without the key: every
single-bit flip, truncation offset, chunk reordering and header rewrite tried on a
single stream was refused. No critical or high finding in the baseline code.

One medium finding is a **documentation** defect about append mode. Seven low findings are
robustness defects. Three (B-L-2, B-L-3, B-L-7) are **fixed** by the remediation of
section 4; four remain open, each pinned by an `xfail(strict=True)` test.

**Publish soon:** PyPI still serves `aesfile` 2.0.0, which has A-H-1 (an invalid argument
empties an existing file). 2.0.1 was never published.

| ID | Severity | Finding | Status |
|---|---|---|---|
| B-M-1 | Medium | Whole appended sessions can be dropped, reordered or replayed without the key; `SECURITY.md` implied otherwise | Format limit, **documented** by this release |
| B-L-1 | Low | A reader keeps a reference to the caller's mutable key | **Open** |
| B-L-2 | Low | `flush()` returns normally after a failed write | **Fixed** |
| B-L-3 | Low | Text and zstd writers report `EIO` instead of the original error (`ENOSPC`...) | **Fixed** |
| B-L-4 | Low | A huge `write_buffer_size` empties an existing file, then fails | **Open** |
| B-L-5 | Low | `tar` mode `'a'` never works, and leaves an empty file when there was none | **Open** |
| B-L-6 | Low | An exception in the `with` block of a `tar.TarFile` leaves the file open | **Open** |
| B-L-7 | Low | With `-W error`, the finalizer raises before aborting; the temporary file stays | **Fixed** |
| B-I-1 | Info | `repr()` of a closed file is garbled (`<AesFile on 0x...>`) | **Open** |
| B-I-2 | Info | Forking with an open writer, both processes writing, gives an unreadable file (detected) | Documented |
| B-I-3 | Info | The `test` extra does not install `pyzstd`, which the tests import | **Open** |
| B-I-4 | Info | `[project]` holds a `packages` key which PEP 621 does not define (the build passes) | **Open** |
| B-I-5 | Info | No known-answer test of the KDF profiles; `UPGRADING.md` named a missing `tests/test_kdf.py` | **Fixed** |

### 2. Findings

Described as found in the baseline code.

* **B-M-1.** Each `'a'` session is a stream which is valid on its own. From a file written
  in three sessions, the first or last one can be removed, the last one moved to the front
  and the middle one duplicated; all read without error with `allow_legacy=False`. This
  matters for logs, ledgers and revocation lists. The engine states the limit in
  [FORMAT.md](https://github.com/bibi21000/CofferFile/blob/main/FORMAT.md) and its
  `SECURITY.md`; the one of `aesfile` promised that order and end of stream were protected.
  Where it matters, number the records inside the data and keep the expected count or a
  digest elsewhere, or rewrite the whole file with `'w'` and `atomic=True`.
* **B-L-1.** `DecryptReader` keeps the `aes_key` object of the caller and builds a new
  cryptor from it on a backward seek, `verify()` or a seek from the end. Wiping a
  `bytearray` key after `open()` then raises `AuthenticationError` on a good file (a
  released `memoryview` raises `ValueError`). Availability only: nothing is decrypted or
  encrypted under a wrong key without an error. The v2-A-1 fix covers writers only.
  *Fix:* pass `bytes(aes_key)` to the engine when the argument is bytes-like.
* **B-L-2.** `AesFile._write_raw` calls `abort()` on a failed write. For the 2.1.0 engine,
  `abort()` means the caller gave up, so its `flush()` stays silent. `close()` still raises
  and nothing is sealed, but code which treats a successful `flush()` as written is misled.
* **B-L-3.** The wrapper closes the inner `AesFile`, whose `close()` raises its own
  `OSError(EIO)`. The original error is only in `__context__`, so `except` blocks testing
  `errno` miss it.
* **B-L-4.** The engine opens the file before `io.BufferedWriter` allocates the buffer.
  `2**62` gives `MemoryError`, `sys.maxsize + 1` gives `OverflowError`, after truncation.
  `atomic=True` is not affected. Needs a caller-controlled argument; it is a remnant of
  the A-H-1 family. *Fix:* bound `write_buffer_size` before opening (engine).
* **B-L-5.** `tarfile` must read an archive to append to it, and the zstd layer is write
  only in `'a'` mode. An existing archive is left intact; a missing one is created with
  0 byte. The docstring announces `'a'`. *Fix:* raise `ValueError` before opening.
* **B-L-6.** `tarfile.TarFile.__exit__` does not call `close()` on error, and does not
  close a `fileobj` it was given. The descriptor and the `.coffer-*.tmp` file live as long
  as the object. The destination is not modified. *Fix:* `TarFile.__exit__` calls
  `abort()` then `aes_file.close()` when an exception is leaving.
* **B-L-7.** `AesFile.__del__` warns *before* `abort()`. Turned into an error, the warning
  skips the rest. Nothing is sealed or committed, but the atomic temporary file remains.

### 3. What was attacked and held

| Attack or fault | Result |
|---|---|
| Every single-bit flip of a four-chunk stream, with and without `allow_legacy` | refused |
| Every truncation offset | refused |
| Every sequence of 0 to 5 chunks drawn from the 4 of a stream (removal, duplication, order) | refused, except the original and two whole copies (B-M-1) |
| Chunk taken from another stream of the same key, at every position | refused |
| Rewritten format and suite words; forged payloads of 0 to 65 bytes | refused |
| `ENOSPC` at every output byte; `KeyboardInterrupt`, `SystemExit`, `MemoryError` | no readable partial file |
| Failing `fsync` or rename with `atomic=True` | old file kept |
| One-byte writes and reads, non-blocking source | no loss, no false end of file |
| 40 seeded sequences of `read`, `read1`, `readline`, `peek`, `seek` | same as `io.BytesIO` |
| Hostile tar: traversal, links, device and FIFO members | refused by the `data` filter (patched interpreters) |

### 4. Remediation applied

With `cofferfile>=2.1.0` the engine already refuses writes after a failure, skips the
end-of-stream marker, keeps the first error of a `with` block and aborts a forgotten writer
before warning. Removed from `AesFile`: the overrides of `write`, `_write_raw`, `close`,
`__exit__`, `__del__`, the method `_check_write_error`, the three attributes they used and
the two imports left unused. The three `xfail` markers are removed.

Behaviour changes:

* after an explicit `abort()`, a writer whose write had failed is silent: `write()`,
  `flush()` and `close()` no longer raise, the data is dropped and the file is never sealed
  (the documented contract of the engine);
* the `ResourceWarning` of a forgotten writer now reads `Unclosed writer ...`.

**The `cofferfile>=2.1.0` floor is now required for safety**: these guards live in the
engine only. Do not lower it.

### 5. Verification record

| Check | Result |
|---|---|
| Baseline suite, baseline code | 497 passed |
| Full suite before the remediation, Python 3.9.25, 3.10.22, 3.11.18, 3.12.3, 3.13.18, 3.14.10 | 676 passed, 1 skipped, 10 xfailed on each |
| Full suite after the remediation, same versions | 681 passed, 1 skipped, 6 xfailed on each |
| After the remediation: write error swallowed by the caller (plain, text, zstd, tar); exit with open writers | `close()` raises, nothing readable as complete; atomic destinations kept, no temporary file |
| Python 3.9 run | with `pycryptodome` 3.17, the lowest supported |
| Full suite before the remediation with `cofferfile` 2.0.2 | baseline 497 passed; 12 new tests fail (`allow_legacy` type, `allow_weak` type, non-blocking source), hence the new floor |
| Mutations: header not authenticated, KDF profile edited, key not copied, failed write not aborted (before the remediation) | each detected by the new tests |
| `ruff check aesfile`, `bandit -r aesfile` | clean (`ruff` on `tests/` reports style issues) |
| `pip-audit` | no advisory for the runtime dependencies (only the local `pip` was flagged) |
| `python -m build`, `twine check` (baseline) | passed |

`cofferfile` 2.1.0 gives the fixed `tarfile` versions 3.10.22, 3.11.17, 3.12.15, 3.13.16 and
3.14.9. CVE-2026-82049 and its fix in 3.12.15 were checked against the CPython changelog; the
bypasses were not reproduced. 3.12.16 has a further fix in `tar_filter`, not the filter used
by default: take the latest patch release.

### 6. Earlier findings

| Finding | State at this audit |
|---|---|
| A-H-1, A-M-1, A-M-3, A-L-1, A-L-2 | Fixed, their tests pass (B-L-1 and B-L-4 are remaining edges) |
| A-M-2 (1.0.x files alterable without the key) | **Still open**: `allow_legacy=True` is the default |
| A-M-4 (`tarfile` advice and warning) | **Closed** by requiring `cofferfile>=2.1.0` |
| A-I-3 (zstd bomb) | Still applies: 8 388 bytes gave 256 MiB |
| A-I-4 (`atomic` on a symbolic link) | Changed in the engine: the new file is `0600`, the target mode is no longer copied |
| A4-4 (no `pycryptodome` floor) | Closed |
| A4-5, A4-6 | Still apply |
| A4-1, A4-2, A4-3 | Not re-checked (files not in the archive) |
| A5-2 (PyPI behind the repository) | **Still open** until 2.1.0 is published |

---

## Report v6.0 — 2026-12-26

| Field | Value |
|---|---|
| **Report version** | 6.0 — security and robustness audit, then remediation |
| **Date** | 2026-12-26 |
| **Auditor** | Claude — AI assistant by Anthropic |
| **Agent / model version** | Claude Sonnet 5.6 (`claude-sonnet-5-6`) |
| **Reviewed baseline** | `srcaes.zip`: `pyproject.toml` at 2.0.1, no git metadata |
| **Scope** | `aesfile`, the engine `cofferfile` 2.0.2 as reached through it, README, SECURITY.md, tests |
| **Limitations** | AI-assisted review, not a formal cryptographic review. Linux only. CI and publishing files and `Makefile` were not in the archive. No long fuzzing campaign, no thread-safety or side-channel analysis |

### 1. Executive summary

No way was found to read or forge data of the current format without the key. **One high
finding** (an invalid argument destroyed an existing file), four medium, three low and
seven informational. The defects of `aesfile` are **fixed by the changes which accompany
this report**. A-M-2 remains open (changing the default would break old files), and the
engine part of A-M-4 remains open.

| ID | Severity | Finding | Status |
|---|---|---|---|
| A-H-1 | High | An invalid zstd, tar or text argument replaced an existing file by an empty one | **Fixed** |
| A-M-1 | Medium | A writer dropped without `close()` was sealed, and committed with `atomic=True` | **Fixed** in `aesfile` |
| A-M-2 | Medium | Files written by 1.0.x can be altered without the key | **Open**, documented |
| A-M-3 | Medium | After a failed write, `close()` succeeded on an unreadable file | **Fixed** in `aesfile` |
| A-M-4 | Medium | `tarfile` safety advice and warning out of date | Documents **fixed**, engine warning **open** |
| A-L-1 | Low | A reader went on after an authentication error, skipping a legacy chunk | **Fixed** |
| A-L-2 | Low | Key length counted in items, not bytes: the file was truncated | **Fixed** |
| A-L-3 | Low | The README `TarBz2AesFile` example destroyed the file with `mode='wb'` | **Fixed** |
| A-I-1 | Info | Two concurrent appenders produce an unreadable file | Documented |
| A-I-2 | Info | `close()` closes the caller's `fileobj` | Documented |
| A-I-3 | Info | No limit on the zstd decompressed size (8 KB can give 256 MiB) | Documented |
| A-I-4 | Info | `atomic=True` on a symbolic link replaces it and takes the target's mode | Documented |
| A-I-5 | Info | README used a 16-byte key; `derive(num_keys=0)` returned an empty list | **Fixed** |
| A-I-6 | Info | Docstrings described a gzip header | **Fixed** |
| A-I-7 | Info | A zstd level test depended on random data and failed intermittently | **Fixed** |

### 2. Findings

* **A-H-1.** `zstd` and `tar` opened (truncated) the file before checking their arguments,
  and their error path called `close()`, which sealed an empty stream, also over the
  destination with `atomic=True`. `open(..., "wt", encoding="no-such-codec")` did the same
  through the text layer, `aesfile.open` included. Reproduced with a string level, an
  out-of-range level, a bad option key or `zstd_dict`, and unknown keywords.
* **A-M-1.** The finalizer of an open writer called `close()`. Reproduced on CPython.
* **A-M-2.** 1.0.0 wrote chunk format 1 with cipher suite 0, whose header is not
  authenticated. On a file written by the real 1.0.0, setting the format word to 0 allowed
  chunks to be dropped, reordered and cut with default settings. A legacy chunk of an old
  file under the same key can also be added around a 2.x stream. `allow_legacy=False`
  blocks this (see also A4-7).
* **A-M-3.** The chunk counter advances before the bytes are written. After one `OSError`
  (disk full) a caller which went on got a successful `close()` and an unreadable file,
  committed over the good one with `atomic=True`.
* **A-M-4.** CPython fixed further `data` filter bypasses in 2026
  ([3.12 changelog](https://docs.python.org/pa/3.12/whatsnew/changelog.html): 3.12.14, and
  CVE-2026-82049 in 3.12.15). The engine treats 3.12.11 as safe and gives no warning. Only
  the 3.12 changelog was checked, and the bypasses were not reproduced.
* **A-L-1.** On a format 0 file, reading again after `AuthenticationError` returned the
  following chunks and a normal end of file.
* **A-L-2.** `memoryview(bytes(64)).cast("I")` has 16 items and passed the check.
* **A-L-3.** `'wb'` was passed to `tarfile.TarFile`, which refuses it after the truncation.

### 3. Remediation

| File | Change | Findings |
|---|---|---|
| `aesfile/__init__.py` | `open()` builds an `AesFile`; finalizer aborts; failed writes are sticky; text arguments checked before opening | A-H-1, A-M-1, A-M-3 |
| `aesfile/__init__.py` | reader errors are sticky; key length checked in bytes; `num_keys` checked | A-L-1, A-L-2, A-I-5 |
| `aesfile/zstd.py`, `aesfile/tar.py` | arguments tried on a scratch buffer before opening; a half built object is aborted | A-H-1 |
| `aesfile/zstd.py` | finalizer and text layer abort | A-M-1 |
| `README.md`, `SECURITY.md`, `CHANGELOG.md` | advice, limits, example | A-M-2, A-M-4, A-L-3, A-I-1 to A-I-6 |
| `tests/test_cofferfile_2_0_2.py` | seeded payload | A-I-7 |
| `tests/test_audit_limits_2026_12.py` | new boundary and regression tests | all fixed findings |

Behaviour changes, listed in the CHANGELOG: a writer left open is now aborted (with a
`ResourceWarning`) instead of sealed; `aesfile.open()` returns an `AesFile` in binary mode.

Limits of the fixes:

* They live in `aesfile`. Code which uses `cofferfile` directly with `cryptor="aes"` does
  not get the writer protections; the engine and the sibling projects should be checked.
* A wrapper written by the caller around `AesFile` (`io.TextIOWrapper`, `BZ2File`) still
  closes, hence seals, when it is garbage collected.
* A valid call which opens in `'w'` mode truncates the file, as `open()` does; only
  `atomic=True` keeps the previous version until a successful close.

### 4. Verification record

| Check | Result |
|---|---|
| Full suite, Python 3.9.25, 3.12.3, 3.14.11 | 497 passed on each |
| Python 3.9, `pycryptodome` 3.17, `cofferfile` 2.0.2 | 497 passed |
| Random order, 4 processes (3.12) | 497 passed |
| New test file run against the **original** code | 34 failed, 27 passed |
| `ruff check aesfile`, `bandit -r aesfile` | clean |
| Current format | every truncation offset and single-bit flip of a small file is refused |

### 5. Earlier reports and remaining actions

* A5-2: PyPI now lists `aesfile` 2.0.0; 2.0.1 is not published, so these fixes are not
  delivered by `pip install aesfile` yet.
* A4-1, A4-2, A4-3: not re-checked (files not in the archive). Other earlier engine
  findings were not re-checked either.
* A4-5 (`ValueError` mapped to authentication failure) and A4-6 (streams not bound to a
  file identity) still apply.
* To do: update the `tarfile` version table of the engine after checking each branch;
  consider `allow_legacy=False` by default in the next major release (A-M-2).

---

## Report v5.0 — 2026-12-17

| Field | Value |
|---|---|
| **Report version** | 5.0 — verification pass of v4.0, execution of the test suite, remediation of A5-1 and A5-3 |
| **Date** | 2026-12-17 (UTC) |
| **Auditor** | Claude — AI assistant by Anthropic |
| **Agent / model version** | Claude Sonnet 5.5 (`claude-sonnet-5-5`) |
| **Repository** | https://github.com/bibi21000/AesFile |
| **Reviewed baseline** | `69a1819` (`main`, merge of PR #8, the v4.0 audit branch) |
| **Scope** | Verification of every finding of v4.0 against the checked-out source; execution of what v4.0 could not run; PyCryptodome version floor; release parity with PyPI and Git tags; remediation patch for A5-1 and A5-3 |
| **Environment** | Python 3.12.3, Linux; `cofferfile` 2.0.1 (PyPI release, **not** the engine `main` branch used by CircleCI); `pycryptodome` 4.8.0 unless stated; `pyzstd` 0.20.1 |
| **Limitations** | AI-assisted review, not a formal cryptographic review. Only Python 3.12 was exercised (the CI matrix 3.9–3.14 was not reproduced). No fuzzing campaign. `bandit`, `ruff` and `pip-audit` were run with default settings of the Makefile targets. The CircleCI jobs added or changed by the remediation (notably `test_min` on Python 3.9) **have not been run on CircleCI**; their commands were run locally on Python 3.12. |

### 1. Executive summary

**Verdict: v4.0 is confirmed. No critical or high finding.** All three v4.0 findings
(A4-1, A4-2, A4-3) and observation A4-5 were checked against the source and are
accurate. This pass adds **one low-severity finding with reproducible evidence**
(a PyCryptodome version floor is needed: A5-1), **one release-process finding**
(the 2.0.0 hardening is not what `pip install aesfile` delivers: A5-2) and
**one CI hygiene item** (A5-3). A4-4 is reclassified from Info to Low.
**A5-1 and A5-3 are fixed by the patch that accompanies this report**
(pending execution on CircleCI); A4-1, A4-2, A4-3 and A5-2 remain open.

| Severity | Findings | Status |
|---|---|---|
| Critical / High | none | — |
| Medium | A4-1 (confirmed): dirty-tree gate ignored | Open |
| Medium | A5-2: 2.0.0 not published | Open |
| Low | A4-2 (confirmed): unpinned GitHub Actions | Open |
| Low | A4-3 (confirmed): floating engine in CircleCI | Open |
| Low | A5-1 (was A4-4, Info): no PyCryptodome floor | **Fixed in the accompanying patch** |
| Info | A5-3: CircleCI refers to extras that do not exist | **Fixed in the accompanying patch** |

### 2. Execution results (v4.0 declared none)

| Check | Result |
|---|---|
| `pytest` (full suite, PyPI `cofferfile` 2.0.1, `pycryptodome` 4.8.0) | **269 passed** |
| `tests/test_gpt6_boundaries.py` (incl. the v4.0 inclusive-boundary test) | **2 passed** |
| `ruff check aesfile/` (Makefile target) | clean |
| `bandit -r aesfile` (Makefile target) | no issue |
| `pip-audit` (installed environment) | no known vulnerability reported for the dependencies |

After the remediation (section 5), the same checks were repeated: full suite **269 passed** with the lowest supported dependencies (`pycryptodome` 3.17 and `cofferfile` 2.0.0 installed together) and with `pycryptodome` 3.18.0, 3.19.0 and 4.8.0; `ruff check aesfile/` still clean.

The v4.0 boundary test passes, which also confirms that the declared size is
compared with `>` and not `>=` to `max_chunk_size`.

### 3. Verification of v4.0 findings

| ID | v4.0 claim | Verified | Evidence |
|---|---|---|---|
| A4-1 | `Makefile` `release-check` ignores a dirty tree (`-@test -z …`) | **Confirmed, reproduced**, open | Line 79 starts with `-@test`. A minimal makefile with the same construct prints the error message and then continues with exit code 0; the same recipe without `-` stops with exit code 2. `release` depends on `release-check`, so `make release` is also affected. |
| A4-2 | Actions in `python-publish.yml` and `codeql.yml` are not pinned to SHAs | **Confirmed**, open | 8 movable references in `python-publish.yml` (`checkout@v7`, `setup-python@v7`, `upload-artifact@v7`, `download-artifact@v8` ×3, `pypa/gh-action-pypi-publish@release/v1` ×2) and 3 in `codeql.yml`. `static.yml` is pinned. **Complement:** `.github/dependabot.yml` already has a weekly `github-actions` ecosystem, which also updates SHA pins; pinning therefore adds no maintenance burden. |
| A4-3 | CircleCI installs `cofferfile` from the floating default branch | **Confirmed**, open | `.circleci/config.yml`, `install` command: `pip install cofferfile@git+https://github.com/bibi21000/CofferFile`. It runs before `pip install -e .`, so a future 3.x development branch would also break the build against `cofferfile>=2.0.0,<3`. A released `cofferfile` 2.0.1 exists on PyPI. |
| A4-4 | PyCryptodome has no lower bound | **Confirmed, reclassified Low** | See A5-1. |
| A4-5 | `auth_errors()` returns `(ValueError,)` | **Confirmed** | `aesfile/__init__.py`: `return (ValueError,)`; the `try` scope is the engine's decrypt path. Unchanged, remains Info. |
| v2-A-1 | Mutable key aliasing | **Fixed** (confirmed) | `self.aes_key = bytes(aes_key)`. |
| v3.0 note | Changelog links point at `master` | **Fixed** | No remaining `master` reference in `CHANGELOG.md`, `README.md`, `UPGRADING.md`, `SECURITY.md`, `pyproject.toml`. |

### 4. New findings

#### A5-1 — Low (was A4-4, Info) — **Fixed in the accompanying patch** — A PyCryptodome floor is needed: OCB nonce is not fully authenticated on ≤ 3.16

* **Where:** `pyproject.toml`, `dependencies = ["pycryptodome", …]`.
* **Evidence (raw library, without AesFile):** with a 15-byte nonce and associated data, flipping **any of the 8 bits of the last nonce byte** still passes `decrypt_and_verify` and returns the original plaintext on `pycryptodome` **3.16.0**. On **3.17** and **4.8.0** none of the 120 single-bit nonce modifications is accepted.
* **Evidence (AesFile):** `tests/test_audit_boundaries.py::test_two_bit_flips_per_byte_never_change_the_plaintext` **fails** on 3.9.0, 3.10.1, 3.15.0 and 3.16.0 (offset 62, the last nonce byte of the first chunk, is accepted) and passes on 3.17, 3.18, 3.19, 3.20 and 4.8.0. The rest of the suite passes on 3.9.0, 3.10.1, 3.15.0, 3.17, 3.18.0, 3.19.0 and 3.20.0 (full suite, 268 or 269 passed); on 3.16.0 only this test and the raw-library check were run.
* **Impact:** the plaintext integrity is not broken (the plaintext is unchanged and the tag is verified), and the practical confidentiality risk is negligible. But the encoded stream is malleable (several byte strings decode to the same data), the effective nonce is 112 bits instead of the documented 120, and the project's claim that only reserved header words can be altered is false on those versions. With no lower bound, `pip` can legitimately resolve an old release.
* **Not established:** the root cause inside PyCryptodome was not analysed; the floor of 3.17 is empirical. Releases older than 3.9 do not import on Python 3.12 and were not evaluated.
* **Fix applied:** `pyproject.toml` now requires `pycryptodome>=3.17` (with a comment pointing to this finding); a new CircleCI job `test_min` installs exactly the lowest supported `pycryptodome` (3.17), `cofferfile` (2.0.0) and Python (3.9), checks via `importlib.metadata` that these versions were not upgraded, and runs the full suite; `build` now requires it. `CHANGELOG.md` (`[Unreleased]`, *Security*) and `SECURITY.md` (AES-OCB specifics) document the floor. Locally, on Python 3.12: 3.17 + 2.0.0 together give 269 passed, and `pip install -e .` upgrades a preinstalled 3.16.0 to the current release.
* **Remaining:** the `test_min` job has not run on CircleCI (Python 3.9 in particular); the bounds are duplicated between `pyproject.toml` and `.circleci/config.yml` and must be kept equal by hand. No runtime version self-check was added: an environment assembled without `pip` can still load an older PyCryptodome.

#### A5-2 — Medium — The 2.0.0 hardening is not what `pip install aesfile` delivers

* **Evidence:** `pip index versions aesfile` lists **1.0.0** as the latest release; `git ls-remote --tags` shows `v1.0.0` as the last tag. `pyproject.toml` and `CHANGELOG.md` (`## [2.0.0] - 2026/12/13`) declare 2.0.0. In the same environment `cofferfile` 2.0.1 is on PyPI.
* **Impact:** everything v4.0 section 5 marks as "Fixed" (key copy, `derive()` validation, `max_chunk_size`, suite 1, `0600`, `cofferfile>=2.0.0,<3`) is true of `main` only. This is the same situation as v2-C-6, recurring after 2.0.0.
* **Caveat:** this may simply mean the release is pending; the check reflects the state observed on 2026-12-17.
* **Recommendation:** publish `v2.0.0` through the existing `python-publish.yml` (do not upload by hand: provenance attestation would be lost), then compare the wheel/sdist contents with the Git tag. Until then, state in v4.0 section 5 that the status refers to `main`, not to the published package.

#### A5-3 — Info — **Fixed in the accompanying patch** — CircleCI refers to extras that do not exist

* **Where:** `.circleci/config.yml`: `pip install .[cli]`, `pip install .[fido]` (job `audit`), `"$(ls dist/*.whl)[cli]"` (clean-wheel check, step named "start the CLI").
* **Evidence:** `pyproject.toml` defines only `test`, `build`, `zstd` and `doc`. These lines look copied from a sibling project.
* **Impact:** pip ignores unknown extras with a warning, so nothing fails, but the `pip-audit` job does not audit `pyzstd`, and the clean-wheel smoke test imports only `aesfile` (it neither starts a CLI nor exercises the zstd/tar layers).
* **Fix applied:** job `audit` installs `".[zstd]"`; job `build` installs the wheel with `[zstd]`, the step is renamed and runs an encrypt/decrypt round trip of 100 000 random bytes through `aesfile.open` and `aesfile.zstd.open`. The round trip was run locally on a wheel-equivalent clean environment (passes). The tar layer is not covered by this smoke test.

### 5. Remediation applied in this pass

Files changed by the accompanying patch (no cryptographic code under `aesfile/` was modified):

| File | Change | Finding |
|---|---|---|
| `pyproject.toml` | `pycryptodome` → `pycryptodome>=3.17` | A5-1 |
| `.circleci/config.yml` | new job `test_min` (Python 3.9, `pycryptodome==3.17`, `cofferfile==2.0.0`, bounds assertion); `build` requires it | A5-1 (also exercises the lowest `cofferfile`, partly addressing the second half of A4-3) |
| `.circleci/config.yml` | `audit` and `build` use `.[zstd]`; clean-wheel step runs an encrypt/decrypt round trip | A5-3 |
| `CHANGELOG.md` | `[Unreleased]` → *Security* entry | A5-1 |
| `SECURITY.md` | floor documented in *AES-OCB specifics* | A5-1 |
| `AUDITS.md` | this report | — |

### 6. Prioritized recommendations (remaining)

1. **A4-1:** remove the `-` in front of `@test -z "$$(git status --porcelain)"` (Makefile line 79) and add the regression check described in v4.0.
2. **A5-2:** publish and verify 2.0.0, or document that the status table concerns `main`. Move the `[Unreleased]` CHANGELOG entry under `[2.0.0]` if the floor ships with it (`release-check` requires `[Unreleased]` to be empty).
3. **A4-2:** pin the 11 remaining action references to full SHAs; Dependabot is already in place.
4. **A4-3:** pin the CircleCI engine to a release (or tag) and keep a separate non-blocking job on the engine `main`; `test_min` already covers the lowest released engine.
5. Run the new CircleCI jobs once and confirm they are green.

### 7. Verification record

* Repository cloned at `69a1819`; read: `AUDITS.md`, `pyproject.toml`, `Makefile`, `aesfile/__init__.py`, `.circleci/config.yml`, the three workflows, `dependabot.yml`, `CHANGELOG.md`, `SECURITY.md`, `tests/test_gpt6_boundaries.py`.
* A4-1 reproduced on a minimal makefile; A5-1 reproduced on the raw library and through the test suite on 3.9.0, 3.10.1, 3.15.0, 3.16.0, 3.17, 3.18, 3.19, 3.20 and 4.8.0.
* Remediation commands were run locally on Python 3.12 (lowest-version environment, recent environment, `ruff`, YAML validation). The remediation patch was checked with `git apply --check` on a fresh clone. No cryptographic code was modified. No fuzzing was performed.

---

## Report v4.0 — 2026-12-17

| Field | Value |
|---|---|
| **Report version** | 4.0 — independent security and robustness reassessment |
| **Date** | 2026-12-17 (UTC) |
| **Auditor** | OpenAI — ChatGPT |
| **Agent / model version** | GPT-6 |
| **Repository** | https://github.com/bibi21000/AesFile |
| **Reviewed baseline** | `e610739e41004e1392437ea2561b8ebaaf7c0654` (`main`, latest commit observed before branch creation) |
| **Working branch** | `audit/aesfile-2026-12-17-gpt6` |
| **Package version** | `aesfile 2.0.0` (`cofferfile>=2.0.0,<3`) |
| **Scope** | AES wrapper and cryptor, public APIs, zstd/tar adapters, packaging, security policy, boundary tests, CI and release workflows, relevant shared-engine contracts |
| **Threat model** | An attacker supplying, truncating, replaying or modifying encrypted files without the key; hostile caller parameters; resource exhaustion; local filesystem interference; dependency and CI/release supply-chain compromise |
| **Method** | Source review of repository files and relevant CofferFile engine contracts; comparison against prior AesFile audit reports; inspection of CI/release configuration; adversarial boundary-test design |
| **Execution status** | No local test suite, static analyzer, fuzz campaign, dependency scan, package-index comparison or built-artifact verification was executed in this pass. The new test is committed but awaits CI execution. |
| **Limitations** | This is an AI-assisted source audit, not an independent certification or formal cryptographic review. Findings requiring runtime reproduction are explicitly identified as unverified. |

### 1. Executive summary

**Verdict: no new critical or high-severity cryptographic defect was established by this source review.** The current AES wrapper is materially stronger than the implementation described in the earlier reports: the mutable-key aliasing issue is fixed, the AES key length is validated, the key is copied into immutable `bytes`, the scrypt profile/cost controls are stricter, and the chunk-size ceiling is now configurable through the public plain, zstd and tar interfaces.

This pass identifies **one medium-severity release-process defect**, **two low-severity supply-chain/reproducibility weaknesses**, and several informational residual limitations. The most concrete new finding is in `Makefile`: the release check prefixes the dirty-working-tree assertion with Make's error-ignoring `-` modifier. Consequently, a dirty tree does not stop `make release-check` as the author appears to intend.

| Severity | New findings | Notes |
|---|---:|---|
| Critical | 0 | — |
| High | 0 | — |
| Medium | 1 | Release gate silently ignores a dirty working tree |
| Low | 2 | Mutable GitHub Action references; floating CofferFile source in CI |
| Info | 4 | Unbounded PyCryptodome dependency floor; broad backend exception mapping; documented stream substitution and legacy-format limitations |

### 2. Architecture and source-level strengths

* **Authenticated encryption.** `AesCryptor` uses AES-OCB. The encrypted chunk payload is laid out as authentication tag, 15-byte nonce and ciphertext. Suite 1 supplies the chunk header as OCB associated data, binding the format and cipher-suite fields to the authenticated payload. A header rewrite therefore cannot silently downgrade a suite-1 AES chunk to the legacy interpretation.
* **Key ownership and validation.** The constructor accepts only bytes-like values of 16, 24 or 32 bytes and stores `bytes(aes_key)`, rather than retaining a caller-owned mutable `bytearray` or `memoryview`. Existing boundary tests check that mutating the caller's buffer after construction does not change the key used for later chunks. Existing tests also check that invalid keys do not truncate an existing destination.
* **Password derivation.** The wrapper uses frozen, versioned scrypt profiles. The current default profile is AES-256 with `N=2**18`; explicit weak cost overrides below the weakest frozen profile are rejected unless the caller deliberately opts into `allow_weak=True`. Salt type/length and AES-usable `key_len` values are checked.
* **Chunk/resource boundary.** The shared engine's default `MAX_CHUNK_SIZE` is 64 MiB. The wrapper now propagates `max_chunk_size` through `AesFile`, `aesfile.open()`, zstd and tar adapters. Existing `tests/test_max_chunk_size.py` exercises all three public layers and invalid values.
* **Filesystem and archive handling.** Atomic writing, append verification, permissions and symlink refusal are delegated to the shared engine. The tar adapter uses `SafeExtractionMixin`; the project documentation correctly warns that extraction of untrusted archives requires a Python release containing the relevant `tarfile` security fixes.
* **Error handling.** The AES key is not interpolated into the validation error. Existing tests cover wrong-key authentication failures and key secrecy in representations/errors.
* **Packaging.** The current `pyproject.toml` declares `cofferfile>=2.0.0,<3`, resolving the missing engine lower bound reported in the older AesFile report. The package metadata reports version 2.0.0.

These are source-level confirmations and reviews of existing tests, not claims that this pass reran those tests.

### 3. New findings

#### A4-1 — Medium — Release check ignores a dirty working tree

* **Where:** `Makefile`, target `release-check`.
* **Evidence:** the working-tree assertion is written as `-@test -z "$(git status --porcelain)" ...`. In GNU Make, the leading `-` tells Make to ignore a non-zero exit status from that recipe line. The shell's error branch can print its message and exit 1, but Make deliberately continues.
* **Impact:** `make release-check` can report success even when tracked or untracked local changes exist. This weakens the release gate and can cause the maintainer to believe the checkout is clean when it is not. The later tag/build is based on committed Git state, not arbitrary working-tree changes, so this is primarily a release-integrity and operator-assurance defect rather than proof that uncommitted code is published.
* **Recommendation:** remove the leading `-` from this assertion. Add a shell-level regression check that creates an untracked file and a modified tracked file in turn, invokes the release-check guard, and asserts a non-zero exit. Keep the existing clean-tree and `HEAD == origin/main` checks.
* **Verification:** identified by inspection of the current Makefile; not executed in this pass.

#### A4-2 — Low — Third-party GitHub Actions are not consistently pinned to immutable commits

* **Where:** `.github/workflows/python-publish.yml` and `.github/workflows/codeql.yml`.
* **Evidence:** the release workflow references actions by movable version tags, including `actions/checkout@v7`, `actions/setup-python@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8` and `pypa/gh-action-pypi-publish@release/v1`. The CodeQL workflow similarly uses `actions/checkout@v7` and `github/codeql-action/*@v4`. By contrast, `.github/workflows/static.yml` already pins its actions to full commit SHAs.
* **Impact:** a tag can be moved by its publisher or compromised upstream account. A malicious change to an action used in a publishing workflow could execute with the workflow's granted permissions, including the OIDC publishing permission in the publish jobs. This is a supply-chain exposure, not evidence that any referenced action is currently malicious.
* **Recommendation:** pin every third-party action to a verified full commit SHA and retain the human-readable version comment. Use Dependabot or an equivalent controlled update process to refresh pins. Keep `contents: read` at workflow scope and the existing job-scoped `id-token: write` / `contents: write` permissions.

#### A4-3 — Low — CircleCI installs the shared engine from a floating default branch

* **Where:** `.circleci/config.yml`, shared `install` command.
* **Evidence:** CI executes `pip install cofferfile@git+https://github.com/bibi21000/CofferFile` without a tag or commit reference. The AesFile package metadata, in contrast, declares the supported engine range `cofferfile>=2.0.0,<3`.
* **Impact:** the dependency used by a CI run can change without any AesFile commit, so a rerun of the same AesFile revision may exercise different engine code. It also does not prove compatibility with the lowest supported released CofferFile version. This makes failures and security claims harder to reproduce.
* **Recommendation:** pin CI's integration dependency to a specific CofferFile release or immutable commit, and add a separate compatibility job against the minimum supported `cofferfile` version. Keep a distinct integration job against the current engine development branch if early cross-project regression detection is desired.

### 4. Informational observations and residual risks

#### A4-4 — Info — PyCryptodome has no declared lower version bound

* **Where:** `pyproject.toml`, `project.dependencies`.
* **Evidence:** the dependency is declared as `pycryptodome` without a minimum version, unlike the bounded CofferFile engine dependency.
* **Impact:** package resolution may select an old PyCryptodome release that has not been tested with the current wrapper or may contain subsequently fixed defects. This audit did not identify a specific vulnerable version and did not run `pip-audit`.
* **Recommendation:** declare the oldest PyCryptodome version actually tested and keep a CI matrix that exercises that floor and a current release. Avoid inventing a version floor without compatibility evidence.

#### A4-5 — Info — Backend `ValueError` is broadly classified as an authentication failure

* **Where:** `AesCryptor.auth_errors()` returns `(ValueError,)`.
* **Impact:** any `ValueError` raised inside the backend decrypt path is translated into the common authentication error, not only an invalid OCB tag. This can hide an unexpected backend/API misuse behind a wrong-key-or-modified-data diagnosis. The current decrypt path uses a fixed 15-byte nonce slice and validates AES key sizes, so this is not evidence of a remotely exploitable flaw.
* **Recommendation:** if PyCryptodome exposes a narrower stable authentication exception for OCB, prefer it. Otherwise keep the catch narrowly scoped around `decrypt_and_verify`, and add tests proving that unrelated programming/configuration errors are not mislabeled.

#### A4-6 — Info — Complete encrypted streams are not bound to an application-level file identity

* **Where:** shared CofferFile chunk format; inherited by AesFile.
* **Impact:** stream sequencing detects chunk removal, duplication, reordering and cross-stream chunk splicing inside an open stream. It does not by itself bind a complete valid stream to a particular filename, database record or logical object. A complete stream encrypted with the same key can be replayed or substituted as another object.
* **Status:** this is already described in the project's shared-engine security policy; it is not a newly discovered defect.
* **Recommendation:** when object identity matters, authenticate an application-level object identifier (and, where appropriate, a version/context string) as part of the encrypted plaintext or associated application protocol.

#### A4-7 — Info — Legacy suite-0 compatibility remains enabled by default

* **Where:** `AesFile.__init__` and `aesfile.open()`, `allow_legacy=True` by default.
* **Impact:** old suite-0 files remain readable for compatibility, but their chunk headers were not authenticated as OCB associated data. The suite-1 header-authentication guarantee must not be generalized to those legacy files.
* **Status:** documented migration limitation. The public API already offers `allow_legacy=False`; the engine's migration guidance explains how to identify and rewrite old files.
* **Recommendation:** migrate legacy files and use `allow_legacy=False` for sensitive deployments once compatibility requirements permit it. Consider changing the default only in a planned breaking release.

### 5. Previous findings — status reassessment

| Previous finding | Status in the current source review | Evidence / note |
|---|---|---|
| v2-A-1 — mutable caller-owned AES key buffer | **Fixed** | `self.aes_key = bytes(aes_key)`; regression tests exist in `tests/test_audit_boundaries.py`. |
| v2-A-2 — invalid `derive(key_len=...)` output | **Fixed** | `derive()` accepts only AES key lengths 16, 24 or 32; boundary tests cover invalid and valid lengths. |
| v2-A-3 — broad `ValueError` authentication mapping | **Still informational** | `auth_errors()` still returns `(ValueError,)`; see A4-5. |
| v2-C-1 — AES suite-1 header downgrade | **Not affected** | AES-OCB authenticates the header as associated data. |
| v2-C-2 — no public `max_chunk_size` option | **Fixed** | Option is propagated through plain, zstd and tar APIs; `tests/test_max_chunk_size.py` covers the adapters. |
| v2-C-3 — weak scrypt cost floor | **Hardened** | Explicit overrides below the weakest frozen profile are rejected unless `allow_weak=True`; the default profile remains stronger. |
| v2-C-4 — whole-stream substitution | **Documented limitation** | Application-level file identity is not bound; see A4-6. |
| v2-C-6 — missing CofferFile dependency lower bound | **Fixed in metadata** | Current requirement is `cofferfile>=2.0.0,<3`; package-index/release-artifact parity was not checked in this pass. |
| v2-C-7 — generic security reporting policy | **Resolved in current policy** | Current `SECURITY.md` provides a private GitHub vulnerability-reporting route and a support policy. |

The old reports below this section remain archived and unmodified.

### 6. Boundary test added in this pass

* **File:** `tests/test_gpt6_boundaries.py`.
* **New test:** `test_chunk_size_limit_is_inclusive_at_the_exact_boundary`.
* **Boundary:** an encrypted-chunk header declares a 31-byte payload and the reader is configured with `max_chunk_size=31`. The size is exactly at the configured ceiling, so the parser must pass the size check and reach AES-OCB authentication (the deliberately invalid payload then raises `AuthenticationError`). The existing adjacent test declares `MAX_CHUNK_SIZE + 1` and expects an immediate oversized-chunk `ValueError`.
* **Purpose:** pins the distinction between `size == max_chunk_size` and `size > max_chunk_size`, preventing an accidental off-by-one regression.
* **Execution:** **not run by this agent**. CI must execute this test before its result can be reported as passing.

### 7. Prioritized recommendations

1. **Fix A4-1 first:** remove the error-ignoring Make modifier from the dirty-tree guard and add a release-check regression test.
2. **Harden the publishing supply chain:** pin release and CodeQL actions to full commit SHAs, with controlled automated updates.
3. **Make CI reproducible:** pin the CofferFile integration dependency and test the minimum supported released engine.
4. **Set a tested PyCryptodome lower bound** and exercise it in CI.
5. Keep the documented legacy-format migration and application-level stream-identity limitations visible to users who process untrusted encrypted files.

### 8. Verification record

* Repository default branch observed as `main`; baseline commit: `e610739e41004e1392437ea2561b8ebaaf7c0654`.
* Read the AES wrapper, zstd/tar adapters, package metadata, security policy, changelog, Makefile, CircleCI config, GitHub Actions workflows and relevant existing boundary tests.
* Reviewed the relevant shared-engine contracts for chunk framing, AES associated data and the configurable encrypted-chunk size ceiling.
* Added one deterministic boundary test. No production cryptographic code was modified.
* No tests, ruff, bandit, pip-audit, fuzzing, package build or PyPI artifact comparison were executed by this agent. No pass/fail count is claimed.

---

## Report v3.0 — 2026-12-12

| Field | Value |
|---|---|
| **Report version** | 3.0 — independent reassessment; prior reports preserved below |
| **Date** | 2026-12-12 |
| **Auditor** | OpenAI — ChatGPT |
| **Agent / model version** | GPT-6 |
| **Repository** | https://github.com/bibi21000/AesFile |
| **Reviewed baseline** | afa9b289d6f92078c51387b4fc2a24c61adb1f6c (main, before this audit's test-only commit) |
| **Scope** | Public source files, packaging metadata, existing AUDITS.md and boundary/security tests; cross-project engine interactions where applicable |
| **Method** | Static source review and review of existing audit evidence/tests; no local execution, fuzzing, dependency advisory scan, full clone or release artifact verification in this pass |
| **Test status** | A new hostile chunk-length boundary test was committed in this audit; execution has not been verified |
| **Limitations** | Findings attributed to v2.0 are carried forward unless explicitly stated otherwise; this report does not claim to reproduce them |

### 1. Executive summary

This is an independent source-level reassessment, not a claim of completed dynamic penetration testing. No new critical/high issue is asserted from this pass. The most important inherited risks are the Fernet/NaCl legacy downgrade, the AES mutable-key aliasing issue, weak caller-supplied KDF overrides, and the inability of wrappers to configure the unauthenticated chunk-size ceiling. Release parity between GitHub HEAD and published packages remains a release gate requiring a fresh artifact comparison.

### Project-specific review

AesFile delegates framing, chunk sequencing, filesystem handling and tar safety to the shared CofferFile engine. Its backend uses AES-OCB and binds the chunk header as associated data.

### Findings carried forward

- **v2-A-1 — Medium:** the existing report documents mutable bytearray/memoryview AES key aliasing. If the cryptor retains a caller-owned mutable key buffer and constructs an AES object for each chunk, later caller mutation can change the effective key. Make an immutable defensive copy at construction; keep the strict regression test until fixed.
- **v2-A-2/3 — Info:** the previous report notes an unusable non-standard derived key length and overly broad ValueError authentication classification. Validate the public derive() contract and exception taxonomy.
- **v2-C-1 — Not affected:** AES-OCB authenticates the header as associated data, so the suite-0 header rewrite described for Fernet/NaCl should fail authentication.
- **v2-C-2 — Low, inherited:** the wrapper does not expose engine max_chunk_size; hostile chunk allocation remains a concern for applications reading untrusted files.
- **v2-C-6 — Medium, inherited release concern:** the previous report found published package artifacts out of sync with repository hardening. Reconcile package versions and dependency lower bounds before release.

### Additional review notes

- Require exact supported key lengths and immutable internal key ownership. Do not retain mutable views supplied by callers.
- Test nonce generation and OCB authentication across many chunks and after append/reopen. The existing report records fresh random 15-byte nonces; this review did not independently run a nonce-collision campaign.
- Keep associated-data binding of all security-relevant header fields. Any future format/header changes must update associated-data definition and compatibility tests together.
- The inspected pyproject.toml declares cofferfile without a minimum version. Pin a compatible lower bound and test the oldest supported engine so installation cannot silently combine a new wrapper with an incompatible engine.
- Changelog metadata points at master while the default branch is main; fix project links.

### Review scope and confidence

Source-level review of wrapper, packaging metadata and existing boundary tests. No fresh execution, fuzzing, dependency scan or package-index comparison was performed. Mutable-key issue is inherited from the previous report and remains open until the regression test passes without xfail. The newly committed boundary test is not yet executed.

### Cross-project hardening priorities

1. Fix and remove strict xfails only after the relevant regression tests pass; never convert a known failure into a passing characterization test without documenting the risk.
2. Add max_chunk_size to each public wrapper and propagate it consistently through constructors, open(), tar and zstd adapters. Use a conservative reader default for untrusted inputs.
3. Fix the Fernet/NaCl suite-0 downgrade and add tests proving that legacy ciphertext remains readable while downgraded suite-v1 ciphertext is rejected.
4. Copy mutable key inputs defensively (AesFile) and validate every key/KDF argument before opening or truncating a destination.
5. Set tested minimum dependency versions, constrain supported versions, and verify wheel/sdist contents against the exact Git tag before publishing.
6. Pin CI actions to full commit SHAs, enable automated dependency updates, and ensure release workflows use OIDC and protected environments.
7. Define a real private vulnerability-reporting channel in SECURITY.md and replace template version claims with the project's actual support policy.
8. Add CI jobs for boundary tests across supported Python/backend versions, plus periodic fuzzing (Atheris or Hypothesis) for parser, chunk framing and archive extraction.

### New test committed by this audit

tests/test_gpt6_boundaries.py introduces a hostile chunk header whose declared encrypted payload length is one byte above MAX_CHUNK_SIZE, while providing no payload. Expected behaviour: the reader raises ValueError before attempting to buffer the declared payload. This is a deterministic boundary regression test, not a fuzzing campaign. Run the complete project test suite and the new test in CI before relying on it.

### Verification record

- Repository metadata and source files were retrieved from GitHub on 2026-12-12.
- Existing audit reports and test suites were inspected; earlier findings are cited by their stable IDs.
- No test command was executed by this agent; no pass/fail count is claimed.
- No code in the cryptographic implementation was modified; only the new test file and this report were added.

---
## Report v2.0 — 2026-12-12

| Field | Value |
|---|---|
| **Report version** | 2.0 (independent second audit; v1.0 is kept below as an archive) |
| **Date** | 2026-12-12 (UTC) |
| **Auditor** | Claude — AI assistant by Anthropic |
| **Agent / model version** | Claude Sonnet 5.5 (`claude-sonnet-5-5`) |
| **Audited repository** | https://github.com/bibi21000/AesFile — commit `c12d51d`, branch `main` (HEAD, **unreleased**, see v2-C-6) |
| **Package version** | `aesfile 1.0.0` (engine `cofferfile` 1.0.1 at `201b99d`) |
| **Scope** | `aesfile/` sources (416 LOC), `tar`/`zstd` layers, packaging, tests; behaviour through the engine; PyPI sdist vs HEAD |
| **Threat model** | Attacker who can modify/truncate/splice or provide an encrypted file without the key; caller passing hostile or mistyped parameters; resource exhaustion; local attacker on a shared directory; release/supply-chain hygiene |
| **Previous report** | v1.0 — Vibe Code (Mistral AI), archived unmodified below |

Method, environment, evidence and the engine findings (`v2-C-n`) are described in the
**[master report v2.0 of CofferFile](https://github.com/bibi21000/CofferFile/blob/main/AUDITS.md)**; this report adds what is
specific to AesFile. 

### 1. Executive summary

**Verdict: no critical or high vulnerability; one medium, specific to AesFile.** The AES-OCB
usage is sound (fresh 15-byte CSPRNG nonce per chunk, header bound as associated
data, key length validated before any file is opened). The finding that matters is
**v2-A-1**: the key is stored by reference, so a caller that zeroes a `bytearray`
key after handing it over silently produces data encrypted under an **all-zero key**
(reproduced: the file then decrypts with 32 zero bytes). No other wrapper has this
problem. AesFile is **immune** to the Fernet/NaCl downgrade (v2-C-1): 0 of 6
header-rewrite combinations is accepted, even with `allow_legacy=True`.

### 2. Verified strengths

* 5 160 single-bit mutations of a 645-byte file: none changed the plaintext; only the 800 flips in reserved header words were accepted.
* Truncation at all 645 offsets, trailing garbage, chunk drop/swap/replay: all refused with typed errors.
* Nonces distinct across 20 chunks; key lengths 16/24/32 accepted, every other length refused (`ValueError`, no key echoed).
* Header downgrade `(0,1)`, `(1,0)`, `(0,0)`: `AuthenticationError`.
* bandit and ruff clean on the package (the v1.0 B413 false positive is gone).

### 3. Findings

**Specific to AesFile**

| ID | Severity | Finding |
|---|---|---|
| v2-A-1 | **Medium** | `AesCryptor.__init__` accepts `bytearray`/`memoryview` and stores the **reference**; `AES.new(self.aes_key, …)` is called per chunk. Wiping the caller's buffer after opening (`key[:] = bytes(32)`) ⇒ every following chunk is encrypted with a zero key, no error. *Fix:* `self.aes_key = bytes(aes_key)`. *Test:* `test_wiping_the_callers_key_buffer_after_opening_changes_nothing` (xfail strict) + characterization of the consequence |
| v2-A-2 | Info | `derive(key_len=20)` returns a 20-byte key that the constructor then refuses; validate `key_len ∈ {16,24,32}` in `derive` |
| v2-A-3 | Info | `auth_errors()` is `(ValueError,)`: any `ValueError` from pycryptodome becomes "wrong key or modified data", which can mask a programming error; AES-128/192 keys are accepted (128-bit ceiling) |

**Inherited from the engine** (details and evidence in the master report)

| ID | Severity | Applies to AesFile? |
|---|---|---|
| v2-C-1 | Medium | **No** — verified immune (OCB associated data) |
| v2-C-2 | Low | `max_chunk_size` cannot be set through `AesFile`, `open()`, `.tar` or `.zstd` (`TypeError`, verified): the unauthenticated-allocation cap stays at 64 MiB (measured: 240 MiB of RAM for one hostile 60 MiB chunk) |
| v2-C-3 | Low | Scrypt floor `N ≥ 2¹⁰` (1 MiB, 8 ms) is far below the OWASP minimum `2¹⁷`; the default profile 3 (`2¹⁸`) is fine |
| v2-C-4 | Low | Whole streams of other files with the same key can be spliced/reordered (verified on AesFile) |
| v2-C-5 | Low | `atomic=True` fails for destination names longer than 241 bytes |
| v2-C-6 | **Medium** | The PyPI release of `aesfile` contains none of the hardening (header authentication, salt validation, `0600`, `atomic`, `verify_append`); version number unchanged; `cofferfile` is required without a lower bound |
| v2-C-7 | Low | `SECURITY.md` is the unedited template (no reporting channel) |

**v1.0 items re-verified for AesFile:** A-1 (bandit B413) fixed — `Crypto.Random` is no longer imported; F-1 and F-2 fixed (F-2 only partially, see v2-C-3).

### 4. Recommendations

1. Copy the key to `bytes` (v2-A-1) — one line, then drop the xfail marker.
2. Validate `key_len` in `derive` (v2-A-2).
3. Engine items: release + `cofferfile>=` bound (v2-C-6), expose `max_chunk_size` (v2-C-2), raise KDF floors (v2-C-3).

### Tests added

`tests/test_audit_boundaries.py` — 65 tests (63 pass, 2 `xfail(strict=True)`);
suite after the change: **245 passed, 2 xfailed**. Boundaries covered: chunk count and
round-trip at every multiple of `chunk_size` ±1 (0, 1 included); truncation at
**every** offset; trailing garbage around the 32-byte header size; two bit flips of
every byte (only reserved header words may be accepted, never altering the data);
single chunk drop/swap/replay; stream splice (characterization); reader returning
1 byte per read; every header downgrade combination; bad keys never truncating an
existing file; wrong key ⇒ `AuthenticationError`; no key material in errors/`repr`;
`derive()` determinism, salt length boundary **for every frozen KDF profile**,
unknown profiles, password types, empty passwords, Unicode normalization, OWASP
guard on the default profile; zstd layer (empty / exact chunk / truncated); tar layer
(member sizes `0, 1, cs-1, cs, cs+1, 3cs`, empty archive, truncated archive, path
traversal refused); `max_chunk_size` reachability and hostile-header refusal.
The `xfail(strict=True)` tests pin the **open** findings: they fail today for the
intended reason and will turn the run red (XPASS) when the finding is fixed, which
is the cue to remove the marker.

### Report history

| Version | Date | Auditor | Changes |
|---|---|---|---|
| 2.0 | 2026-12-12 | Claude Sonnet 5.5 (`claude-sonnet-5-5`, Anthropic) | Independent audit; findings below; boundary tests added; no production code changed |
| 1.0 | 2026-12-12 | Vibe Code (`zai-glm-5-3-flash-vibe-free`, Mistral AI) | archived below |

---
*End of report v2.0.*

---

<!-- ARCHIVE: report v1.0, kept exactly as delivered by the previous auditor (Vibe Code, Mistral AI). Do not edit; add newer reports ABOVE this line. -->

## Archived report v1.0 — 2026-12-12 (Mistral AI)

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
