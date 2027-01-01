"""Boundary tests added by the second security audit (report v2.0, 2026-12-12,
Claude Sonnet 5.5 -- see AUDITS.md). They complement ``test_audit_edges.py``
(report v1.0) and are specific to AesFile.

* plain tests pin a limit of the public API at (or just past) its boundary;
* ``*_characterization`` tests document the CURRENT behaviour of a point flagged
  by the audit: update them if it is hardened;
* ``xfail(strict=True)`` tests assert the DESIRED behaviour of a finding that is
  still open (id ``v2-X-n`` in AUDITS.md): they XPASS -- and, being strict, fail the
  run -- once the finding is fixed, which tells you to remove the marker.
"""
import gc
import io
import os
import random
import unicodedata

import pytest
from cofferfile import (
    META_SIZE,
    META_STRUCT,
    AuthenticationError,
    CofferError,
    IntegrityError,
    LegacyFormatError,
    TruncatedError,
    UnsupportedVersionError,
)

import aesfile
import aesfile.tar
import aesfile.zstd
from aesfile import AesFile, AesCryptor

CS = 64
PAYLOAD = bytes(range(200))
FAST = {"N": 2 ** 10, "allow_weak": True}   # cheapest accepted KDF cost: the production profiles are slow by design
KEY = os.urandom(32)


class Keep(io.BytesIO):
    """BytesIO that survives the close() of the encrypted file."""

    def close(self):
        pass


def enc(data=PAYLOAD, chunk_size=CS, key=None, **kw):
    buf = Keep()
    with AesFile(fileobj=buf, mode="wb", chunk_size=chunk_size, aes_key=key or KEY, **kw) as f:
        f.write(data)
    return buf.getvalue()


def dec(blob, key=None, **kw):
    with AesFile(fileobj=Keep(blob), mode="rb", aes_key=key or KEY, **kw) as f:
        return f.read()


def chunks(blob):
    pos, out = 0, []
    while pos < len(blob):
        out.append(blob[pos:pos + META_SIZE + META_STRUCT.unpack_from(blob, pos)[0]])
        pos += len(out[-1])
    return out


def rewrite_headers(blob, fmt, suite):
    out = []
    for c in chunks(blob):
        words = list(META_STRUCT.unpack_from(c))
        words[1], words[2] = fmt, suite
        out.append(META_STRUCT.pack(*words) + c[META_SIZE:])
    return b"".join(out)


def zone(blob, offset):
    pos = 0
    for c in chunks(blob):
        if pos <= offset < pos + len(c):
            rel = offset - pos
            if rel < 12:
                return "header", 0
            if rel < META_SIZE:
                return "reserved", 0
            return "payload", pos + len(c) - offset
        pos += len(c)
    raise AssertionError(offset)


# ------------------------------------------------------------------ chunking

@pytest.mark.parametrize("length", [0, 1, CS - 1, CS, CS + 1, 2 * CS, 2 * CS + 1])
def test_chunk_count_and_round_trip_around_chunk_size_multiples(length):
    data = bytes(random.Random(length).randrange(256) for _ in range(length))
    blob = enc(data)
    assert len(chunks(blob)) == -(-length // CS) + 1  # data chunks + ONE end marker
    assert dec(blob) == data


def test_truncation_at_every_offset_is_detected():
    blob = enc()
    for cut in range(len(blob)):
        with pytest.raises(TruncatedError):
            dec(blob[:cut])


@pytest.mark.parametrize("extra, error", [(1, TruncatedError), (META_SIZE - 1, TruncatedError),
    (META_SIZE, CofferError), (META_SIZE + 1, CofferError)])
def test_trailing_garbage_boundaries(extra, error):
    with pytest.raises(error):
        dec(enc() + b"\0" * extra)


def test_two_bit_flips_per_byte_never_change_the_plaintext():
    """Only the unauthenticated zones accept a flip, and then the data is unchanged:
    the reserved header words (F-4)."""
    payload = PAYLOAD[:100]
    blob = enc(payload, chunk_size=40)
    for offset in range(len(blob)):
        for bit in (offset % 8, (offset * 3 + 1) % 8):
            mutated = bytearray(blob)
            mutated[offset] ^= 1 << bit
            try:
                data = dec(bytes(mutated))
            except Exception:  # noqa: BLE001
                continue
            assert data == payload, f"plaintext changed (offset {offset}, bit {bit})"
            where, from_end = zone(blob, offset)
            assert where == "reserved" or False, (offset, where, from_end)


def test_a_single_chunk_cannot_be_dropped_swapped_or_replayed():
    c = chunks(enc())
    for forged in (c[:2] + c[1:], [c[1], c[0]] + c[2:], c[:1] + c[2:], c[:-1]):
        with pytest.raises(CofferError):
            dec(b"".join(forged))


def test_whole_streams_cannot_be_spliced_and_reordered():
    """v2-C-4 (fixed in format 2): streams are chained, so splicing or reordering
    streams from different files is detected."""
    a, b = enc(b"A" * 100), enc(b"B" * 100)
    with pytest.raises(IntegrityError):
        dec(a + b)
    with pytest.raises(IntegrityError):
        dec(b + a)


def test_reader_returning_one_byte_per_read():
    class Dribble(Keep):
        def read(self, size=-1):
            return super().read(1)

    with AesFile(fileobj=Dribble(enc()), mode="rb", aes_key=KEY) as f:
        assert f.read() == PAYLOAD


# ----------------------------------------------- downgrade of the chunk header

@pytest.mark.parametrize("fmt, suite", [(0, 1), (1, 0), (0, 0)])
def test_downgrade_refused_with_allow_legacy_false(fmt, suite):
    with pytest.raises((LegacyFormatError, IntegrityError)):
        dec(rewrite_headers(enc(), fmt, suite), allow_legacy=False)


@pytest.mark.parametrize("fmt, suite", [(0, 1), (1, 0)])
def test_partial_downgrade_is_refused_by_default(fmt, suite):
    with pytest.raises(CofferError):
        dec(rewrite_headers(enc(), fmt, suite))


def test_downgrade_00_is_refused_by_default():
    """AesFile passes the chunk header as AEAD associated data: rewriting both header
    words fails the authentication (tested with allow_legacy=True to reach the
    authentication step)."""
    with pytest.raises(AuthenticationError):
        dec(rewrite_headers(enc(), 0, 0), allow_legacy=True)


# ---------------------------------------------------------------- the key

def test_a_bad_key_never_truncates_an_existing_file(tmp_path):
    path = tmp_path / "precious.enc"
    path.write_bytes(b"PRECIOUS")
    for bad in [os.urandom(15), os.urandom(33), "0" * 32, 12345]:
        with pytest.raises(Exception):  # noqa: B017 - the type depends on the backend
            AesFile(str(path), "wb", aes_key=bad)
        assert path.read_bytes() == b"PRECIOUS"


def test_missing_key_is_refused():
    with pytest.raises(ValueError):
        AesFile(fileobj=Keep(), mode="wb")


def test_wrong_key_is_an_authentication_error():
    with pytest.raises(AuthenticationError):
        dec(enc(), key=os.urandom(32))


def test_key_material_is_not_in_repr_or_errors():
    secret = KEY.hex()
    f = AesFile(fileobj=Keep(), mode="wb", aes_key=KEY)
    assert secret not in repr(f) + str(vars(f))
    f.close()
    with pytest.raises(Exception) as info:  # noqa: B017
        AesFile(fileobj=Keep(), mode="wb", aes_key=os.urandom(20))
    assert secret not in repr(info.value) + str(info.value)


def test_wiping_the_callers_key_buffer_after_opening_changes_nothing():
    """FINDING v2-A-1 (FIXED): AesFile used to keep a REFERENCE to a bytearray /
    memoryview key and to build the AES object at every chunk. Zeroing the buffer
    after opening the file (good hygiene) silently yielded a file encrypted with an
    ALL-ZERO key. The key is now copied when the file is opened."""
    key = bytearray(os.urandom(32))
    original = bytes(key)
    buf = Keep()
    f = AesFile(fileobj=buf, mode="wb", aes_key=key)
    key[:] = bytes(32)
    f.write(b"top secret" * 10)
    f.close()
    assert dec(buf.getvalue(), key=original) == b"top secret" * 10


def test_a_file_written_with_a_wiped_key_is_not_readable_with_zeros():
    """Same finding (v2-A-1, FIXED), the consequence: the all-zero key must NOT open
    the file any more (it used to)."""
    key = bytearray(os.urandom(32))
    buf = Keep()
    f = AesFile(fileobj=buf, mode="wb", aes_key=key)
    key[:] = bytes(32)
    f.write(b"top secret")
    f.close()
    with pytest.raises(AuthenticationError):
        dec(buf.getvalue(), key=bytes(32))


def test_memoryview_key_is_copied_too():
    raw = bytearray(os.urandom(32))
    original = bytes(raw)
    buf = Keep()
    f = AesFile(fileobj=buf, mode="wb", aes_key=memoryview(raw))
    raw[:] = bytes(32)
    f.write(b"top secret")
    f.close()
    assert dec(buf.getvalue(), key=original) == b"top secret"


# --------------------------------------------------------------- derive()

def test_derive_is_deterministic_and_the_key_is_usable():
    salt = os.urandom(AesCryptor.kdf_params()["salt_len"])
    s1, k1 = AesCryptor.derive("pw", salt=salt, **FAST)
    s2, k2 = AesCryptor.derive("pw", salt=salt, **FAST)
    assert s1 == s2 == salt and k1 == k2
    assert AesCryptor.derive("pw2", salt=salt, **FAST)[1] != k1
    assert dec(enc(key=k1), key=k1) == PAYLOAD


@pytest.mark.parametrize("profile", AesCryptor.KDF_PROFILES.numbers)
def test_salt_length_boundary_for_every_profile(profile):
    n = AesCryptor.kdf_params(profile)["salt_len"]
    with pytest.raises((ValueError, TypeError)):
        AesCryptor.derive("pw", salt=os.urandom(n - 1), profile=profile, **FAST)
    salt, _ = AesCryptor.derive("pw", salt=os.urandom(n), profile=profile, **FAST)
    assert len(salt) == n


def test_unknown_profile_is_refused():
    for bad in (0, max(AesCryptor.KDF_PROFILES.numbers) + 1, -1, "1", 1.5):
        with pytest.raises(UnsupportedVersionError):
            AesCryptor.derive("pw", profile=bad, **FAST)


def test_password_types_and_emptiness():
    salt = os.urandom(AesCryptor.kdf_params()["salt_len"])
    keys = {AesCryptor.derive(p, salt=salt, **FAST)[1] for p in ("pw", b"pw", bytearray(b"pw"), memoryview(b"pw"))}
    assert len(keys) == 1
    for bad in ("", b"", bytearray()):
        with pytest.raises(ValueError):
            AesCryptor.derive(bad, salt=salt, **FAST)
    for bad in (None, 1234, 1.5, ["pw"]):
        with pytest.raises(TypeError):
            AesCryptor.derive(bad, salt=salt, **FAST)


def test_unicode_normalization_boundary():
    """Same text, two spellings of 'e acute': two keys unless normalize= is given."""
    salt = os.urandom(AesCryptor.kdf_params()["salt_len"])
    nfc, nfd = "caf\u00e9", unicodedata.normalize("NFD", "caf\u00e9")
    assert nfc != nfd
    assert AesCryptor.derive(nfc, salt=salt, **FAST)[1] != AesCryptor.derive(nfd, salt=salt, **FAST)[1]
    assert (AesCryptor.derive(nfc, salt=salt, normalize="NFC", **FAST)[1]
            == AesCryptor.derive(nfd, salt=salt, normalize="NFC", **FAST)[1])
    with pytest.raises(ValueError):
        AesCryptor.derive(nfc, salt=salt, normalize="NFX", **FAST)


def test_default_kdf_profile_meets_the_owasp_minimum():
    """Regression guard on the DEFAULT profile (frozen old profiles may be lower)."""
    p = AesCryptor.kdf_params()
    assert p["N"] >= 2 ** 17 and p["r"] >= 8 and p["p"] >= 1


# ------------------------------------------------- zstd and tar layers

def test_zstd_layer_empty_exact_and_truncated():
    for data in (b"", b"x", os.urandom(CS), os.urandom(CS + 1)):
        buf = Keep()
        with aesfile.zstd.open(buf, "wb", aes_key=KEY, chunk_size=CS) as f:
            f.write(data)
        with aesfile.zstd.open(Keep(buf.getvalue()), "rb", aes_key=KEY) as f:
            assert f.read() == data
    blob = buf.getvalue()
    for cut in range(0, len(blob), 7):
        with pytest.raises((CofferError, EOFError)):
            with aesfile.zstd.open(Keep(blob[:cut]), "rb", aes_key=KEY) as f:
                f.read()


@pytest.mark.parametrize("size", [0, 1, CS - 1, CS, CS + 1, 3 * CS])
def test_tar_layer_member_sizes_around_chunk_size(tmp_path, size):
    import tarfile
    data = os.urandom(size)
    src = tmp_path / "member.bin"
    src.write_bytes(data)
    arc = str(tmp_path / "a.tar.enc")
    with aesfile.tar.open(arc, "w", aes_key=KEY, chunk_size=CS) as t:
        t.add(str(src), arcname="member.bin")
    with aesfile.tar.open(arc, "r", aes_key=KEY) as t:
        assert t.extractfile(t.getmember("member.bin")).read() == data
    blob = open(arc, "rb").read()
    with pytest.raises((CofferError, EOFError, tarfile.TarError)):
        with aesfile.tar.open(Keep(blob[:-1]), "r", aes_key=KEY) as t:
            t.extractfile(t.getmember("member.bin")).read()


def test_tar_layer_empty_archive_round_trips(tmp_path):
    arc = str(tmp_path / "empty.tar.enc")
    with aesfile.tar.open(arc, "w", aes_key=KEY):
        pass
    with aesfile.tar.open(arc, "r", aes_key=KEY) as t:
        assert t.getmembers() == []


def test_tar_extraction_refuses_path_traversal(tmp_path):
    import tarfile
    arc = str(tmp_path / "evil.tar.enc")
    with aesfile.tar.open(arc, "w", aes_key=KEY) as t:
        info = tarfile.TarInfo("../escaped.txt")
        info.size = 3
        t.addfile(info, io.BytesIO(b"bad"))
    out = tmp_path / "out"
    out.mkdir()
    with aesfile.tar.open(arc, "r", aes_key=KEY) as t:
        with pytest.raises((tarfile.TarError, CofferError)):
            t.extractall(str(out))
    assert not (tmp_path / "escaped.txt").exists()


# --------------------------------------------- reachability of the DoS cap

def test_max_chunk_size_must_be_reachable_from_the_public_class():
    with AesFile(fileobj=Keep(enc()), mode="rb", aes_key=KEY, max_chunk_size=1024) as f:
        assert f.read() == PAYLOAD


def test_hostile_chunk_larger_than_the_cap_is_refused_before_buffering():
    from cofferfile import EncryptFile
    header = META_STRUCT.pack(4096, 1, 1, 0, 0, 0, 0, 0)
    with EncryptFile(None, "rb", fileobj=Keep(header), cryptor="aes", max_chunk_size=1024, aes_key=KEY) as f:
        with pytest.raises(ValueError, match="too large"):
            f.read()


# ------------------------------------------------------------- AES specifics

@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 23, 24, 25, 31, 32, 33, 64])
def test_key_length_boundaries(length):
    key = os.urandom(length)
    if length in (16, 24, 32):
        assert dec(enc(key=key), key=key) == PAYLOAD  # AES-128/192/256 all accepted
    else:
        with pytest.raises(ValueError, match="16, 24 or 32"):
            AesCryptor(aes_key=key)


@pytest.mark.parametrize("wrapper", [bytes, bytearray, memoryview])
def test_bytes_like_keys_are_accepted(wrapper):
    key = os.urandom(32)
    assert dec(enc(key=wrapper(key)), key=key) == PAYLOAD


@pytest.mark.parametrize("bad", [0, 1, 15, 17, 20, 31, 33, 64])
def test_derive_key_len_must_be_a_valid_aes_size(bad):
    """FINDING v2-A-2 (FIXED): derive(key_len=20) used to return a key which the
    constructor then refused. It now fails at once, before any scrypt work."""
    with pytest.raises(ValueError, match="16, 24 or 32"):
        AesCryptor.derive("pw", key_len=bad, **FAST)


@pytest.mark.parametrize("good", [16, 24, 32])
def test_derive_key_len_of_every_aes_size_gives_a_usable_key(good):
    _salt, key = AesCryptor.derive("pw", key_len=good, **FAST)
    assert len(key) == good
    assert dec(enc(key=key), key=key) == PAYLOAD


def test_derive_cost_floor_is_the_weakest_frozen_profile():
    """FINDING v2-C-3 (FIXED): the scrypt floor was N=2**10 (1 MiB, 128x below the
    OWASP minimum and 16x below the oldest frozen profile). It is now the weakest
    frozen profile (N=2**14), and ``allow_weak=True`` lifts it on purpose."""
    assert AesCryptor.kdf_floors()["N"] == min(
        AesCryptor.KDF_PROFILES.params(n)["N"] for n in AesCryptor.KDF_PROFILES.numbers)
    for n in (2 ** 9, 2 ** 10, 2 ** 13):
        with pytest.raises(ValueError, match="allow_weak"):
            AesCryptor.derive("pw", N=n)
    assert AesCryptor.derive("pw", N=2 ** 14)[1]
    assert AesCryptor.derive("pw", N=2 ** 10, allow_weak=True)[1]


def test_nonces_are_fresh_for_every_chunk():
    """The 15-byte OCB nonce sits at payload[16:31]: never repeated within a file."""
    blob = enc(os.urandom(CS * 20))
    nonces = [c[META_SIZE + 16:META_SIZE + 31] for c in chunks(blob)]
    assert len(set(nonces)) == len(nonces)

