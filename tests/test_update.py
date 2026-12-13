# ruff: noqa: SIM117
"""Behaviours brought by the cofferfile update: an interrupted write is not
sealed (also through the zstd / tar / text layers), tampering raises
AuthenticationError, appending is checked, derive refuses empty passwords."""
import io
import tarfile
import unicodedata

import pytest
from cofferfile import AuthenticationError, IntegrityError, TruncatedError
from Crypto.Random import get_random_bytes

import aesfile
import aesfile.tar
import aesfile.zstd

DATA = b"".join(b"%06d-line\n" % i for i in range(2000))


class KeepBytesIO(io.BytesIO):
    """BytesIO that survives close(): the content stays readable."""

    def close(self):
        pass


@pytest.fixture
def key():
    return get_random_bytes(32)


def _crash(opener, mode, key, write):
    buf = KeepBytesIO()
    with pytest.raises(RuntimeError):
        with opener(buf, mode, aes_key=key) as f:
            write(f)
            raise RuntimeError("application crashed")
    return buf.getvalue()


def _tar_member(f):
    info = tarfile.TarInfo("a.txt")
    info.size = len(DATA)
    f.addfile(info, io.BytesIO(DATA))


# --------------------------------------------------- abort through the layers

def test_abort_binary(key):
    blob = _crash(aesfile.open, "wb", key, lambda f: f.write(DATA))
    with pytest.raises(TruncatedError), aesfile.open(KeepBytesIO(blob), "rb", aes_key=key) as f:
        f.read()


def test_abort_text(key):
    blob = _crash(aesfile.open, "wt", key, lambda f: f.write(DATA.decode()))
    with pytest.raises(TruncatedError), aesfile.open(KeepBytesIO(blob), "rt", aes_key=key) as f:
        f.read()


def test_abort_zstd(key):
    blob = _crash(aesfile.zstd.open, "wb", key, lambda f: f.write(DATA))
    with pytest.raises(TruncatedError), aesfile.zstd.open(KeepBytesIO(blob), "rb", aes_key=key) as f:
        f.read()


def test_abort_tar(key):
    blob = _crash(aesfile.tar.open, "w", key, _tar_member)
    with pytest.raises(TruncatedError), aesfile.tar.open(KeepBytesIO(blob), "r", aes_key=key) as f:
        f.getmembers()


def test_clean_exit_is_still_sealed(key):
    buf = KeepBytesIO()
    with aesfile.zstd.open(buf, "wb", aes_key=key) as f:
        f.write(DATA)
    with aesfile.zstd.open(KeepBytesIO(buf.getvalue()), "rb", aes_key=key) as f:
        assert f.read() == DATA
    buf = KeepBytesIO()
    with aesfile.tar.open(buf, "w", aes_key=key) as f:
        _tar_member(f)
    with aesfile.tar.open(KeepBytesIO(buf.getvalue()), "r", aes_key=key) as f:
        assert f.extractfile("a.txt").read() == DATA


# --------------------------------------------------- authentication errors

def test_tampered_chunk_raises_authentication_error(key):
    buf = KeepBytesIO()
    with aesfile.open(buf, "wb", aes_key=key, chunk_size=1024) as f:
        f.write(DATA)
    bad = bytearray(buf.getvalue())
    bad[100] ^= 1
    with pytest.raises(AuthenticationError) as exc, \
            aesfile.open(KeepBytesIO(bytes(bad)), "rb", aes_key=key) as f:
        f.read()
    err = exc.value
    assert isinstance(err, IntegrityError)
    assert isinstance(err, ValueError), "pycryptodome raises ValueError: old except clauses keep working"
    assert err.__cause__ is not None


def test_wrong_key_raises_authentication_error(key):
    buf = KeepBytesIO()
    with aesfile.open(buf, "wb", aes_key=key) as f:
        f.write(b"secret")
    with pytest.raises(AuthenticationError), \
            aesfile.open(KeepBytesIO(buf.getvalue()), "rb", aes_key=get_random_bytes(32)) as f:
        f.read()


# --------------------------------------------------- verify() and append

def test_verify(key):
    buf = KeepBytesIO()
    with aesfile.open(buf, "wb", aes_key=key, chunk_size=1024) as f:
        f.write(DATA)
    with aesfile.open(KeepBytesIO(buf.getvalue()), "rb", aes_key=key) as f:
        assert f.verify() == len(DATA)
        assert f.read() == DATA
    with aesfile.open(KeepBytesIO(buf.getvalue()[:-40]), "rb", aes_key=key) as f:
        with pytest.raises(IntegrityError):
            f.verify()


def test_append_with_wrong_key_is_refused(tmp_path, key):
    path = str(tmp_path / "a.bin")
    with aesfile.open(path, "wb", aes_key=key) as f:
        f.write(b"one")
    before = (tmp_path / "a.bin").read_bytes()
    with pytest.raises(ValueError), aesfile.open(path, "ab", aes_key=get_random_bytes(32)) as f:
        f.write(b"two")
    assert (tmp_path / "a.bin").read_bytes() == before


def test_append_to_unsealed_file_is_refused(tmp_path, key):
    path = str(tmp_path / "a.bin")
    with pytest.raises(RuntimeError), aesfile.open(path, "wb", aes_key=key) as f:
        f.write(DATA)
        raise RuntimeError("crash")
    with pytest.raises(TruncatedError), aesfile.open(path, "ab", aes_key=key) as f:
        f.write(b"more")


def test_append_to_sealed_file_works(tmp_path, key):
    path = str(tmp_path / "a.bin")
    with aesfile.open(path, "wb", aes_key=key) as f:
        f.write(b"one-")
    with aesfile.open(path, "ab", aes_key=key) as f:
        f.write(b"two")
    with aesfile.open(path, "rb", aes_key=key) as f:
        assert f.read() == b"one-two"


# --------------------------------------------------- derive

LIGHT = {"N": 2 ** 10, "allow_weak": True}


@pytest.mark.parametrize("empty", ["", b""])
def test_derive_refuses_an_empty_password(empty):
    with pytest.raises(ValueError, match="Empty password"):
        aesfile.AesCryptor.derive(empty, salt=b"S" * 16, **LIGHT)


def test_derive_normalization_is_opt_in():
    derive = aesfile.AesCryptor.derive
    nfc = unicodedata.normalize("NFC", "caf\u00e9")
    nfd = unicodedata.normalize("NFD", "caf\u00e9")
    salt = b"S" * 16
    assert derive(nfc, salt=salt, **LIGHT)[1] != derive(nfd, salt=salt, **LIGHT)[1]
    assert (derive(nfc, salt=salt, normalize="NFC", **LIGHT)[1]
        == derive(nfd, salt=salt, normalize="NFC", **LIGHT)[1])
    assert derive("pw", salt=salt, **LIGHT)[1] == derive(b"pw", salt=salt, **LIGHT)[1]


def test_header_is_authenticated(key):
    """Relabelling the chunks as legacy (format 0) fails the authentication
    instead of silently skipping the checks of the sequence."""
    import struct
    import cofferfile
    buf = KeepBytesIO()
    with aesfile.open(buf, "wb", aes_key=key, chunk_size=100) as f:
        f.write(b"a" * 450)
    blob, pos, out = buf.getvalue(), 0, []
    while pos < len(blob):
        head = list(struct.unpack_from("<8I", blob, pos))
        end = pos + cofferfile.META_SIZE + head[0]
        head[1] = 0
        out.append(struct.pack("<8I", *head) + blob[pos + cofferfile.META_SIZE:end])
        pos = end
    with pytest.raises(AuthenticationError):
        with aesfile.open(io.BytesIO(b"".join(out)), "rb", aes_key=key) as f:
            f.read()


def test_suite_0_files_are_still_readable(key):
    """Files written before the header was authenticated (suite 0)."""
    from aesfile import AesCryptor
    old = AesCryptor(aes_key=key, chunk_size=100)
    old.SUITE_VERSION = 0  # instance only: behaves as the previous release
    old.AAD_SUITE = None
    blob = old.crypt(b"b" * 250) + old.finish(new_file=True)
    with aesfile.open(io.BytesIO(blob), "rb", aes_key=key) as f:
        assert f.read() == b"b" * 250


def test_atomic_and_permissions(key, tmp_path):
    import os
    path = tmp_path / "x.aes"
    with aesfile.open(str(path), "wb", aes_key=key, atomic=True, permissions=0o600) as f:
        f.write(b"data")
    assert os.stat(path).st_mode & 0o777 == 0o600
    with aesfile.open(str(path), "rb", aes_key=key) as f:
        assert f.read() == b"data"
