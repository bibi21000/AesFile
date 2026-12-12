"""Boundary tests added by the security audit of 2026-12 (see AUDITS.md in
CofferFile). Tests marked *characterization* document the current behaviour
of a point flagged by the audit: update them if the behaviour is hardened.
"""
import os

import pytest
from cofferfile import AuthenticationError

from aesfile import AesCryptor, AesFile

FAST = {"N": 2 ** 14}
KEY = os.urandom(32)


def write_file(path, data=b"0123456789abcdef", aes_key=None, **kwargs):
    with AesFile(path, "wb", aes_key=aes_key or KEY, **kwargs) as f:
        f.write(data)


# ------------------------------------------------------------------ the key

@pytest.mark.parametrize("length", [0, 1, 15, 17, 31, 33, 64])
def test_key_length_boundaries_are_refused(length):
    with pytest.raises(ValueError, match="16, 24 or 32"):
        AesCryptor(aes_key=os.urandom(length))


@pytest.mark.parametrize("length", [16, 24, 32])
def test_valid_key_lengths_are_accepted(length):
    cryptor = AesCryptor(aes_key=os.urandom(length))
    assert cryptor._decrypt(cryptor._encrypt(b"data")) == b"data"


@pytest.mark.parametrize("bad", ["0" * 32, 12345, None])
def test_key_must_be_bytes_like(bad):
    with pytest.raises((ValueError, TypeError)):
        AesCryptor(aes_key=bad)


@pytest.mark.parametrize("kind", ["bytearray", "memoryview"])
def test_key_like_types_are_accepted(kind):
    raw = os.urandom(32)
    key = bytearray(raw) if kind == "bytearray" else memoryview(raw)
    cryptor = AesCryptor(aes_key=key)
    assert cryptor._decrypt(cryptor._encrypt(b"data")) == b"data"


def test_error_message_does_not_echo_the_key():
    key = os.urandom(31)
    with pytest.raises(ValueError) as excinfo:
        AesCryptor(aes_key=key)
    assert key not in excinfo.value.args[0].encode()


def test_bad_key_does_not_truncate_the_existing_file(tmp_path):
    path = tmp_path / "x.enc"
    write_file(path)
    before = path.read_bytes()
    with pytest.raises(ValueError, match="16, 24 or 32"):
        AesFile(path, "wb", aes_key=b"short")
    assert path.read_bytes() == before


# ----------------------------------------------------------------- privacy

def test_each_chunk_gets_a_fresh_nonce():
    """OCB needs a unique nonce per (key, chunk): the nonce is random, so the
    same plaintext never produces the same ciphertext."""
    cryptor = AesCryptor(aes_key=KEY)
    assert cryptor._encrypt(b"same") != cryptor._encrypt(b"same")


def test_two_files_of_the_same_data_differ(tmp_path):
    first, second = tmp_path / "a.enc", tmp_path / "b.enc"
    write_file(first, b"identical")
    write_file(second, b"identical")
    assert first.read_bytes() != second.read_bytes()


# ------------------------------------------------------------ authentication

def _tamper(path, offset):
    blob = bytearray(path.read_bytes())
    blob[offset] ^= 0x01
    path.write_bytes(bytes(blob))


def test_tampered_payload_fails_authentication(tmp_path):
    path = tmp_path / "x.enc"
    write_file(path, b"A" * 100)
    _tamper(path, 40)  # inside the first encrypted payload
    with pytest.raises(AuthenticationError), AesFile(path, "rb", aes_key=KEY) as f:
        f.read()


def test_tampered_header_fails_authentication(tmp_path):
    """Since suite 1 the chunk header is the OCB associated data: flipping
    the format version word fails the authentication."""
    path = tmp_path / "x.enc"
    write_file(path, b"A" * 100)
    _tamper(path, 4)  # format version word of the first chunk header
    with pytest.raises(AuthenticationError), AesFile(path, "rb", aes_key=KEY) as f:
        f.read()


def test_wrong_key_fails_authentication(tmp_path):
    path = tmp_path / "x.enc"
    write_file(path, b"A" * 100)
    with pytest.raises(AuthenticationError), AesFile(path, "rb", aes_key=os.urandom(32)) as f:
        f.read()


# ------------------------------------------------------------- derivation

def test_derive_multi_keys_are_usable_aes_keys():
    _salt, keys = AesCryptor.derive("pw", salt=b"0" * 16, N=2 ** 10, num_keys=2)
    assert len(keys) == 2
    for key in keys:
        assert len(key) == 32
        cryptor = AesCryptor(aes_key=key)
        assert cryptor._decrypt(cryptor._encrypt(b"data")) == b"data"


def test_derive_bad_normalization_is_refused():
    with pytest.raises(ValueError):
        AesCryptor.derive("pw", N=2 ** 10, normalize="NFCX")


def test_derive_rejects_an_empty_password():
    with pytest.raises(ValueError):
        AesCryptor.derive("", salt=b"0" * 16, N=2 ** 10)


def test_derive_accepts_any_caller_salt_length_characterization():
    """Audit finding F-1: a caller-provided salt is used as-is, even empty,
    although the library never generates less than salt_len bytes."""
    empty = AesCryptor.derive("pw", salt=b"", N=2 ** 10)
    tiny = AesCryptor.derive("pw", salt=b"x", N=2 ** 10)
    assert empty[0] == b""
    assert tiny[0] == b"x"
    assert empty[1] != tiny[1]
