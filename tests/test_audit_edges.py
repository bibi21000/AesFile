"""Boundary tests added by the security audit of 2026-12 (see AUDITS.md in
CofferFile). Tests marked *characterization* document the current behaviour
of a point flagged by the audit: update them if the behaviour is hardened.
"""
import os

import pytest
from cofferfile import AuthenticationError, UnsupportedVersionError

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
    """The chunk header is protected: flipping a reserved word of the first
    chunk header is detected (by the reserved words check or AEAD)."""
    path = tmp_path / "x.enc"
    write_file(path, b"A" * 100)
    _tamper(path, 12)  # first reserved word of the first chunk header
    with pytest.raises(UnsupportedVersionError), AesFile(path, "rb", aes_key=KEY) as f:
        f.read()


def test_wrong_key_fails_authentication(tmp_path):
    path = tmp_path / "x.enc"
    write_file(path, b"A" * 100)
    with pytest.raises(AuthenticationError), AesFile(path, "rb", aes_key=os.urandom(32)) as f:
        f.read()


# ------------------------------------------------------------- derivation

def test_derive_multi_keys_are_usable_aes_keys():
    _salt, keys = AesCryptor.derive("pw", salt=b"0" * 16, N=2 ** 10, allow_weak=True, num_keys=2)
    assert len(keys) == 2
    for key in keys:
        assert len(key) == 32
        cryptor = AesCryptor(aes_key=key)
        assert cryptor._decrypt(cryptor._encrypt(b"data")) == b"data"


def test_derive_bad_normalization_is_refused():
    with pytest.raises(ValueError):
        AesCryptor.derive("pw", N=2 ** 10, allow_weak=True, normalize="NFCX")


def test_derive_rejects_an_empty_password():
    with pytest.raises(ValueError):
        AesCryptor.derive("", salt=b"0" * 16, N=2 ** 10, allow_weak=True)


def test_derive_refuses_short_caller_salts():
    """Audit finding F-1, fixed: a caller-supplied salt must be bytes-like
    and at least salt_len (16) bytes long."""
    with pytest.raises(ValueError, match="salt must be at least 16 bytes, not 0"):
        AesCryptor.derive("pw", salt=b"", N=2 ** 10, allow_weak=True)
    with pytest.raises(ValueError, match="salt must be at least 16 bytes, not 1"):
        AesCryptor.derive("pw", salt=b"x", N=2 ** 10, allow_weak=True)
    with pytest.raises(TypeError, match="salt must be bytes, not str"):
        AesCryptor.derive("pw", salt="0" * 16, N=2 ** 10, allow_weak=True)
    derived = AesCryptor.derive("pw", salt=b"0" * 16, N=2 ** 10, allow_weak=True)
    assert derived[0] == b"0" * 16


def test_derive_floors_weak_scrypt_cost_overrides():
    """Audit findings F-2 and v2-C-3, fixed: an explicit scrypt cost override is
    refused below the weakest frozen profile (N >= 2**14, r >= 8, p >= 1) instead of
    silently deriving a weak key; ``allow_weak=True`` accepts it on purpose."""
    salt = b"0" * 16
    for kw, match in (
        (dict(N=512), "N=512"),
        (dict(N=2 ** 10), "N=1024"),          # the former floor was too low
        (dict(N=2 ** 14, r=4), "r=4"),
        (dict(N=2 ** 14, p=0), "p=0"),
    ):
        with pytest.raises(ValueError, match=f"Invalid KDF cost: {match}"):
            AesCryptor.derive("pw", salt=salt, **kw)
    assert AesCryptor.derive("pw", salt=salt, N=2 ** 14)[1]            # at the floor
    assert AesCryptor.kdf_floors() == {"N": 2 ** 14, "r": 8, "p": 1}
    assert AesCryptor.derive("pw", salt=salt, N=2 ** 10, allow_weak=True)[1]
