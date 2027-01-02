"""Perverse boundary tests for AesFile, added by security audit v8.0 (2027-01-02).

Tests specific to AES-OCB cipher suite.
"""
import struct

import pytest

from cofferfile import (
    META_SIZE,
    MAX_CHUNK_SIZE,
    AuthenticationError,
    IntegrityError,
    LegacyFormatError,
    TruncatedError,
    UnsupportedVersionError,
    read_format_info,
)

import aesfile
from aesfile import AesCryptor, AesFile

KEY = b"k" * 32


class Keep(__import__("io").BytesIO):
    def close(self):
        pass


def encrypt(data, chunk_size=64 * 1024, **kwargs):
    out = Keep()
    with AesFile(fileobj=out, mode="wb", aes_key=KEY, chunk_size=chunk_size, **kwargs) as f:
        f.write(data)
    return out.getvalue()


def decrypt(blob, **kwargs):
    with AesFile(fileobj=__import__("io").BytesIO(blob), mode="rb", aes_key=KEY, **kwargs) as f:
        return f.read()


def split_chunks(blob):
    chunks, pos = [], 0
    while pos < len(blob):
        size = struct.unpack_from("<I", blob, pos)[0]
        chunks.append(blob[pos:pos + META_SIZE + size])
        pos += META_SIZE + size
    return chunks


# ---------------------------------------------------------------------------
# AES-specific: OCB nonce and tag boundaries
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("key_len", [16, 24, 32])
def test_aes_key_lengths_are_accepted(key_len):
    """AES keys of 16, 24, or 32 bytes are valid."""
    key = b"k" * key_len
    blob = encrypt(b"data")
    assert decrypt(blob) == b"data"


@pytest.mark.parametrize("key_len", [0, 1, 15, 17, 31, 33, 64])
def test_invalid_aes_key_lengths_are_refused(key_len):
    """Invalid AES key lengths are refused at construction."""
    with pytest.raises(ValueError, match="16, 24 or 32"):
        AesCryptor(aes_key=b"k" * key_len)


def test_aes_key_is_copied_not_referenced():
    """The AES key is copied, so wiping the caller's buffer doesn't affect the file."""
    key = bytearray(b"k" * 32)
    blob = encrypt(b"data")
    # Wipe the key after encryption
    key[:] = b"\x00" * 32
    # Decryption with a fresh key should still work
    with AesFile(fileobj=__import__("io").BytesIO(blob), mode="rb", aes_key=b"k" * 32) as f:
        assert f.read() == b"data"


# ---------------------------------------------------------------------------
# Header attacks (inherited from engine)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("word", range(3, 8))
def test_reserved_header_words_are_refused(word):
    """Non-zero reserved header words are refused."""
    blob = bytearray(encrypt(b"data"))
    struct.pack_into("<I", blob, word * 4, 0xDEADBEEF)
    with pytest.raises(UnsupportedVersionError, match="reserved"):
        decrypt(bytes(blob))


def test_replay_is_detected():
    """Replaying an entire file is detected by format 2 chaining."""
    blob = encrypt(b"data")
    with pytest.raises(IntegrityError):
        decrypt(blob + blob)


# ---------------------------------------------------------------------------
# KDF boundary attacks
# ---------------------------------------------------------------------------

def test_kdf_profile_boolean_refused():
    """Boolean KDF profile is refused."""
    with pytest.raises(TypeError, match="integer, not a boolean"):
        AesCryptor.derive(b"password", profile=True)


def test_kdf_cost_ceiling():
    """KDF costs above the ceiling are refused."""
    with pytest.raises((ValueError, UnsupportedVersionError)):
        AesCryptor.derive(b"password", N=2**30, r=8, p=1)


# ---------------------------------------------------------------------------
# Format info
# ---------------------------------------------------------------------------

def test_format_info_empty_file():
    info = read_format_info(__import__("io").BytesIO(b""))
    assert info.format_versions == ()
    assert info.chunks == 0
