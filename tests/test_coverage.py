# -*- encoding: utf-8 -*-
"""Tests added to cover the remaining branches and the failure paths

"""
import importlib
import io
import os
from random import randbytes

import pytest
from Crypto.Random import get_random_bytes

import cofferfile
import aesfile
import aesfile.tar
import aesfile.zstd
from aesfile import AesCryptor, AesFile, open as aes_open
from aesfile.tar import TarFile, open as tar_open
from aesfile.zstd import AesFile as ZstdAesFile, open as zstd_open

FAST = dict(N=2 ** 14)


class KeepOpenBytesIO(io.BytesIO):
    """BytesIO whose content stays readable once the wrapper closed it"""

    def close(self):
        self.flush()


# --- aes_key validation (aesfile/__init__.py, line 101) ---------------------

@pytest.mark.parametrize("bad_key", [
    b'', b'short', b'x' * 15, b'x' * 17, b'x' * 31, b'x' * 33, b'x' * 64,
])
def test_cryptor_bad_key_length(bad_key):
    with pytest.raises(ValueError, match="must be 16, 24 or 32 bytes"):
        AesCryptor(aes_key=bad_key)


@pytest.mark.parametrize("bad_key", ['x' * 32, 12345, ['x'] * 32, 3.14, object()])
def test_cryptor_bad_key_type(bad_key):
    with pytest.raises(ValueError, match="Invalid aes_key"):
        AesCryptor(aes_key=bad_key)


def test_cryptor_key_none():
    with pytest.raises(ValueError, match="Invalid aes_key"):
        AesCryptor(aes_key=None)


def test_cryptor_error_does_not_leak_key():
    key = b'secret-key-0123'  # 15 bytes: invalid
    with pytest.raises(ValueError) as exc:
        AesCryptor(aes_key=key)
    assert 'secret-key' not in str(exc.value)


@pytest.mark.parametrize("wrap", [bytes, bytearray, memoryview])
@pytest.mark.parametrize("key_len", [16, 24, 32])
def test_cryptor_accepts_buffer_keys(wrap, key_len):
    crypt = AesCryptor(aes_key=wrap(get_random_bytes(key_len)))
    data = randbytes(257)
    assert crypt._decrypt(crypt._encrypt(data)) == data


def test_cryptor_chunk_layout():
    """A chunk is tag (16) + nonce (15) + ciphertext (same length as plaintext)"""
    crypt = AesCryptor(aes_key=get_random_bytes(32))
    data = randbytes(100)
    chunk = crypt._encrypt(data)
    assert len(chunk) == 16 + 15 + len(data)
    assert chunk[31:] != data


def test_cryptor_nonce_is_unique():
    crypt = AesCryptor(aes_key=get_random_bytes(32))
    assert crypt._encrypt(b'same') != crypt._encrypt(b'same')


def test_cryptor_empty_chunk():
    crypt = AesCryptor(aes_key=get_random_bytes(32))
    assert crypt._decrypt(crypt._encrypt(b'')) == b''


def test_cryptor_tampered_chunk():
    crypt = AesCryptor(aes_key=get_random_bytes(32))
    chunk = bytearray(crypt._encrypt(randbytes(64)))
    for pos in (0, 20, len(chunk) - 1):  # tag, nonce, ciphertext
        bad = bytearray(chunk)
        bad[pos] ^= 0x01
        with pytest.raises(ValueError):
            crypt._decrypt(bytes(bad))


def test_cryptor_wrong_key():
    chunk = AesCryptor(aes_key=get_random_bytes(32))._encrypt(b'data')
    with pytest.raises(ValueError):
        AesCryptor(aes_key=get_random_bytes(32))._decrypt(chunk)


# --- derive -----------------------------------------------------------------

def test_derive_random_salt_and_length():
    salt1, key1 = AesCryptor.derive('pwd', **FAST)
    salt2, key2 = AesCryptor.derive('pwd', **FAST)
    assert len(salt1) == len(salt2) == 16
    assert salt1 != salt2
    assert key1 != key2


def test_derive_bytes_password():
    salt, key = AesCryptor.derive(b'pwd', **FAST)
    _, again = AesCryptor.derive('pwd', salt=salt, **FAST)
    assert key == again


def test_derive_password_changes_key():
    salt = b'1' * 16
    _, k1 = AesCryptor.derive('a', salt=salt, **FAST)
    _, k2 = AesCryptor.derive('b', salt=salt, **FAST)
    assert k1 != k2


def test_derive_num_keys():
    _, keys = AesCryptor.derive('pwd', salt=b'2' * 16, num_keys=2, **FAST)
    assert len(keys) == 2
    assert all(len(k) == 32 for k in keys)
    assert keys[0] != keys[1]


def test_derive_explicit_overrides_profile():
    salt = b'3' * 16
    _, a = AesCryptor.derive('pwd', salt=salt, profile=1, key_len=32, N=2 ** 14)
    _, b = AesCryptor.derive('pwd', salt=salt, profile=1, key_len=16)
    assert len(a) == 32 and len(b) == 16


def test_derive_unknown_profile():
    from cofferfile.errors import UnsupportedVersionError
    with pytest.raises(UnsupportedVersionError):
        AesCryptor.derive('pwd', profile=999)


def test_kdf_profiles_are_frozen():
    """Never edit a profile: files can only be opened with the key they were made with"""
    p = AesCryptor.KDF_PROFILES
    assert p.numbers == (1, 2, 3)
    assert p.default == 3
    assert p.params(1) == {'key_len': 16, 'N': 2 ** 14, 'r': 8, 'p': 1, 'salt_len': 16}
    assert p.params(2) == {'key_len': 32, 'N': 2 ** 17, 'r': 8, 'p': 1, 'salt_len': 16}
    assert p.params(3) == {'key_len': 32, 'N': 2 ** 18, 'r': 8, 'p': 1, 'salt_len': 16}
    assert p.params() == p.params(3)


# --- AesFile ----------------------------------------------------------------

def test_aesfile_bytesio_roundtrip():
    key = get_random_bytes(32)
    data = randbytes(5000)
    buf = KeepOpenBytesIO()
    with AesFile(fileobj=buf, mode='wb', aes_key=key, chunk_size=1024) as ff:
        ff.write(data)
    raw = buf.getvalue()
    assert data not in raw
    with AesFile(fileobj=io.BytesIO(raw), mode='rb', aes_key=key) as ff:
        assert ff.read() == data


@pytest.mark.parametrize("key_len", [16, 24, 32])
def test_aesfile_key_sizes(random_path, key_len):
    key = get_random_bytes(key_len)
    path = os.path.join(random_path, 'k.aes')
    data = randbytes(3000)
    with AesFile(path, 'wb', aes_key=key) as ff:
        ff.write(data)
    with AesFile(path, 'rb', aes_key=key) as ff:
        assert ff.read() == data


def test_aesfile_empty(random_path):
    key = get_random_bytes(32)
    path = os.path.join(random_path, 'empty.aes')
    with AesFile(path, 'wb', aes_key=key):
        pass
    with AesFile(path, 'rb', aes_key=key) as ff:
        assert ff.read() == b''


def test_aesfile_wrong_key(random_path):
    path = os.path.join(random_path, 'w.aes')
    with AesFile(path, 'wb', aes_key=get_random_bytes(32)) as ff:
        ff.write(randbytes(500))
    with pytest.raises(ValueError):
        with AesFile(path, 'rb', aes_key=get_random_bytes(32)) as ff:
            ff.read()


def test_aesfile_tampered_file(random_path):
    key = get_random_bytes(32)
    path = os.path.join(random_path, 't.aes')
    with AesFile(path, 'wb', aes_key=key) as ff:
        ff.write(randbytes(2000))
    raw = bytearray(open(path, 'rb').read())
    raw[-1] ^= 0xFF
    with open(path, 'wb') as ff:
        ff.write(raw)
    with pytest.raises(Exception):
        with AesFile(path, 'rb', aes_key=key) as ff:
            ff.read()


def test_aesfile_invalid_key_does_not_truncate(random_path):
    """The key is checked before the file is opened (and truncated) in write mode"""
    key = get_random_bytes(32)
    path = os.path.join(random_path, 'keep.aes')
    with AesFile(path, 'wb', aes_key=key) as ff:
        ff.write(b'precious')
    with pytest.raises(ValueError):
        AesFile(path, 'wb', aes_key=b'short')
    with AesFile(path, 'rb', aes_key=key) as ff:
        assert ff.read() == b'precious'


def test_aesfile_exclusive_mode(random_path):
    key = get_random_bytes(32)
    path = os.path.join(random_path, 'x.aes')
    with AesFile(path, 'xb', aes_key=key) as ff:
        ff.write(b'once')
    with pytest.raises(FileExistsError):
        AesFile(path, 'xb', aes_key=key)


def test_aesfile_append_mode(random_path):
    key = get_random_bytes(32)
    path = os.path.join(random_path, 'a.aes')
    with AesFile(path, 'wb', aes_key=key) as ff:
        ff.write(b'first-')
    with AesFile(path, 'ab', aes_key=key) as ff:
        ff.write(b'second')
    with AesFile(path, 'rb', aes_key=key) as ff:
        assert ff.read() == b'first-second'


def test_aesfile_repr_with_fileobj():
    ff = AesFile(fileobj=io.BytesIO(), mode='wb', aes_key=get_random_bytes(32))
    try:
        assert repr(ff).startswith('<AesFile ')
        assert repr(ff).endswith('>')
    finally:
        ff.close()


def test_aesfile_legacy_flag(random_path):
    key = get_random_bytes(32)
    path = os.path.join(random_path, 'l.aes')
    data = randbytes(1500)
    with AesFile(path, 'wb', aes_key=key, allow_legacy=False) as ff:
        ff.write(data)
    with AesFile(path, 'rb', aes_key=key, allow_legacy=False) as ff:
        assert ff.read() == data
    with aes_open(path, 'rb', aes_key=key, allow_legacy=False) as ff:
        assert ff.read() == data


def test_aesfile_partial_reads(random_path):
    key = get_random_bytes(32)
    path = os.path.join(random_path, 'p.aes')
    data = randbytes(10_000)
    with AesFile(path, 'wb', aes_key=key, chunk_size=1000) as ff:
        ff.write(data)
    with AesFile(path, 'rb', aes_key=key) as ff:
        assert ff.read(1) == data[:1]
        assert ff.read(2500) == data[1:2501]
        assert ff.read() == data[2501:]
        assert ff.read() == b''


def test_aes_open_text_encoding(random_path):
    key = get_random_bytes(32)
    path = os.path.join(random_path, 'txt.aes')
    text = "héllo wörld — ça marche ✓\nligne 2\n"
    with aes_open(path, 'wt', aes_key=key, encoding='utf-8') as ff:
        ff.write(text)
    with aes_open(path, 'rt', aes_key=key, encoding='utf-8') as ff:
        assert ff.readlines() == text.splitlines(keepends=True)


def test_aes_open_fileobj():
    key = get_random_bytes(32)
    buf = KeepOpenBytesIO()
    with aes_open(buf, 'wb', aes_key=key) as ff:
        ff.write(b'in memory')
    with aes_open(io.BytesIO(buf.getvalue()), 'rb', aes_key=key) as ff:
        assert ff.read() == b'in memory'


# --- zstd -------------------------------------------------------------------

def test_zstd_compresses(random_path):
    key = get_random_bytes(32)
    path = os.path.join(random_path, 'c.zst')
    data = b'a' * 100_000
    with ZstdAesFile(path, 'wb', aes_key=key) as ff:
        ff.write(data)
    assert os.path.getsize(path) < len(data) // 10
    with ZstdAesFile(path, 'rb', aes_key=key) as ff:
        assert ff.read() == data


def test_zstd_wrong_key(random_path):
    path = os.path.join(random_path, 'wk.zst')
    with ZstdAesFile(path, 'wb', aes_key=get_random_bytes(32)) as ff:
        ff.write(randbytes(2000))
    with pytest.raises(ValueError):
        with ZstdAesFile(path, 'rb', aes_key=get_random_bytes(32)) as ff:
            ff.read()


def test_zstd_invalid_key_closes_nothing_open():
    with pytest.raises(ValueError):
        ZstdAesFile(fileobj=io.BytesIO(), name=None, mode='wb', aes_key=b'bad')


def test_zstd_open_text(random_path):
    key = get_random_bytes(32)
    path = os.path.join(random_path, 'z.txt.zst')
    with zstd_open(path, 'wt', aes_key=key, encoding='utf-8') as ff:
        ff.write("zstd ✓ texte\n")
    with zstd_open(path, 'rt', aes_key=key, encoding='utf-8') as ff:
        assert ff.read() == "zstd ✓ texte\n"


def test_zstd_close_without_aes_file(random_path):
    """close() must not fail if aes_file is already None (branch zstd.py 80->exit)"""
    key = get_random_bytes(32)
    ff = ZstdAesFile(os.path.join(random_path, 'n.zst'), 'wb', aes_key=key)
    inner = ff.aes_file
    ff.write(b'data')
    ff.aes_file = None
    ff.close()
    inner.close()


def test_zstd_close_is_idempotent(random_path):
    key = get_random_bytes(32)
    ff = ZstdAesFile(os.path.join(random_path, 'i.zst'), 'wb', aes_key=key)
    ff.write(b'data')
    ff.close()
    ff.close()


# --- tar --------------------------------------------------------------------

def test_tar_close_without_aes_file(random_path):
    """close() must not fail if aes_file is already None (branch tar.py 50->exit)"""
    key = get_random_bytes(32)
    ff = TarFile(os.path.join(random_path, 'n.tar'), mode='w', aes_key=key)
    inner = ff.aes_file
    ff.aes_file = None
    ff.close()
    inner.close()


def test_tar_close_is_idempotent(random_path):
    ff = TarFile(os.path.join(random_path, 'i.tar'), mode='w', aes_key=get_random_bytes(32))
    ff.close()
    ff.close()


def test_tar_repr_read_mode(random_path):
    key = get_random_bytes(32)
    path = os.path.join(random_path, 'r.tar')
    with TarFile(path, mode='w', aes_key=key):
        pass
    with TarFile(path, mode='r', aes_key=key) as ff:
        assert repr(ff).startswith('<TarZstdAes ')


def test_tar_wrong_key(random_path):
    path = os.path.join(random_path, 'wk.tar')
    src = os.path.join(random_path, 'f.bin')
    with open(src, 'wb') as f:
        f.write(randbytes(1000))
    with TarFile(path, mode='w', aes_key=get_random_bytes(32)) as ff:
        ff.add(src, 'f.bin')
    with pytest.raises(Exception):
        TarFile(path, mode='r', aes_key=get_random_bytes(32))


def test_tar_invalid_key():
    with pytest.raises(ValueError):
        TarFile(None, mode='w', fileobj=io.BytesIO(), aes_key=b'bad')


def test_tar_names_and_addfile(random_path):
    key = get_random_bytes(32)
    path = os.path.join(random_path, 'names.tar')
    import tarfile
    payload = randbytes(777)
    with TarFile(path, mode='w', aes_key=key) as ff:
        info = tarfile.TarInfo('dir/inner.bin')
        info.size = len(payload)
        ff.addfile(info, io.BytesIO(payload))
    with TarFile(path, mode='r', aes_key=key) as ff:
        assert ff.getnames() == ['dir/inner.bin']
        assert ff.extractfile('dir/inner.bin').read() == payload


def test_tar_fileobj(random_path):
    key = get_random_bytes(32)
    buf = KeepOpenBytesIO()
    import tarfile
    with TarFile(None, mode='w', fileobj=buf, aes_key=key) as ff:
        info = tarfile.TarInfo('a.txt')
        info.size = 3
        ff.addfile(info, io.BytesIO(b'abc'))
    with TarFile(None, mode='r', fileobj=io.BytesIO(buf.getvalue()), aes_key=key) as ff:
        assert ff.extractfile('a.txt').read() == b'abc'


def test_tar_extraction_filter_is_safe_by_default():
    assert TarFile.extraction_filter is cofferfile.SAFE_EXTRACTION_FILTER


def test_tar_blocks_path_traversal_by_default(random_path):
    """The default extraction filter refuses members escaping the destination"""
    import tarfile
    key = get_random_bytes(32)
    path = os.path.join(random_path, 'evil.tar')
    with TarFile(path, mode='w', aes_key=key) as ff:
        info = tarfile.TarInfo('../escaped.txt')
        info.size = 4
        ff.addfile(info, io.BytesIO(b'evil'))
    dest = os.path.join(random_path, 'dest')
    os.makedirs(dest)
    with TarFile(path, mode='r', aes_key=key) as ff:
        with pytest.raises(tarfile.FilterError):
            ff.extractall(dest)
    assert not os.path.exists(os.path.join(random_path, 'escaped.txt'))


def test_tar_uses_the_safe_extraction_mixin():
    """The safe default lives in cofferfile.SafeExtractionMixin (inherited)"""
    assert issubclass(TarFile, cofferfile.SafeExtractionMixin)
    if cofferfile.SAFE_EXTRACTION_FILTER is not None:
        assert TarFile.extraction_filter is cofferfile.SAFE_EXTRACTION_FILTER


def test_tar_without_safe_filter_refuses_to_extract(random_path):
    """Old Python (no tarfile filter): extraction is refused, not done unsafely.
    The fallback is built by the factory of cofferfile, as on such a Python."""
    import tarfile
    key = get_random_bytes(32)
    path = os.path.join(random_path, 'evil.tar')
    with TarFile(path, mode='w', aes_key=key) as ff:
        info = tarfile.TarInfo('../escaped.txt')
        info.size = 4
        ff.addfile(info, io.BytesIO(b'evil'))

    class OldPythonTar(cofferfile._make_safe_extraction_mixin(None), TarFile):
        pass

    dest = os.path.join(random_path, 'dest')
    os.makedirs(dest)
    with OldPythonTar(path, mode='r', aes_key=key) as ff, \
            pytest.raises(cofferfile.UnsafeExtractionError):
        ff.extractall(dest)
    assert not os.path.exists(os.path.join(random_path, 'escaped.txt'))
    assert os.listdir(dest) == []


def test_tar_open_text_args_rejected(random_path):
    key = get_random_bytes(32)
    with pytest.raises(ValueError):
        tar_open(os.path.join(random_path, 'e.tar'), 'wb', aes_key=key, encoding='utf-8')
