# -*- encoding: utf-8 -*-
"""Test module

"""
import os
import io

from Crypto.Random import get_random_bytes

from aesfile import AesCryptor as Cryptor

import pytest

# The default cost of Cryptor.derive is N=2**18 (256 MiB, ~1.5 s per call). Run in parallel
# (xdist) it weighs on the memory of a CI runner: only test_cryptor_class,
# test_cryptor_derive_default_aes256 and test_cryptor_derive_default_cost keep the defaults.
FAST = dict(N=2 ** 14)


def test_cryptor(random_path, random_name):
    key = get_random_bytes(32)
    cryptor = Cryptor(aes_key=key)
    derive = cryptor.derive('test', **FAST)

@pytest.mark.xdist_group('heavy-kdf')
def test_cryptor_class(random_path, random_name):
    derive = Cryptor.derive('test')
    with pytest.raises(TypeError):
        derive = Cryptor.derive(None)

def test_cryptor_bad(random_path, random_name):
    key = get_random_bytes(32)
    cryptor = Cryptor(aes_key=key)

    with pytest.raises(TypeError):
        derive = cryptor.derive(None)

def test_cryptor_derive(random_path, random_name):
    import secrets
    salt, derive1 = Cryptor.derive('test', **FAST)
    _, derive2 = Cryptor.derive('test', salt=salt, **FAST)
    crypt1 = Cryptor(aes_key=derive1)
    crypt2 = Cryptor(aes_key=derive2)
    text = secrets.token_bytes(1785)
    crypted = crypt1._encrypt(text)
    uncrypted = crypt1._decrypt(crypted)
    assert uncrypted == text
    uncrypted = crypt2._decrypt(crypted)
    assert uncrypted == text

@pytest.mark.xdist_group('heavy-kdf')
def test_cryptor_derive_default_aes256():
    """The default derived key is 32 bytes: AES-256"""
    salt, key = Cryptor.derive('test')
    assert len(key) == 32
    text = b'AES-256 default'
    crypt = Cryptor(aes_key=key)
    assert crypt._decrypt(crypt._encrypt(text)) == text
    assert crypt._imp_Crypto_Cipher_AES.new(key, crypt._imp_Crypto_Cipher_AES.MODE_OCB).block_size == 16

@pytest.mark.parametrize("key_len", [16, 24, 32])
def test_cryptor_derive_key_len(key_len):
    """key_len=16 still works to derive again the keys of the previous versions (AES-128)"""
    salt, key = Cryptor.derive('test', key_len=key_len, **FAST)
    assert len(key) == key_len
    _, key2 = Cryptor.derive('test', salt=salt, key_len=key_len, **FAST)
    assert key == key2
    crypt = Cryptor(aes_key=key)
    assert crypt._decrypt(crypt._encrypt(b'data')) == b'data'

@pytest.mark.xdist_group('heavy-kdf')
def test_cryptor_derive_default_cost():
    """The default cost is scrypt N=2**18 (profile 3). The costs of the previous
    versions stay reachable: N=2**17 (profile 2), N=2**14 (profile 1)"""
    salt, key = Cryptor.derive('test')
    _, key18 = Cryptor.derive('test', salt=salt, N=2 ** 18)
    _, key17 = Cryptor.derive('test', salt=salt, N=2 ** 17)
    _, key14 = Cryptor.derive('test', salt=salt, N=2 ** 14)
    assert key == key18
    assert key != key17
    assert key != key14


@pytest.mark.xdist_group('heavy-kdf')
def test_cryptor_derive_profiles():
    """Each frozen profile gives the same key as its explicit parameters"""
    salt = b'0' * 32
    _, p2 = Cryptor.derive('test', salt=salt, profile=2)
    _, n17 = Cryptor.derive('test', salt=salt, N=2 ** 17)
    assert p2 == n17 and len(p2) == 32
    # Profile 1 is the original AES-128 / N=2**14 derivation
    _, p1 = Cryptor.derive('test', salt=salt, profile=1)
    _, n14 = Cryptor.derive('test', salt=salt, N=2 ** 14, key_len=16)
    assert p1 == n14 and len(p1) == 16
