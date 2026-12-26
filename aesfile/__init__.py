"""

.. include:: ../README.md
   :start-line: 1


"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

__all__ = ["AesCryptor", "AesFile", "AuthenticationError", "open"]

import errno
import io
import os
import warnings

from cofferfile import (  # noqa F401
    APPEND,
    CHUNK_SIZE,
    EXCLUSIVE,
    MAX_CHUNK_SIZE,
    READ,
    WRITE,
    WRITE_BUFFER_SIZE,
    AuthenticationError,
    Cryptor,
    EncryptFile,
    IntegrityError,
    _TextFile,
    text_encoding,
)
from cofferfile.decorator import reify
from cofferfile.kdf import KdfProfiles


class AesFile(EncryptFile):
    """
    `aesfile.zstd`
    `aesfile.tar`
    """

    def __init__(self, filename=None, mode=None, fileobj=None,
            chunk_size=CHUNK_SIZE, write_buffer_size=WRITE_BUFFER_SIZE,
            aes_key=None, format_version=None, allow_legacy=True,
            atomic=False, verify_append=True, permissions=None, nofollow=False,
            max_chunk_size=MAX_CHUNK_SIZE,
        ):
        """Constructor for the AesFile class.

        At least one of fileobj and filename must be given a
        non-trivial value.

        The new class instance is based on fileobj, which can be a regular
        file, an io.BytesIO object, or any other object which simulates a file.
        It defaults to None, in which case filename is opened to provide
        a file object.

        When fileobj is not None, the filename argument is not opened: it is
        only used as the name of the file object. It defaults to the name of
        fileobj, if discernible; otherwise, it defaults to the empty string.

        The mode argument can be any of 'r', 'rb', 'a', 'ab', 'w', 'wb', 'x', or
        'xb' depending on whether the file will be read or written.  The default
        is the mode of fileobj if discernible; otherwise, the default is 'rb'.
        A mode of 'r' is equivalent to one of 'rb', and similarly for 'w' and
        'wb', 'a' and 'ab', and 'x' and 'xb'.

        The aes_key argument is the AES key used to crypt/decrypt data.

        Encryption is done by chunks to reduce memory footprint. The default
        chunk_size is 64KB.

        ``atomic``, ``verify_append``, ``permissions`` and ``nofollow`` are
        handled by :class:`cofferfile.EncryptFile` (see its documentation):
        write to a temporary file renamed on close, check the existing file
        before appending, mode of the created file, and refusal of symbolic
        links.

        ``max_chunk_size`` (reading) is the biggest encrypted chunk accepted, 64 MiB by
        default. A reader allocates a chunk *before* it can authenticate it: lower it
        (for example ``max_chunk_size=1024 * 1024``) when you open files you do not
        trust and know the ``chunk_size`` they were written with. A file written with a
        bigger ``chunk_size`` is then refused.

        A chunk which fails authentication (wrong key, modified data or
        header) raises :class:`AuthenticationError`.

        A writer must be closed (``with`` or ``close()``). One which is garbage
        collected while still open is aborted: no end-of-stream marker is written
        (and with ``atomic=True`` the destination is left untouched). After a
        failed write, the writer can not be used any more and ``close()`` raises
        ``OSError``.
        """
        self._write_error = None
        self._discard = False
        self._leaving_on_error = False
        super().__init__(filename=filename, mode=mode, fileobj=fileobj,
            chunk_size=chunk_size, write_buffer_size=write_buffer_size,
            cryptor='aes', aes_key=aes_key,
            format_version=format_version, allow_legacy=allow_legacy,
            atomic=atomic, verify_append=verify_append,
            permissions=permissions, nofollow=nofollow,
            max_chunk_size=max_chunk_size)

    def __repr__(self):
        s = repr(self.myfileobj)
        return '<AesFile ' + s[1:-1] + ' ' + hex(id(self)) + '>'

    # A failed write leaves the chunk counter ahead of what is on disk: going on
    # would produce a file which can not be read. The writer is marked failed.

    def _check_write_error(self):
        if self._write_error is not None:
            raise OSError(errno.EIO, "A previous write failed: the file is incomplete "
                "and can not be written any more") from self._write_error

    def write(self, data):
        self._check_write_error()
        return super().write(data)

    def _write_raw(self, data):
        if self._discard:
            # close() of a failed writer: drop what is still buffered
            return memoryview(data).nbytes
        self._check_write_error()
        try:
            return super()._write_raw(data)
        except BaseException as exc:
            self._write_error = exc
            self.abort()
            raise

    def close(self):
        """Close the file. Raise ``OSError`` if a write had failed: the file
        is then incomplete (and not committed with ``atomic=True``)."""
        if getattr(self, '_write_error', None) is None or self.closed:
            return super().close()
        self._discard = True
        super().close()
        if not self._leaving_on_error:
            # In a ``with`` block left by an exception, that exception is enough
            self._check_write_error()

    def __exit__(self, exc_type, exc_value, traceback):
        self._leaving_on_error = exc_type is not None
        return super().__exit__(exc_type, exc_value, traceback)

    def __del__(self):
        # Dropped without close(): never seal (nor commit) what may be partial
        if getattr(self, 'mode', None) == WRITE and getattr(self, 'fileobj', None) is not None:
            warnings.warn(f"Unclosed AesFile writer {self.name!r}: aborted, the file is "
                "incomplete", ResourceWarning, source=self)
            self.abort()
            if self._buffer.closed:
                # The garbage collector closed the buffer first: close() would return early
                try:
                    self.fileobj.close()
                finally:
                    self.fileobj = None
                    self._finish_atomic(commit=False)
        super().__del__()


class AesCryptor(Cryptor):
    """AES-OCB, chunk by chunk.

    Suite 0: the header of the chunk is not authenticated (files written by the
    previous releases, still readable). Suite 1: the header (format version,
    cipher suite) is the associated data of the OCB: it can not be modified
    (see ``Cryptor.AAD_SUITE``).
    """

    SUITE_VERSION = 1
    AAD_SUITE = 1

    @reify
    def _imp_Crypto_Cipher_AES(cls):
        """Lazy loader for Crypto.Cipher.AES"""
        import importlib
        return importlib.import_module('Crypto.Cipher.AES')

    @reify
    def _imp_Crypto_Protocol_KDF(cls):
        """Lazy loader for Crypto.Protocol.KDF"""
        import importlib
        return importlib.import_module('Crypto.Protocol.KDF')

    def __init__(self, aes_key=None, **kwargs):
        super().__init__(**kwargs)
        self._failed = None
        if aes_key is None:
            raise ValueError(f"Invalid aes_key: {aes_key!r}")
        # Fail now, not at the first chunk : the file is already open (and
        # truncated in write mode) by then. The key itself is never echoed.
        if not isinstance(aes_key, (bytes, bytearray, memoryview)):
            raise ValueError("Invalid aes_key: must be 16, 24 or 32 bytes")  # noqa: TRY004
        # Copy: a bytearray / memoryview given by the caller is mutable. Keeping a
        # reference would silently encrypt with an all-zero key if the caller wipes
        # its buffer after opening the file (finding v2-A-1).
        self.aes_key = bytes(aes_key)
        # Checked after the copy: len() of a memoryview counts items, not bytes
        if len(self.aes_key) not in (16, 24, 32):
            raise ValueError("Invalid aes_key: must be 16, 24 or 32 bytes")

    def decrypt(self, data, size=-1):
        """Decrypt data. After a first error every later call raises: reading
        again must not skip the chunk which was refused."""
        if self._failed is not None:
            raise IntegrityError("The file can not be read further after an error: "
                f"{self._failed}")
        try:
            return super().decrypt(data, size)
        except BaseException as exc:
            self._failed = str(exc) or type(exc).__name__
            raise

    KDF_PROFILES = KdfProfiles({
        # Frozen profiles: never edit one, add a new one (see UPGRADING.md).
        # 1: first releases (AES-128, 16 MiB).
        1: {'key_len': 16, 'N': 2 ** 14, 'r': 8, 'p': 1, 'salt_len': 16},
        # 2: AES-256, OWASP minimum for scrypt (128 MiB).
        2: {'key_len': 32, 'N': 2 ** 17, 'r': 8, 'p': 1, 'salt_len': 16},
        # 3: double the memory and the time (256 MiB).
        3: {'key_len': 32, 'N': 2 ** 18, 'r': 8, 'p': 1, 'salt_len': 16},
    }, default=3)

    @classmethod
    def derive(cls, password, salt=None, key_len=None, N=None, r=None, p=None,
            num_keys=1, *, profile=None, normalize=None, allow_weak=False):
        """Derive a key from password (experimental)
        See https://pycryptodome.readthedocs.io/en/latest/src/protocol/kdf.html#scrypt

        The parameters come from the KDF profile (see ``KDF_PROFILES``). The
        default profile is the strongest one; ``profile=2`` derives again the
        key of the previous release (AES-256, N=2**17), ``profile=1`` the one
        of the first releases (AES-128, N=2**14). Explicit ``key_len``, ``N``,
        ``r``, ``p`` override the profile. key_len must be 16, 24 or 32 to be
        usable as an AES key.

        An empty password is refused. ``normalize`` (``'NFC'``...) applies a
        Unicode normalization to a ``str`` password, see ``Cryptor.derive``.
        A caller-supplied ``salt`` must be bytes-like and at least
        ``salt_len`` bytes long (an empty or too-short salt would silently
        weaken the derivation); ``None`` generates ``salt_len`` random bytes.
        Explicit ``N``, ``r`` and ``p`` cost overrides are refused below the
        weakest frozen profile (``N >= 2**14``, ``r >= 8``, ``p >= 1``, see
        ``kdf_floors()``) unless ``allow_weak=True``.

        The profile and the salt are not stored in the encrypted file: keep
        them with it. Returns ``(salt, key)``.
        """
        if isinstance(num_keys, bool) or not isinstance(num_keys, int) or num_keys < 1:
            raise ValueError(f"Invalid num_keys: {num_keys!r} (must be a positive integer)")
        cls._check_kdf_floors(allow_weak, N=N, r=r, p=p)
        params = cls.kdf_params(profile, key_len=key_len, N=N, r=r, p=p, normalize=normalize)
        # A key the constructor would refuse is useless: fail here, not when it is used
        if params['key_len'] not in (16, 24, 32):
            raise ValueError(f"Invalid key_len: {params['key_len']!r} (must be 16, 24 or 32 for AES)")
        salt = cls._derive_salt(salt, params)
        password = cls._password_bytes(password, params.get('normalize'))
        return salt, cls._imp_Crypto_Protocol_KDF.scrypt(password, salt,
            params['key_len'], N=params['N'], r=params['r'], p=params['p'],
            num_keys=num_keys)

    def auth_errors(self):
        return (ValueError,)  # pycryptodome: "MAC check failed"

    def _decrypt(self, chunk, aad=None):
        tag = chunk[0:16]
        nonce = chunk[16:31]
        ciphertext = chunk[31:]
        cipher = self._imp_Crypto_Cipher_AES.new(self.aes_key, self._imp_Crypto_Cipher_AES.MODE_OCB, nonce=nonce)
        if aad is not None:
            cipher.update(aad)
        return cipher.decrypt_and_verify(ciphertext, tag)

    def _encrypt(self, chunk, aad=None):
        cipher = self._imp_Crypto_Cipher_AES.new(self.aes_key, self._imp_Crypto_Cipher_AES.MODE_OCB)
        if aad is not None:
            cipher.update(aad)
        ciphertext, tag = cipher.encrypt_and_digest(chunk)
        # ~ assert len(cipher.nonce) == 15
        return tag + cipher.nonce + ciphertext

    # Suite 0: no associated data
    _decrypt_suite_0 = _decrypt

    def _decrypt_aad(self, chunk, aad):
        return self._decrypt(chunk, aad)

    def _encrypt_aad(self, chunk, aad):
        return self._encrypt(chunk, aad)


class _AesTextFile(_TextFile):
    """Text layer of a AesFile (plain or zstd)."""

    def __del__(self):
        # Dropped without close(): abort before TextIOWrapper closes (and seals)
        try:
            if not self.closed:
                self.buffer.abort()
        except (AttributeError, ValueError):
            pass  # half built, or detached
        super().__del__()


def _check_text_args(mode, encoding, errors, newline):
    """Refuse invalid text arguments *before* the file is opened and truncated."""
    if 't' not in mode:
        return
    io.TextIOWrapper(io.BytesIO(), encoding, errors, newline).close()


def open(filename, mode="rb", aes_key=None,
         encoding=None, errors=None, newline=None,
         chunk_size=CHUNK_SIZE, format_version=None, allow_legacy=True,
         atomic=False, verify_append=True, permissions=None, nofollow=False,
         max_chunk_size=MAX_CHUNK_SIZE):
    """Open a AES file in binary or text mode.

    The filename argument can be an actual filename (a str or bytes object), or
    an existing file object to read from or write to.

    The mode argument can be "r", "rb", "w", "wb", "x", "xb", "a" or "ab" for
    binary mode, or "rt", "wt", "xt" or "at" for text mode. The default mode is
    "rb".

    For binary mode, this function is equivalent to the AesFile constructor:
    AesFile(filename, mode, aes_key). In this case, the encoding, errors
    and newline arguments must not be provided.

    For text mode, a AesFile object is created, and wrapped in an
    io.TextIOWrapper instance with the specified encoding, error handling
    behavior, and line ending(s).

    Encryption is done by chunks to reduce memory footprint. The default
    chunk_size is 64KB.

    Files are written with the chunk format ``format_version`` (default: the
    current one). Older files are read unless ``allow_legacy=False``.

    ``atomic``, ``verify_append``, ``permissions`` and ``nofollow`` are
    described in :class:`cofferfile.EncryptFile`.

    ``max_chunk_size`` is the biggest encrypted chunk a reader accepts (default 64 MiB,
    see :class:`cofferfile.Cryptor`): lower it to bound the memory used before a
    chunk is authenticated.
    """
    if 't' in mode:
        if 'b' in mode:
            raise ValueError(f"Invalid mode: {mode!r}")
        encoding = text_encoding(encoding)
        _check_text_args(mode, encoding, errors, newline)
    else:
        for name, value in (('encoding', encoding), ('errors', errors), ('newline', newline)):
            if value is not None:
                raise ValueError(f"Argument '{name}' not supported in binary mode")

    if isinstance(filename, (str, bytes, os.PathLike)):
        fileobj = None
    elif hasattr(filename, "read") or hasattr(filename, "write"):
        filename, fileobj = None, filename
    else:
        raise TypeError("filename must be a str or bytes object, or a file")

    # Not cofferfile._open_t, which builds an EncryptFile: the protections of
    # the writer are in AesFile
    binary = AesFile(filename, mode.replace('t', ''), fileobj=fileobj,
         chunk_size=chunk_size, aes_key=aes_key,
         format_version=format_version, allow_legacy=allow_legacy,
         atomic=atomic, verify_append=verify_append,
         permissions=permissions, nofollow=nofollow,
         max_chunk_size=max_chunk_size)
    if 't' in mode:
        return _AesTextFile(binary, encoding, errors, newline)
    return binary
