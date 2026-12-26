""" Fast and furious AesFile interface.
It uses the multithreaded ZSTD compressor.

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import io

import pyzstd
from cofferfile import AbortOnErrorMixin, _open_cls, text_encoding
from cofferfile.zstd import clean_level_or_option
from pyzstd import CParameter, DParameter  # noqa F401

from . import (  # noqa F401
    APPEND,
    CHUNK_SIZE,
    EXCLUSIVE,
    MAX_CHUNK_SIZE,
    READ,
    WRITE,
    _AesTextFile,
    _check_text_args,
)
from . import AesFile as _AesFile


class AesFile(AbortOnErrorMixin, pyzstd.ZstdFile):

    _encrypted_attr = 'aes_file'

    def __init__(self, name, mode='r', fileobj=None,
            chunk_size=CHUNK_SIZE, level_or_option=None, zstd_dict=None,
            aes_key=None, **kwargs):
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

        level_or_option is a dict for ztsd compressions.
        2 parameters are importants for performances and cpu usage when writing:

          - compressionLevel
          - nbWorkers

        Look at `pyzstd documentation <https://pyzstd.readthedocs.io/en/stable/#advanced-parameters>`_
        """

        kwargs.pop('cryptor', None)
        format_version = kwargs.pop('format_version', None)
        allow_legacy = kwargs.pop('allow_legacy', True)
        max_chunk_size = kwargs.pop('max_chunk_size', MAX_CHUNK_SIZE)
        atomic = kwargs.pop('atomic', False)
        verify_append = kwargs.pop('verify_append', True)
        permissions = kwargs.pop('permissions', None)
        nofollow = kwargs.pop('nofollow', False)
        if not mode.startswith('r'):
            # Opening truncates the file: try the zstd arguments on a scratch
            # buffer first, so that a bad one destroys nothing
            pyzstd.ZstdFile(io.BytesIO(), mode=mode, zstd_dict=zstd_dict,
                level_or_option=clean_level_or_option(level_or_option, mode),
                **kwargs).close()
        self.aes_file = _AesFile(name, mode, fileobj=fileobj,
            aes_key=aes_key, chunk_size=chunk_size,
            format_version=format_version, allow_legacy=allow_legacy, max_chunk_size=max_chunk_size,
            atomic=atomic, verify_append=verify_append,
            permissions=permissions, nofollow=nofollow)
        try:
            super().__init__(self.aes_file, zstd_dict=zstd_dict,
                level_or_option=clean_level_or_option(level_or_option, mode), mode=mode, **kwargs)
        except BaseException:
            self.aes_file.abort()  # never seal or commit a half built file
            self.aes_file.close()
            raise

    def __repr__(self):
        s = repr(self.aes_file)
        return '<ZstdAesFile ' + s[1:-1] + ' ' + hex(id(self)) + '>'


    def __del__(self):
        # Dropped without close(): abort before the zstd layer flushes and seals
        aes_file = getattr(self, 'aes_file', None)
        if aes_file is not None and not aes_file.closed:
            aes_file.abort()
        super().__del__()

    def close(self):
        try:
            super().close()
        finally:
            if self.aes_file is not None:
                self.aes_file.close()


def open(filename, mode="rb", aes_key=None,
        encoding=None, errors=None, newline=None,
        chunk_size=CHUNK_SIZE,
        level_or_option=None, zstd_dict=None,
        **cryptor_args):
    """Open a ZstdAes file in binary or text mode.

    The filename argument can be an actual filename (a str or bytes object), or
    an existing file object to read from or write to.

    The mode argument can be "r", "rb", "w", "wb", "x", "xb", "a" or "ab" for
    binary mode.

    """
    text = 't' in mode and 'b' not in mode
    if text:
        encoding = text_encoding(encoding)
        _check_text_args(mode, encoding, errors, newline)
    binary = _open_cls(filename, mode=mode.replace('t', '') if text else mode,
         encoding=None if text else encoding, errors=None if text else errors,
         newline=None if text else newline, chunk_size=chunk_size,
        coffer_cls = AesFile,
        level_or_option=level_or_option, zstd_dict=zstd_dict,
        cryptor='aes', aes_key=aes_key, **cryptor_args)
    return _AesTextFile(binary, encoding, errors, newline) if text else binary
