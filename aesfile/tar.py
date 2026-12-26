""" TarFile interface.

"""
__author__ = 'bibi21000 aka Sébastien GALLET'
__email__ = 'bibi21000@gmail.com'

import io
import tarfile

from cofferfile import AbortOnErrorMixin, SafeExtractionMixin, _open_cls

from . import APPEND, CHUNK_SIZE, EXCLUSIVE, MAX_CHUNK_SIZE, READ, WRITE  # noqa F401
from .zstd import AesFile as ZstdAesFile


class TarFile(AbortOnErrorMixin, SafeExtractionMixin, tarfile.TarFile):
    """The container of the store. Based on TarFfile with encryption"""

    _encrypted_attr = 'aes_file'
    # Safe extract()/extractall() : no path traversal, no absolute path, no link
    # outside the destination (see cofferfile.SafeExtractionMixin).

    def __init__(self, name, mode='r', fileobj=None,
            chunk_size=CHUNK_SIZE,
            level_or_option=None, zstd_dict=None,
            aes_key=None, **kwargs
        ):
        """Init the TarZstdAesFile"""
        kwargs.pop('cryptor', None)
        format_version = kwargs.pop('format_version', None)
        allow_legacy = kwargs.pop('allow_legacy', True)
        max_chunk_size = kwargs.pop('max_chunk_size', MAX_CHUNK_SIZE)
        atomic = kwargs.pop('atomic', False)
        verify_append = kwargs.pop('verify_append', True)
        permissions = kwargs.pop('permissions', None)
        nofollow = kwargs.pop('nofollow', False)
        if mode.startswith(('w', 'x')):
            # Opening truncates the file: try the tarfile arguments on a scratch
            # buffer first, so that a bad one destroys nothing
            tarfile.TarFile(fileobj=io.BytesIO(), mode=mode.replace('b', ''), **kwargs).close()
        self.aes_file = ZstdAesFile(name, mode, fileobj=fileobj,
            aes_key=aes_key, level_or_option=level_or_option,
                zstd_dict=zstd_dict, chunk_size=chunk_size,
            format_version=format_version, allow_legacy=allow_legacy, max_chunk_size=max_chunk_size,
            atomic=atomic, verify_append=verify_append,
            permissions=permissions, nofollow=nofollow)
        try:
            super().__init__(fileobj=self.aes_file, mode=mode.replace('b', ''), **kwargs)

        except BaseException:
            self.aes_file.abort()  # never seal or commit a half built file
            self.aes_file.close()
            raise

    def close(self):
        """Close the TarZstdAesFile"""
        try:
            super().close()

        finally:
            if self.aes_file is not None:
                self.aes_file.close()

    def __repr__(self):
        s = repr(self.aes_file)
        return '<TarZstdAes ' + s[1:-1] + ' ' + hex(id(self)) + '>'

def open(filename, mode="rb", aes_key=None,
        chunk_size=CHUNK_SIZE,
        level_or_option=None, zstd_dict=None,
        **cryptor_args):
    """Open a ZstdAES TarFile in binary mode.

    The filename argument can be an actual filename (a str or bytes object), or
    an existing file object to read from or write to.

    The mode argument can be "r", "w", "x" or "a" for binary mode.

    """
    return _open_cls(filename, mode=mode,
        chunk_size=chunk_size, aes_key=aes_key,
        coffer_cls = TarFile,
        level_or_option=level_or_option, zstd_dict=zstd_dict,
        cryptor='aes', **cryptor_args)
