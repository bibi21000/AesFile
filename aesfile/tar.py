"""Tar archives in a zstd compressed AES file.

The layer is :class:`cofferfile.tar.TarCofferFile`: safe extraction, and ``'a'`` mode
which rewrites the archive.
"""
from cofferfile.tar import TarCofferFile, open_tar

from . import APPEND, CHUNK_SIZE, EXCLUSIVE, MAX_CHUNK_SIZE, READ, WRITE  # noqa F401
from .zstd import AesFile as ZstdAesFile


class TarFile(TarCofferFile):
    zstd_class = ZstdAesFile
    _encrypted_attr = 'aes_file'

    def __init__(self, name=None, mode='r', fileobj=None, aes_key=None, **kwargs):
        super().__init__(name, mode, fileobj=fileobj, aes_key=aes_key, **kwargs)

    def __repr__(self):
        s = repr(self.aes_file)
        return '<TarZstdAes ' + s[1:-1] + ' ' + hex(id(self)) + '>'


def open(filename, mode="rb", aes_key=None, **kwargs):
    """Open a zstd AES tar archive (modes ``r``, ``w``, ``x``, ``a``)."""
    return open_tar(TarFile, filename, mode=mode, aes_key=aes_key, **kwargs)
