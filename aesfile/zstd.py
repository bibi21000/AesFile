"""Zstd compressed AES files (multithreaded zstd compressor).

The layer is :class:`cofferfile.zstd.ZstdCofferFile`.
"""
from pyzstd import CParameter, DParameter  # noqa F401

from cofferfile.zstd import ZstdCofferFile, open_zstd

from . import APPEND, CHUNK_SIZE, EXCLUSIVE, MAX_CHUNK_SIZE, READ, WRITE  # noqa F401
from . import AesFile as _AesFile


class AesFile(ZstdCofferFile):
    coffer_class = _AesFile
    _encrypted_attr = 'aes_file'

    def __init__(self, name=None, mode='r', fileobj=None, aes_key=None, **kwargs):
        """``kwargs``: those of :class:`aesfile.AesFile`, ``level_or_option``,
        ``zstd_dict`` and the other arguments of ``pyzstd.ZstdFile``."""
        super().__init__(name, mode, fileobj=fileobj, aes_key=aes_key, **kwargs)

    def __repr__(self):
        s = repr(self.aes_file)
        return '<ZstdAesFile ' + s[1:-1] + ' ' + hex(id(self)) + '>'


def open(filename, mode="rb", aes_key=None, encoding=None, errors=None, newline=None, **kwargs):
    """Open a zstd AES file in binary or text mode."""
    return open_zstd(AesFile, filename, mode=mode, encoding=encoding, errors=errors,
        newline=newline, aes_key=aes_key, **kwargs)
