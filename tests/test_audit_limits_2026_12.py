"""Boundary tests of the audit of 2026-12-26 (see AUDITS.md, report v6.0).

The tests marked with a finding ID (``# A-...``) are the regression tests of its fix.
"""
import bz2
import errno
import gc
import io
import os
import pathlib
import re
import struct
import tarfile
import warnings

import pytest
from cofferfile import (
    AuthenticationError,
    IntegrityError,
    LegacyFormatError,
    TruncatedError,
)
from cofferfile.formats import StreamState, get_chunk_format

import aesfile

KEY = bytes(range(32))
# tag (16) + nonce (15) + header of the chunk format 1 (26)
OVERHEAD = 57
META = 32


class _Sink(io.BytesIO):
    """A BytesIO which stays readable after AesFile closed it."""

    def close(self):
        pass


def _encrypt(data, **kwargs):
    sink = _Sink()
    with aesfile.AesFile(fileobj=sink, mode="wb", aes_key=KEY, **kwargs) as f:
        f.write(data)
    return sink.getvalue()


def _decrypt(blob, **kwargs):
    with aesfile.AesFile(fileobj=io.BytesIO(blob), mode="rb", aes_key=KEY, **kwargs) as f:
        return f.read()


def _chunks(blob):
    pos, out = 0, []
    while pos < len(blob):
        size = struct.unpack_from("<I", blob, pos)[0]
        out.append(blob[pos:pos + META + size])
        pos += META + size
    return out


# --------------------------------------------------------------------- limits

@pytest.mark.parametrize("size", [0, 1, 99, 100, 101, 199, 200, 201, 500, 501])
def test_sizes_around_the_chunk_and_write_buffer(size):
    data = os.urandom(size)
    blob = _encrypt(data, chunk_size=100)
    assert _decrypt(blob) == data
    # every chunk, the end marker included, costs the header plus OVERHEAD
    assert len(blob) == size + len(_chunks(blob)) * (META + OVERHEAD)


def test_max_chunk_size_is_inclusive():
    blob = _encrypt(b"x" * 100, chunk_size=100)
    assert _decrypt(blob, max_chunk_size=100 + OVERHEAD) == b"x" * 100
    with pytest.raises(ValueError, match="too large"):
        _decrypt(blob, max_chunk_size=100 + OVERHEAD - 1)


def test_every_truncation_offset_is_refused():
    blob = _encrypt(b"0123456789" * 5, chunk_size=16)
    for end in range(len(blob)):
        with pytest.raises(TruncatedError):
            _decrypt(blob[:end])


def test_every_single_bit_flip_is_refused():
    blob = _encrypt(b"0123456789" * 3, chunk_size=16)
    for bit in range(len(blob) * 8):
        bad = bytearray(blob)
        bad[bit // 8] ^= 1 << (bit % 8)
        with pytest.raises((ValueError, EOFError)):
            _decrypt(bytes(bad))


@pytest.mark.parametrize("length", [0, 1, 15, 17, 23, 25, 31, 33, 64])
def test_bad_key_length_never_truncates_the_target(tmp_path, length):
    path = tmp_path / "f.aes"
    path.write_bytes(_encrypt(b"keep"))
    with pytest.raises(ValueError):
        aesfile.open(str(path), "wb", aes_key=bytes(length))
    assert _decrypt(path.read_bytes()) == b"keep"


def _legacy_suite0(parts):
    """A file as 1.0.x wrote it: chunk format 1, cipher suite 0 (header not authenticated)."""
    cryptor = aesfile.AesCryptor(aes_key=KEY)
    fmt, state, out = get_chunk_format(1), StreamState(), []
    for index, part in enumerate(parts):
        enc = cryptor._encrypt(fmt.seal(state, part, final=index == len(parts) - 1))
        out.append(struct.pack("<8I", len(enc), 1, 0, 0, 0, 0, 0, 0) + enc)
    return b"".join(out)


def test_strict_mode_refuses_a_downgraded_1_0_file():
    """A-M-2: allow_legacy=False is the only protection of the files written by 1.0.x."""
    blob = _legacy_suite0([b"A" * 10, b"B" * 10, b""])
    assert _decrypt(blob) == b"A" * 10 + b"B" * 10
    first = bytearray(_chunks(blob)[0])
    first[4:8] = bytes(4)  # format 1 -> 0, without the key
    assert _decrypt(bytes(first)).endswith(b"A" * 10)  # accepted by default, cut
    with pytest.raises(LegacyFormatError):
        _decrypt(bytes(first), allow_legacy=False)


def test_header_of_a_current_file_can_not_be_downgraded():
    chunk = bytearray(_chunks(_encrypt(b"data"))[0])
    chunk[4:12] = bytes(8)  # format 0, suite 0
    with pytest.raises(AuthenticationError):
        _decrypt(bytes(chunk))


# ------------------------------------------------------------ fixed findings

def _existing(tmp_path):
    path = tmp_path / "f.aes"
    path.write_bytes(_encrypt(b"precious" * 100))
    return path


# A-H-1
@pytest.mark.parametrize("atomic", [False, True])
@pytest.mark.parametrize("bad", ["9", 1 << 40, {"nbWorkers": 2}])
def test_zstd_invalid_option_keeps_the_existing_file(tmp_path, atomic, bad):
    zstd = pytest.importorskip("aesfile.zstd")
    path = _existing(tmp_path)
    before = path.read_bytes()
    with pytest.raises((OverflowError, TypeError, ValueError)):
        zstd.open(str(path), "wb", aes_key=KEY, level_or_option=bad, atomic=atomic)
    assert path.read_bytes() == before


# A-H-1
@pytest.mark.parametrize("atomic", [False, True])
def test_tar_invalid_argument_keeps_the_existing_file(tmp_path, atomic):
    tar = pytest.importorskip("aesfile.tar")
    path = _existing(tmp_path)
    before = path.read_bytes()
    with pytest.raises(TypeError):
        tar.TarFile(str(path), "w", aes_key=KEY, no_such_argument=1, atomic=atomic)
    assert path.read_bytes() == before


# A-M-1
def test_dropped_atomic_writer_keeps_the_existing_file(tmp_path):
    path = _existing(tmp_path)
    before = path.read_bytes()

    def fail():
        f = aesfile.AesFile(str(path), "wb", aes_key=KEY, atomic=True)
        f.write(b"partial")
        raise RuntimeError

    with pytest.raises(RuntimeError):
        fail()
    gc.collect()
    assert path.read_bytes() == before


class _FailsOnce(_Sink):
    calls = 0

    def write(self, data):
        if data:
            self.calls += 1
            if self.calls == 2:
                raise OSError(errno.ENOSPC, "disk full")
        return super().write(data)


def test_open_returns_a_protected_writer(tmp_path):
    with aesfile.open(str(tmp_path / "f"), "wb", aes_key=KEY) as f:
        assert isinstance(f, aesfile.AesFile)


# A-M-3
def test_a_transient_write_error_is_not_lost(tmp_path):
    sink = _FailsOnce()
    f = aesfile.AesFile(fileobj=sink, mode="wb", aes_key=KEY,
                        chunk_size=100, write_buffer_size=200)
    failed = False
    for _ in range(4):
        try:
            f.write(bytes(200))
            f.flush()
        except OSError:
            failed = True
    assert failed
    try:
        f.close()
    except (OSError, ValueError):
        return  # refusing to seal is a correct fix
    _decrypt(sink.getvalue())  # if close() succeeds, the file must be readable


# A-L-1
def test_reader_stays_failed_after_a_modified_legacy_chunk():
    size = 65536 - META - 31  # one encrypted chunk fills one read of 64 KiB
    data = b"".join(bytes([65 + i]) * size for i in range(4))
    blob = bytearray(_encrypt(data, chunk_size=size, format_version=0))
    blob[65536 + 100] ^= 1
    f = aesfile.AesFile(fileobj=io.BytesIO(bytes(blob)), mode="rb", aes_key=KEY)
    assert f.read(size) == b"A" * size
    with pytest.raises(AuthenticationError):
        f.read(size)
    with pytest.raises((IntegrityError, OSError)):
        f.read(size)


# A-L-2
def test_key_length_is_checked_in_bytes(tmp_path):
    path = _existing(tmp_path)
    before = path.read_bytes()
    key = memoryview(bytes(64)).cast("I")  # 16 items, 64 bytes
    with pytest.raises(ValueError):
        aesfile.open(str(path), "wb", aes_key=key)
    assert path.read_bytes() == before


# A-H-1, text layer
@pytest.mark.parametrize("module", ["aesfile", "aesfile.zstd"])
@pytest.mark.parametrize("bad", [{"encoding": "no-such-codec"}, {"newline": "x"}, {"errors": 1}])
def test_invalid_text_argument_keeps_the_existing_file(tmp_path, module, bad):
    mod = pytest.importorskip(module)
    path = _existing(tmp_path)
    before = path.read_bytes()
    with pytest.raises((LookupError, TypeError, ValueError)):
        mod.open(str(path), "wt", aes_key=KEY, **bad)
    gc.collect()
    assert path.read_bytes() == before


# A-M-1, every layer
@pytest.mark.parametrize("atomic", [False, True])
@pytest.mark.parametrize("module, mode, data", [
    ("aesfile", "wb", b"partial"), ("aesfile", "wt", "partial"),
    ("aesfile.zstd", "wb", b"partial"), ("aesfile.zstd", "wt", "partial")])
def test_dropped_writer_is_never_sealed(tmp_path, atomic, module, mode, data):
    mod = pytest.importorskip(module)
    path = _existing(tmp_path)
    before = path.read_bytes()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", ResourceWarning)
        f = mod.open(str(path), mode, aes_key=KEY, atomic=atomic)
        f.write(data)
        del f
        gc.collect()
    if atomic:
        assert path.read_bytes() == before
        assert [p.name for p in tmp_path.iterdir()] == [path.name]  # no temporary left
    else:
        with pytest.raises(TruncatedError):
            _decrypt(path.read_bytes())


# A-M-3
@pytest.mark.parametrize("opener", [aesfile.open, aesfile.AesFile])
@pytest.mark.parametrize("use_with", [False, True])
def test_a_failed_writer_raises_and_does_not_commit(tmp_path, monkeypatch, use_with, opener):
    path = _existing(tmp_path)
    before = path.read_bytes()

    def full(*args):
        if args[1]:
            raise OSError(errno.ENOSPC, "disk full")

    f = opener(str(path), "wb", aes_key=KEY, atomic=True, chunk_size=100)
    monkeypatch.setattr("cofferfile._write_all", full)
    if use_with:
        # the first error is the one which leaves the block, not one of close()
        with pytest.raises(OSError, match="disk full"), f:
            f.write(bytes(5000))
    else:
        with pytest.raises(OSError, match="disk full"):
            f.write(bytes(5000))
        with pytest.raises(OSError, match="previous write failed"):
            f.write(b"more")
        with pytest.raises(OSError, match="previous write failed"):
            f.close()
    assert f.closed
    f.close()  # a second close() is silent
    assert path.read_bytes() == before


@pytest.mark.parametrize("bad", [0, -1, True, 1.5])
def test_derive_refuses_an_invalid_num_keys(bad):
    with pytest.raises(ValueError, match="num_keys"):
        aesfile.AesCryptor.derive("password", profile=1, num_keys=bad)


@pytest.mark.parametrize("mode", ["wb", "w"])
def test_readme_tar_bz2_example(tmp_path, mode):
    """A-L-3: the example of the README must round-trip with 'wb' and 'w'."""
    readme = (pathlib.Path(__file__).parent.parent / "README.md").read_text("utf-8")
    block = next(b for b in re.findall(r"```\n(.*?)```", readme, re.DOTALL) if "class TarBz2AesFile" in b)
    namespace = {"tarfile": tarfile, "bz2": bz2, "aesfile": aesfile}
    exec(block[:block.index("    with TarBz2AesFile")], namespace)  # noqa: S102
    source = tmp_path / "source"
    source.write_bytes(b"content")
    archive = str(tmp_path / "a.aes")
    with namespace["TarBz2AesFile"](archive, mode=mode, aes_key=KEY) as tar:
        tar.add(str(source), "member")
    with namespace["TarBz2AesFile"](archive, mode=mode.replace("w", "r"), aes_key=KEY) as tar:
        assert tar.extractfile("member").read() == b"content"
