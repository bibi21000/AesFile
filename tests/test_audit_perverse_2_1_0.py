# -*- encoding: utf-8 -*-
"""Perverse boundary, tampering and fault-injection tests (audit v7.0, 2026-12-30).

Each test states a property and then tries *every* case of a small space: every
bit, every truncation offset, every order of chunks, every byte at which the disk
can fill up.

Open findings of AUDITS.md (B-*) are ``xfail(strict=True)``: when one is fixed the
test "unexpectedly passes", the run fails, and the marker must be removed.
"""
import errno
import gc
import glob
import hashlib
import io
import itertools
import os
import random
import struct
import sys
import tarfile
import threading
import warnings

import pytest
from cofferfile import META_SIZE, META_STRUCT, UnpatchedTarfileWarning

import aesfile
import aesfile.tar
import aesfile.zstd

KEY = bytes(range(32))


class Keep(io.BytesIO):
    """A BytesIO whose content survives close()."""

    def close(self):
        pass


def seal(*writes, chunk_size=8, **kwargs):
    """One encrypted stream, one chunk (or more) per item of ``writes``."""
    out = Keep()
    with aesfile.AesFile(fileobj=out, mode="wb", aes_key=KEY, chunk_size=chunk_size,
            **kwargs) as f:
        for data in writes:
            f.write(data)
            f.flush()
    return out.getvalue()


def unseal(blob, **kwargs):
    with aesfile.AesFile(fileobj=io.BytesIO(blob), mode="rb", aes_key=KEY, **kwargs) as f:
        return f.read()


def split(blob):
    """The chunks of a stream, headers included."""
    chunks, pos = [], 0
    while pos < len(blob):
        end = pos + META_SIZE + struct.unpack_from("<I", blob, pos)[0]
        chunks.append(blob[pos:end])
        pos = end
    return chunks


PLAIN = b"ABCDEFGHIJKLMNOPQRSTUVWX"  # exactly 3 chunks of 8 bytes


# --------------------------------------------------------------------- tampering

@pytest.mark.parametrize("allow_legacy", [True, False])
def test_every_single_bit_flip_is_refused(allow_legacy):
    blob = seal(PLAIN)
    accepted = []
    for pos in range(len(blob)):
        for bit in range(8):
            bad = bytearray(blob)
            bad[pos] ^= 1 << bit
            try:
                unseal(bytes(bad), allow_legacy=allow_legacy)
            except (ValueError, EOFError):
                continue
            accepted.append((pos, bit))
    assert not accepted


def test_every_truncation_offset_is_refused():
    blob = seal(PLAIN)
    for size in range(len(blob)):
        with pytest.raises((ValueError, EOFError)):
            unseal(blob[:size])


def test_every_sequence_of_chunks_but_the_original_is_refused():
    """All removals, duplications and reorderings, up to one chunk too many."""
    chunks = split(seal(PLAIN))
    assert len(chunks) == 4  # 3 of data, 1 end-of-stream
    identity = tuple(range(4))
    for length in range(6):
        for order in itertools.product(range(4), repeat=length):
            blob = b"".join(chunks[i] for i in order)
            if order == identity:
                assert unseal(blob) == PLAIN
                continue
            # a sealed stream followed by another whole copy is the append format
            if order == identity + identity:
                continue
            with pytest.raises((ValueError, EOFError)):
                unseal(blob)


def test_every_splice_of_two_streams_is_refused():
    one, two = split(seal(PLAIN)), split(seal(PLAIN[::-1]))
    for i in range(len(one)):
        mixed = list(one)
        mixed[i] = two[i]
        with pytest.raises((ValueError, EOFError)):
            unseal(b"".join(mixed))


@pytest.mark.parametrize("format_version", [0, 1, 2, 0xFFFFFFFF])
@pytest.mark.parametrize("suite", [0, 1, 2, 0xFFFFFFFF])
def test_every_header_downgrade_or_upgrade_is_refused(format_version, suite):
    if (format_version, suite) == (1, 1):
        pytest.skip("the genuine header")
    forged = b"".join(
        struct.pack("<3I", struct.unpack_from("<I", c)[0], format_version, suite) + c[12:]
        for c in split(seal(PLAIN)))
    with pytest.raises(ValueError):
        unseal(forged)


@pytest.mark.parametrize("size", list(range(0, 66)))
def test_every_tiny_forged_payload_is_refused(size):
    """Payloads shorter than tag, tag+nonce, and just above."""
    for filler in (b"\x00", b"\xff"):
        blob = META_STRUCT.pack(size, 1, 1, 0, 0, 0, 0, 0) + filler * size
        with pytest.raises((ValueError, EOFError)):
            unseal(blob)


def test_nonces_never_repeat_over_many_chunks():
    chunks = split(seal(bytes(8 * 3000)))
    nonces = {c[META_SIZE + 16:META_SIZE + 31] for c in chunks}
    assert len(nonces) == len(chunks) == 3001


def test_documented_limit_appended_streams_can_be_dropped_and_reordered(tmp_path):
    """B-M-1: a design limit of the format, not a defect of the reader. This test
    fails if the engine ever starts to authenticate the list of streams: the
    documentation must then be updated."""
    path = tmp_path / "log"
    sizes = [0]
    for mode, line in (("wb", b"one\n"), ("ab", b"two\n"), ("ab", b"three\n")):
        with aesfile.open(path, mode, aes_key=KEY) as f:
            f.write(line)
        sizes.append(path.stat().st_size)
    blob = path.read_bytes()
    a, b, c = (blob[x:y] for x, y in zip(sizes, sizes[1:]))
    assert unseal(a + b, allow_legacy=False) == b"one\ntwo\n"
    assert unseal(c + a + b, allow_legacy=False) == b"three\none\ntwo\n"
    assert unseal(a + b + b + c, allow_legacy=False) == b"one\ntwo\ntwo\nthree\n"


# --------------------------------------------------------------- hostile sources

class Trickle(io.RawIOBase):
    """Reads and writes one byte at a time; every other read has no data yet."""

    def __init__(self, data=b"", blocking=True):
        super().__init__()
        self.data, self.pos, self.blocking, self.turn = bytearray(data), 0, blocking, 0

    def readable(self):
        return True

    def writable(self):
        return True

    def seekable(self):
        return False

    def readinto(self, b):
        self.turn += 1
        if not self.blocking and self.turn % 2:
            return None
        piece = self.data[self.pos:self.pos + 1]
        b[:len(piece)] = piece
        self.pos += len(piece)
        return len(piece)

    def write(self, b):
        self.data += bytes(b[:1])
        return min(1, len(b))

    def close(self):
        pass


def test_output_taking_one_byte_per_write():
    raw = Trickle()
    with aesfile.open(raw, "wb", aes_key=KEY, chunk_size=8) as f:
        f.write(PLAIN)
    assert unseal(bytes(raw.data)) == PLAIN


def test_source_giving_one_byte_per_read():
    with aesfile.open(Trickle(seal(PLAIN)), "rb", aes_key=KEY) as f:
        assert f.read() == PLAIN


def test_non_blocking_source_is_never_taken_for_end_of_file():
    got = bytearray()
    with aesfile.open(Trickle(seal(PLAIN), blocking=False), "rb", aes_key=KEY) as f:
        for _ in range(10000):
            try:
                piece = f.read(5)
            except BlockingIOError:
                continue
            if piece == b"":
                break
            got += piece or b""
    assert bytes(got) == PLAIN


# ---------------------------------------------------------------- failing output

class Disk(Keep):
    """Fails with ENOSPC when the output would grow beyond ``room`` bytes."""

    def __init__(self, room, exc=None):
        super().__init__()
        self.room, self.exc = room, exc

    def write(self, data):
        if self.tell() + memoryview(data).nbytes > self.room:
            raise self.exc or OSError(errno.ENOSPC, "No space left on device")
        return super().write(data)


def test_disk_full_at_every_byte_never_gives_a_readable_partial_file():
    full = len(seal(b"ABCDEFGH", b"IJKLMNOP", b"QRSTUVWX"))
    for room in range(full):
        disk = Disk(room)
        with pytest.raises(OSError):
            with aesfile.AesFile(fileobj=disk, mode="wb", aes_key=KEY, chunk_size=8) as f:
                for data in (b"ABCDEFGH", b"IJKLMNOP", b"QRSTUVWX"):
                    f.write(data)
                    f.flush()
        with pytest.raises((ValueError, EOFError)):
            unseal(disk.getvalue())


@pytest.mark.parametrize("exc", [KeyboardInterrupt, SystemExit, MemoryError])
def test_interrupted_write_is_never_sealed(exc):
    for room in (0, 1, 31, 32, 100):
        disk = Disk(room, exc())
        with pytest.raises(exc):
            with aesfile.AesFile(fileobj=disk, mode="wb", aes_key=KEY, chunk_size=8) as f:
                f.write(PLAIN)
                f.flush()
        with pytest.raises((ValueError, EOFError)):
            unseal(disk.getvalue())


@pytest.mark.parametrize("victim", ["fsync", "replace"])
def test_atomic_write_failing_at_commit_keeps_the_old_file(tmp_path, monkeypatch, victim):
    path = tmp_path / "f"
    with aesfile.open(path, "wb", aes_key=KEY) as f:
        f.write(b"old")

    def boom(*args, **kwargs):
        raise OSError(errno.EIO, "injected")

    with monkeypatch.context() as patch:
        patch.setattr(os, victim, boom)
        with pytest.raises(OSError, match="injected"):
            with aesfile.open(path, "wb", aes_key=KEY, atomic=True) as f:
                f.write(b"new")
    assert unseal(path.read_bytes()) == b"old"
    assert os.listdir(tmp_path) == ["f"]


@pytest.mark.parametrize("module", [aesfile, aesfile.zstd])
@pytest.mark.parametrize("mode", ["wb", "wt"])
def test_exception_in_with_block_keeps_the_old_file(tmp_path, module, mode):
    path = tmp_path / "f"
    with module.open(path, "wb", aes_key=KEY) as f:
        f.write(b"old")
    before = path.read_bytes()
    kwargs = {"atomic": True}
    with pytest.raises(KeyError):
        with module.open(path, mode, aes_key=KEY, **kwargs) as f:
            f.write("x" * 500000 if "t" in mode else b"x" * 500000)
            raise KeyError("boom")
    assert path.read_bytes() == before
    assert os.listdir(tmp_path) == ["f"]


@pytest.mark.parametrize("module", [aesfile, aesfile.zstd])
def test_dropped_atomic_writer_keeps_the_old_file(tmp_path, module):
    path = tmp_path / "f"
    with module.open(path, "wb", aes_key=KEY) as f:
        f.write(b"old")
    before = path.read_bytes()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", ResourceWarning)
        f = module.open(path, "wb", aes_key=KEY, atomic=True)
        f.write(os.urandom(700000))
        del f
        gc.collect()
    assert path.read_bytes() == before
    assert os.listdir(tmp_path) == ["f"]


# ------------------------------------------------- differential and concurrency

@pytest.mark.parametrize("seed", range(40))
def test_random_reads_and_seeks_behave_like_bytesio(seed):
    rng = random.Random(seed)
    data = bytes(rng.choice(b"ab\n") for _ in range(rng.randrange(0, 600)))
    out = Keep()
    with aesfile.open(out, "wb", aes_key=KEY, chunk_size=rng.choice([1, 2, 7, 32, 599])) as f:
        pos = 0
        while pos < len(data):
            step = rng.randrange(0, 50)
            f.write(data[pos:pos + step])
            pos += step
            if not rng.randrange(5):
                f.flush()
            assert f.tell() == min(pos, len(data))
    model = io.BytesIO(data)
    with aesfile.open(io.BytesIO(out.getvalue()), "rb", aes_key=KEY) as f:
        for _ in range(80):
            op = rng.choice(["read", "read1", "readline", "seek", "peek"])
            if op == "read":
                n = rng.choice([-1, 0, 1, 7, 100, 10 ** 6])
                assert f.read(n) == model.read(n)
            elif op == "read1":
                n = rng.randrange(1, 50)
                got = f.read1(n)
                assert got == model.read(len(got)) and (got or model.tell() == len(data))
            elif op == "readline":
                assert f.readline() == model.readline()
            elif op == "peek":
                got = f.peek(1)
                assert data[model.tell():].startswith(got)
            else:
                target = rng.randrange(0, len(data) + 1)
                assert f.seek(target) == model.seek(target)
            assert f.tell() == model.tell()


def test_eight_threads_on_one_writer_lose_nothing():
    out = Keep()
    with aesfile.open(out, "wb", aes_key=KEY, chunk_size=100) as f:
        def work(value):
            for _ in range(500):
                f.write(bytes([value]) * 37)

        threads = [threading.Thread(target=work, args=(v,)) for v in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    data = unseal(out.getvalue())
    assert sorted(data) == sorted(b"".join(bytes([v]) * 37 * 500 for v in range(8)))


# ------------------------------------------------------------------ hostile tar

def _member(name, kind=tarfile.REGTYPE, link="", data=b"evil"):
    info = tarfile.TarInfo(name)
    info.type, info.linkname, info.mode = kind, link, 0o4777
    info.size = len(data) if kind == tarfile.REGTYPE else 0
    return info, io.BytesIO(data[:info.size])


HOSTILE = {
    "dotdot": [_member("../escaped")],
    "deep_dotdot": [_member("a/b/../../../escaped")],
    "symlink_then_write": [_member("l", tarfile.SYMTYPE, ".."), _member("l/escaped")],
    "symlink_absolute": [_member("l", tarfile.SYMTYPE, "/")],
    "hardlink_outside": [_member("h", tarfile.LNKTYPE, "../secret")],
    "fifo": [_member("p", tarfile.FIFOTYPE)],
    "char_device": [_member("d", tarfile.CHRTYPE)],
}


@pytest.mark.skipif(not hasattr(tarfile, "data_filter"), reason="no extraction filter")
@pytest.mark.parametrize("attack", sorted(HOSTILE))
def test_hostile_archive_cannot_leave_the_destination(tmp_path, attack):
    (tmp_path / "secret").write_bytes(b"secret")
    dest = tmp_path / "dest"
    dest.mkdir()
    archive = tmp_path / "a.tar"
    with aesfile.tar.TarFile(str(archive), "w", aes_key=KEY) as tf:
        for info, data in HOSTILE[attack]:
            data.seek(0)
            tf.addfile(info, data if info.size else None)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UnpatchedTarfileWarning)
        with pytest.raises(tarfile.TarError):
            with aesfile.tar.TarFile(str(archive), "r", aes_key=KEY) as tf:
                tf.extractall(dest)
    assert sorted(os.listdir(tmp_path)) == ["a.tar", "dest", "secret"]
    assert (tmp_path / "secret").read_bytes() == b"secret"


def test_tar_truncated_at_every_chunk_boundary_never_lists_silently():
    out = Keep()
    with aesfile.tar.TarFile(None, "w", fileobj=out, aes_key=KEY, chunk_size=512) as tf:
        for i in range(3):
            info, _ = _member(f"f{i}", data=b"")
            data = os.urandom(3000)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    chunks = split(out.getvalue())
    for count in range(len(chunks)):
        cut = io.BytesIO(b"".join(chunks[:count]))
        with pytest.raises((ValueError, EOFError, tarfile.TarError)), \
                aesfile.tar.TarFile(None, "r", fileobj=cut, aes_key=KEY) as tf:
            tf.getnames()


# -------------------------------------------------------------------- derive()

@pytest.mark.parametrize("profile, key_len, n", [(1, 16, 2 ** 14), (2, 32, 2 ** 17),
    (3, 32, 2 ** 18)])
def test_frozen_kdf_profiles_against_an_independent_scrypt(profile, key_len, n):
    """A changed profile would silently make every derived key wrong."""
    salt = bytes(range(16))
    expected = hashlib.scrypt(b"correct horse", salt=salt, n=n, r=8, p=1,
        dklen=key_len, maxmem=2 ** 30)
    assert aesfile.AesCryptor.derive("correct horse", salt, profile=profile) == (salt, expected)


@pytest.mark.parametrize("kwargs", [
    {"N": 2 ** 14 - 1}, {"N": 2 ** 13}, {"r": 7}, {"p": 0}, {"key_len": 17},
    {"key_len": 0}, {"num_keys": 0}, {"num_keys": True}, {"salt": b"x" * 15},
    {"profile": True}, {"profile": 4}, {"allow_weak": "false"},
])
def test_derive_refuses_the_value_just_outside(kwargs):
    with pytest.raises((ValueError, TypeError)):
        aesfile.AesCryptor.derive("password", **kwargs)


@pytest.mark.parametrize("value", ["false", "", 0, 1, None])
@pytest.mark.parametrize("module", [aesfile, aesfile.zstd])
def test_allow_legacy_accepts_only_a_bool(module, value):
    with pytest.raises(TypeError):
        module.open(io.BytesIO(seal(PLAIN)), "rb", aes_key=KEY, allow_legacy=value)


# -------------------------------------------- findings of audit v7, open and fixed

@pytest.mark.xfail(strict=True, raises=ValueError, reason="B-L-1: a reader keeps "
    "a reference to the caller's mutable key")
def test_open_b_l_1_reader_survives_the_wiping_of_the_key():
    key = bytearray(KEY)
    size = 4 * max(io.DEFAULT_BUFFER_SIZE, 64 * 1024)  # 3.14 has a bigger buffer
    blob = seal(os.urandom(2 * size), chunk_size=1000)
    with aesfile.open(io.BytesIO(blob), "rb", aes_key=key) as f:
        first = f.read(size)
        key[:] = bytes(32)
        f.seek(0)  # beyond the read buffer: a new decryptor is built
        assert f.read(size) == first


def test_fixed_b_l_2_flush_after_a_failed_write_raises():
    f = aesfile.AesFile(fileobj=Disk(10), mode="wb", aes_key=KEY, chunk_size=16,
        write_buffer_size=16)
    with pytest.raises(OSError):
        f.write(b"x" * 100)
    try:
        with pytest.raises(OSError):
            f.flush()
    finally:
        with pytest.raises(OSError):
            f.close()


@pytest.mark.parametrize("layer", ["text", "zstd"])
def test_fixed_b_l_3_the_caller_receives_the_original_errno(layer):
    disk = Disk(10)
    with pytest.raises(OSError) as info:
        if layer == "text":
            with aesfile.open(disk, "wt", aes_key=KEY, encoding="ascii") as f:
                f.write("x" * 10 ** 6)
        else:
            with aesfile.zstd.AesFile(None, "wb", fileobj=disk, aes_key=KEY) as f:
                f.write(os.urandom(10 ** 6))
    assert info.value.errno == errno.ENOSPC


@pytest.mark.xfail(strict=True, reason="B-L-4: a huge write_buffer_size fails after "
    "the file was truncated")
@pytest.mark.parametrize("size", [2 ** 62, sys.maxsize + 1])
def test_open_b_l_4_huge_write_buffer_size_destroys_nothing(tmp_path, size):
    path = tmp_path / "f"
    path.write_bytes(b"precious")
    with pytest.raises((ValueError, OverflowError, MemoryError)):
        aesfile.AesFile(path, "wb", aes_key=KEY, write_buffer_size=size)
    assert path.read_bytes() == b"precious"


@pytest.mark.xfail(strict=True, reason="B-L-5: tar 'a' mode never works and leaves "
    "an empty file behind")
def test_open_b_l_5_tar_append_to_a_missing_file(tmp_path):
    path = tmp_path / "new.tar"
    try:
        aesfile.tar.TarFile(str(path), "a", aes_key=KEY).close()
    except (OSError, ValueError):
        assert not path.exists()


@pytest.mark.xfail(strict=True, reason="B-L-6: an exception in the with block of a "
    "TarFile leaves the file open")
def test_open_b_l_6_tar_with_block_closes_the_file_on_error(tmp_path):
    with pytest.raises(KeyError):
        with aesfile.tar.TarFile(str(tmp_path / "a.tar"), "w", aes_key=KEY,
                atomic=True) as tf:
            raise KeyError("boom")
    assert tf.aes_file.closed
    assert not glob.glob(str(tmp_path / ".coffer-*"))


def test_fixed_b_l_7_dropped_writer_with_warnings_as_errors(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "unraisablehook", lambda unraisable: None)
    with warnings.catch_warnings():
        warnings.simplefilter("error", ResourceWarning)
        f = aesfile.open(tmp_path / "f", "wb", aes_key=KEY, atomic=True)
        f.write(b"partial")
        del f
        gc.collect()
    assert os.listdir(tmp_path) == []


@pytest.mark.xfail(strict=True, reason="B-I-1: repr() of a closed file is garbled")
def test_open_b_i_1_repr_after_close():
    f = aesfile.AesFile(fileobj=Keep(), mode="wb", aes_key=KEY)
    f.close()
    assert not repr(f).startswith("<AesFile on ")


@pytest.mark.parametrize("wrap", [bytearray, lambda key: memoryview(bytearray(key))],
    ids=["bytearray", "memoryview"])
def test_writer_ignores_the_wiping_of_the_key_at_once(wrap):
    """Wiped between open() and the first chunk: never encrypt under zeros."""
    key = wrap(KEY)
    out = Keep()
    with aesfile.AesFile(fileobj=out, mode="wb", aes_key=key) as f:
        key[:] = bytes(32)
        f.write(PLAIN)
    assert unseal(out.getvalue()) == PLAIN


def test_after_an_explicit_abort_a_failed_writer_is_silent_and_never_sealed():
    """The contract of the engine: abort() means the caller gave up."""
    disk = Disk(100)
    f = aesfile.AesFile(fileobj=disk, mode="wb", aes_key=KEY, chunk_size=16,
        write_buffer_size=16)
    with pytest.raises(OSError):
        f.write(b"x" * 1000)
    f.abort()
    f.write(b"dropped")
    f.flush()
    f.close()
    with pytest.raises((ValueError, EOFError)):
        unseal(disk.getvalue())
