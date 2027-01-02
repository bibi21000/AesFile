"""Tests of the changes made by cofferfile 2.0.2, with the real AES-OCB cipher.

The suite of cofferfile tests these changes with an identity cipher: here they are checked
through :class:`aesfile.AesFile`, :mod:`aesfile.zstd`, :mod:`aesfile.tar` and
:class:`aesfile.AesCryptor`, which is what a user of this package actually runs.

Covered (see CHANGELOG.md of cofferfile 2.0.2):

* the reserved header words (3 to 7) are refused when they are not 0 (v6-C-10);
* ``fileobj.write()`` accepting fewer bytes than given no longer loses data (v6-C-5);
* ``atomic=True``: umask, special files, temporary file (v6-C-6, v6-C-7);
* ``tell()`` on a non-seekable source (v6-C-8);
* an integer ``level_or_option`` for the zstd and tar layers (v6-C-9);
* a boolean is not a KDF profile (v6-C-13);
* ``permissions`` is validated (v5-4);
* the reader delivers the pending plaintext before reading more ciphertext, and keeps it in a
  ``bytearray`` (v5-2); ``seek()`` skips by blocks of ``SEEK_BLOCK_SIZE``;
* the files written stay readable by 2.0.0 / 2.0.1: nothing changed in the format.
"""
import io
import os
import random
import stat
import struct
import threading

import aesfile
import cofferfile
import pytest
from aesfile import AesCryptor, AesFile
from cofferfile import (
    META_SIZE,
    META_STRUCT,
    AuthenticationError,
    Cryptor,
    DecryptReader,
)
from cofferfile.errors import UnsupportedVersionError

KEY = os.urandom(32)
POSIX = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")


class Keep(io.BytesIO):
    """A BytesIO which survives close(), to read back what an AesFile wrote."""

    def close(self):
        pass


def encrypt(data, chunk_size=64, key=KEY, **kwargs):
    out = Keep()
    with AesFile(fileobj=out, mode="wb", aes_key=key, chunk_size=chunk_size, **kwargs) as f:
        f.write(data)
    return out.getvalue()


def decrypt(blob, key=KEY, **kwargs):
    with AesFile(fileobj=io.BytesIO(blob), mode="rb", aes_key=key, **kwargs) as f:
        return f.read()


def chunks(blob):
    """Yield ``(offset, size)`` of the header and of the payload of each chunk."""
    pos = 0
    while pos < len(blob):
        size = struct.unpack_from("<I", blob, pos)[0]
        yield pos, size
        pos += META_SIZE + size


# ------------------------------------------------------------ reserved words of the header (v6-C-10)

def test_written_chunks_have_zero_reserved_words_and_are_unchanged():
    """No release wrote anything but 0 in words 3 to 7: files of 2.0.0 and 2.0.1 stay readable
    and the ones written now stay readable by them."""
    payload = os.urandom(1000)
    blob = encrypt(payload, chunk_size=100)
    seen = 0
    for pos, size in chunks(blob):
        words = META_STRUCT.unpack_from(blob, pos)
        assert words[0] == size and words[3:] == (0, 0, 0, 0, 0)
        assert words[2] == AesCryptor.SUITE_VERSION
        seen += 1
    assert seen > 2
    assert decrypt(blob) == payload


@pytest.mark.parametrize("word", [3, 4, 5, 6, 7])
def test_a_non_zero_reserved_word_is_refused_not_reported_as_bad_authentication(word):
    """The reserved words are not part of the associated data of the OCB: before 2.0.2 changing
    one went through unnoticed. It is now an UnsupportedVersionError (a newer release, or a
    corruption), and not an AuthenticationError which would suggest a wrong key."""
    blob = bytearray(encrypt(b"hello world", chunk_size=4))
    blob[4 * word] = 1
    with pytest.raises(UnsupportedVersionError, match="reserved"):
        decrypt(bytes(blob))


@pytest.mark.parametrize("which", ["first", "last", "end-of-stream"])
def test_a_reserved_word_set_in_any_chunk_is_refused(which):
    blob = bytearray(encrypt(os.urandom(300), chunk_size=64))
    headers = [pos for pos, _ in chunks(bytes(blob))]
    pos = {"first": headers[0], "last": headers[-2], "end-of-stream": headers[-1]}[which]
    blob[pos + 4 * 6] = 0x80
    with pytest.raises(UnsupportedVersionError):
        decrypt(bytes(blob))


def test_the_reserved_words_are_checked_with_small_reads_too():
    """The check is done by the decryptor, whatever the size of the reads."""
    blob = bytearray(encrypt(os.urandom(500), chunk_size=64))
    blob[4 * 4] = 1
    f = AesFile(fileobj=io.BytesIO(bytes(blob)), mode="rb", aes_key=KEY)
    with pytest.raises(UnsupportedVersionError):
        while f.read(7):
            pass


def test_a_wrong_key_is_still_an_authentication_error():
    blob = encrypt(b"hello world")
    with pytest.raises(AuthenticationError):
        decrypt(blob, key=os.urandom(32))


def test_cryptor_decrypt_refuses_reserved_words():
    cryptor = AesCryptor(aes_key=KEY)
    blob = bytearray(cryptor.crypt(b"abc") + cryptor.finish())
    ok = AesCryptor(aes_key=KEY)
    assert ok.decrypt(bytes(blob)) == b"abc"
    for word in range(3, 8):
        bad = bytearray(blob)
        bad[4 * word] = 1
        with pytest.raises(UnsupportedVersionError, match="reserved"):
            AesCryptor(aes_key=KEY).decrypt(bytes(bad))


def test_append_refuses_a_file_whose_headers_have_reserved_words_set(tmp_path):
    path = tmp_path / "a.aes"
    with AesFile(str(path), "wb", aes_key=KEY, chunk_size=4) as f:
        f.write(b"hello world")
    raw = bytearray(path.read_bytes())
    raw[4 * 5] = 1
    path.write_bytes(bytes(raw))
    with pytest.raises(UnsupportedVersionError):
        AesFile(str(path), "ab", aes_key=KEY, chunk_size=4)
    assert path.read_bytes() == bytes(raw)               # nothing was appended


def test_append_then_read_is_unaffected(tmp_path):
    path = tmp_path / "a.aes"
    with AesFile(str(path), "wb", aes_key=KEY, chunk_size=10) as f:
        f.write(b"hello ")
    with AesFile(str(path), "ab", aes_key=KEY, chunk_size=10) as f:
        f.write(b"world")
    with AesFile(str(path), "rb", aes_key=KEY) as f:
        assert f.read() == b"hello world"
    for pos, _ in chunks(path.read_bytes()):
        assert META_STRUCT.unpack_from(path.read_bytes(), pos)[3:] == (0,) * 5


def test_reserved_words_are_refused_through_the_zstd_and_tar_layers(tmp_path):
    from aesfile import tar as aestar
    from aesfile import zstd as aeszstd

    zpath = tmp_path / "a.zst.aes"
    with aeszstd.open(str(zpath), "wb", aes_key=KEY) as f:
        f.write(b"x" * 1000)
    raw = bytearray(zpath.read_bytes())
    raw[4 * 3] = 1
    zpath.write_bytes(bytes(raw))
    with pytest.raises(UnsupportedVersionError):
        with aeszstd.open(str(zpath), "rb", aes_key=KEY) as f:
            f.read()

    tpath = tmp_path / "a.tar.aes"
    src = tmp_path / "hello.txt"
    src.write_bytes(b"hello")
    with aestar.open(str(tpath), "wb", aes_key=KEY) as t:
        t.add(str(src), arcname="hello.txt")
    raw = bytearray(tpath.read_bytes())
    raw[4 * 7] = 1
    tpath.write_bytes(bytes(raw))
    with pytest.raises(UnsupportedVersionError):
        with aestar.open(str(tpath), "rb", aes_key=KEY) as t:
            t.getnames()


# ------------------------------------------------------------------ short writes (v6-C-5)

class Sink(io.RawIOBase):
    """A raw sink taking at most ``step`` bytes per call; ``step=None`` returns None."""

    def __init__(self, step):
        self.step, self.data = step, bytearray()

    def writable(self):
        return True

    def write(self, b):
        if self.step is None:
            self.data += bytes(b)
            return None
        n = min(self.step, len(b))
        self.data += bytes(b[:n])
        return n

    def close(self):
        pass


@pytest.mark.parametrize("step", [1, 3, 31, 32, 33, 70, 10_000])
def test_every_byte_reaches_a_sink_which_takes_a_few_at_a_time(step):
    """Data, flush() and the end-of-stream chunk all go through short writes."""
    sink = Sink(step)
    payload = os.urandom(700)
    f = AesFile(fileobj=sink, mode="wb", aes_key=KEY, chunk_size=100)
    f.write(payload[:300])
    f.flush()
    f.write(payload[300:])
    f.close()
    blob = bytes(sink.data)
    assert decrypt(blob) == payload
    # same framing as a write which is never short: only the nonces and the tags differ
    assert [s for _, s in chunks(blob)] == [s for _, s in chunks(encrypt(payload, 100))]


def test_a_write_returning_none_is_taken_as_complete():
    sink = Sink(None)
    with AesFile(fileobj=sink, mode="wb", aes_key=KEY) as f:
        f.write(b"hello")
    assert decrypt(bytes(sink.data)) == b"hello"


@pytest.mark.parametrize("returned", [0, -1])
def test_a_sink_which_takes_nothing_raises_instead_of_looping(returned):
    class Stuck(io.RawIOBase):
        def writable(self):
            return True

        def write(self, b):
            return returned

        def close(self):
            pass

    with pytest.raises(OSError, match="accepted no data"):
        with AesFile(fileobj=Stuck(), mode="wb", aes_key=KEY) as f:
            f.write(b"data")                              # buffered: the error comes with close()


def test_short_writes_through_the_zstd_layer():
    from aesfile import zstd as aeszstd
    sink = Sink(5)
    payload = os.urandom(300) + b"a" * 5000
    with aeszstd.AesFile(None, "wb", fileobj=sink, aes_key=KEY, chunk_size=128) as f:
        f.write(payload)
    with aeszstd.AesFile(None, "rb", fileobj=io.BytesIO(bytes(sink.data)), aes_key=KEY) as f:
        assert f.read() == payload


# ---------------------------------------------------------- atomic and permissions (v6-C-6, v6-C-7)

@POSIX
@pytest.mark.parametrize("umask", [0o000, 0o022, 0o077])
@pytest.mark.parametrize("permissions", [None, 0o644, 0o666, 0o600, 0o000])
def test_atomic_and_plain_files_get_the_same_mode(tmp_path, umask, permissions):
    old = os.umask(umask)
    try:
        plain, atomic = tmp_path / "p.aes", tmp_path / "a.aes"
        for path, kw in ((plain, {}), (atomic, {"atomic": True})):
            with AesFile(str(path), "wb", aes_key=KEY, permissions=permissions, **kw) as f:
                f.write(b"x")
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.stat(atomic).st_mode) == stat.S_IMODE(os.stat(plain).st_mode)
    assert not [p for p in os.listdir(tmp_path) if p.startswith(".coffer-")]


@POSIX
def test_atomic_never_widens_the_mode_of_the_temporary_file(tmp_path):
    """The temporary file is created with the final mode (0600 by default), never chmod-ed wider
    afterwards: even while it is being written, it is not readable by others."""
    seen = []
    old = os.umask(0o000)
    try:
        dest = tmp_path / "a.aes"
        with AesFile(str(dest), "wb", aes_key=KEY, atomic=True) as f:
            f.write(b"x" * 10)
            f.flush()
            seen = [stat.S_IMODE(os.stat(tmp_path / p).st_mode)
                    for p in os.listdir(tmp_path) if p.startswith(".coffer-")]
    finally:
        os.umask(old)
    assert seen == [0o600]
    assert decrypt(dest.read_bytes()) == b"x" * 10


@POSIX
def test_atomic_keeps_the_mode_of_the_file_it_replaces(tmp_path):
    dest = tmp_path / "a.aes"
    dest.write_bytes(b"old")
    os.chmod(dest, 0o640)
    with AesFile(str(dest), "wb", aes_key=KEY, atomic=True) as f:
        f.write(b"x")
    assert stat.S_IMODE(os.stat(dest).st_mode) == 0o640
    assert decrypt(dest.read_bytes()) == b"x"


def test_atomic_temporary_name_collisions_are_retried(tmp_path, monkeypatch):
    names = iter("a" * 8 + "b" * 8 + "c" * 8)
    (tmp_path / ".coffer-aaaaaaaa.tmp").write_bytes(b"squatter")
    monkeypatch.setattr(cofferfile.secrets, "choice", lambda _alphabet: next(names))
    dest = tmp_path / "a.aes"
    with AesFile(str(dest), "wb", aes_key=KEY, atomic=True) as f:
        f.write(b"x")
    assert decrypt(dest.read_bytes()) == b"x"
    assert (tmp_path / ".coffer-aaaaaaaa.tmp").read_bytes() == b"squatter"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFO on this platform")
def test_atomic_does_not_replace_a_fifo_and_creates_nothing(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(OSError, match="regular file"):
        AesFile(str(fifo), "wb", aes_key=KEY, atomic=True)
    assert stat.S_ISFIFO(os.lstat(fifo).st_mode)
    assert os.listdir(tmp_path) == ["pipe"]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFO on this platform")
def test_atomic_does_not_replace_a_link_to_a_fifo(tmp_path):
    os.mkfifo(tmp_path / "pipe")
    os.symlink("pipe", tmp_path / "link")
    with pytest.raises(OSError):
        AesFile(str(tmp_path / "link"), "wb", aes_key=KEY, atomic=True)
    assert (tmp_path / "link").is_symlink()


def test_atomic_regular_file_new_file_and_dangling_link_still_work(tmp_path):
    (tmp_path / "old").write_bytes(b"old")
    os.symlink(tmp_path / "missing", tmp_path / "dangling")
    for name in ("old", "new", "dangling"):
        with AesFile(str(tmp_path / name), "wb", aes_key=KEY, atomic=True) as f:
            f.write(b"x")
        assert decrypt((tmp_path / name).read_bytes()) == b"x"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFO on this platform")
def test_without_atomic_a_fifo_is_still_written(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    got = []
    reader = threading.Thread(target=lambda: got.append(fifo.read_bytes()))
    reader.start()
    with AesFile(str(fifo), "wb", aes_key=KEY) as f:
        f.write(b"x")
    reader.join(10)
    assert decrypt(got[0]) == b"x"


def test_atomic_failure_leaves_the_destination_and_no_temporary_file(tmp_path):
    dest = tmp_path / "a.aes"
    with AesFile(str(dest), "wb", aes_key=KEY) as f:
        f.write(b"first")
    before = dest.read_bytes()
    with pytest.raises(RuntimeError):
        with AesFile(str(dest), "wb", aes_key=KEY, atomic=True) as f:
            f.write(b"second")
            raise RuntimeError("boom")
    assert dest.read_bytes() == before
    assert os.listdir(tmp_path) == ["a.aes"]


# -------------------------------------------------------------------- permissions (v5-4)

@pytest.mark.parametrize("permissions", [-1, 0o1000, 0o4755, 0o2755, 0o1777, 0o7777, "0o600",
                                         "600", 420.0, True, False, b"x"])
@pytest.mark.parametrize("mode", ["wb", "xb", "ab"])
@pytest.mark.parametrize("atomic", [False, True])
def test_invalid_permissions_are_refused_and_create_nothing(tmp_path, permissions, mode, atomic):
    path = tmp_path / "a.aes"
    with pytest.raises(ValueError):
        AesFile(str(path), mode, aes_key=KEY, permissions=permissions, atomic=atomic)
    assert os.listdir(tmp_path) == []


def test_invalid_permissions_leave_an_existing_file_untouched(tmp_path):
    path = tmp_path / "a.aes"
    with AesFile(str(path), "wb", aes_key=KEY) as f:
        f.write(b"keep me")
    before = path.read_bytes()
    with pytest.raises(ValueError):
        AesFile(str(path), "wb", aes_key=KEY, permissions=-1)           # would have truncated it
    assert path.read_bytes() == before
    assert os.listdir(tmp_path) == ["a.aes"]


@POSIX
@pytest.mark.parametrize("permissions", [0o000, 0o400, 0o600, 0o640, 0o644, 0o700, 0o777])
def test_valid_permissions_are_applied_with_every_entry_point(tmp_path, permissions):
    from aesfile import tar as aestar
    from aesfile import zstd as aeszstd
    old = os.umask(0)
    try:
        a = tmp_path / "a.aes"
        with aesfile.open(str(a), "wb", aes_key=KEY, permissions=permissions) as f:
            f.write(b"x")
        z = tmp_path / "z.aes"
        with aeszstd.open(str(z), "wb", aes_key=KEY, permissions=permissions) as f:
            f.write(b"x")
        t = tmp_path / "t.aes"
        with aestar.open(str(t), "wb", aes_key=KEY, permissions=permissions):
            pass
    finally:
        os.umask(old)
    for path in (a, z, t):
        assert stat.S_IMODE(os.stat(path).st_mode) == permissions


def test_invalid_permissions_are_refused_by_the_zstd_and_tar_layers(tmp_path):
    from aesfile import tar as aestar
    from aesfile import zstd as aeszstd
    with pytest.raises(ValueError):
        aeszstd.open(str(tmp_path / "z.aes"), "wb", aes_key=KEY, permissions=0o7777)
    with pytest.raises(ValueError):
        aestar.open(str(tmp_path / "t.aes"), "wb", aes_key=KEY, permissions=-1)
    assert os.listdir(tmp_path) == []


# ----------------------------------------------------------- tell() on a non seekable source (v6-C-8)

class Unseekable(io.RawIOBase):
    def __init__(self, data):
        self._b = io.BytesIO(data)

    def readable(self):
        return True

    def seekable(self):
        return False

    def readinto(self, buf):
        return self._b.readinto(buf)


def test_tell_follows_every_read_on_a_non_seekable_source():
    payload = os.urandom(5000)
    f = AesFile(fileobj=Unseekable(encrypt(payload, 100)), mode="rb", aes_key=KEY)
    assert f.tell() == 0
    pos = 0
    for size in (1, 5, 99, 100, 101, 1000, 1):
        pos += len(f.read(size))
        assert f.tell() == pos
    assert len(f.read()) + pos == len(payload)
    assert f.tell() == len(payload)


def test_tell_is_unchanged_on_a_seekable_source_and_in_write_mode(tmp_path):
    payload = os.urandom(3000)
    blob = encrypt(payload, 100)
    with AesFile(fileobj=io.BytesIO(blob), mode="rb", aes_key=KEY) as f:
        f.read(10)
        assert f.tell() == 10
        f.seek(1234)
        assert f.tell() == 1234
        f.seek(-5, 2)
        assert f.tell() == len(payload) - 5
    with AesFile(str(tmp_path / "w.aes"), "wb", aes_key=KEY) as f:
        f.write(b"abc")
        assert f.tell() == 3
        f.write(b"de")
        assert f.tell() == 5


def test_text_mode_on_a_non_seekable_source():
    text = "ligne un\nligne deux\nlà où ça coûte 3€\n" * 50
    blob = encrypt(text.encode(), 64)
    f = AesFile(fileobj=Unseekable(blob), mode="rb", aes_key=KEY)
    assert io.TextIOWrapper(f, encoding="utf-8").read() == text


# --------------------------------------------------------------- integer zstd level (v6-C-9)

@pytest.mark.parametrize("level", [1, 3, 19])
def test_zstd_accepts_an_integer_level(tmp_path, level):
    from aesfile import zstd as aeszstd
    payload = b"hello " * 5000
    path = tmp_path / "a.zst.aes"
    with aeszstd.open(str(path), "wb", aes_key=KEY, level_or_option=level) as f:
        f.write(payload)
    # the same argument for reading: an integer means nothing there and is ignored
    with aeszstd.open(str(path), "rb", aes_key=KEY, level_or_option=level) as f:
        assert f.read() == payload


@pytest.mark.parametrize("level", [1, 3, 19])
def test_tar_accepts_an_integer_level(tmp_path, level):
    from aesfile import tar as aestar
    src = tmp_path / "hello.txt"
    src.write_bytes(b"hello" * 100)
    out = tmp_path / "a.tar.aes"
    with aestar.TarFile(str(out), "w", aes_key=KEY, level_or_option=level) as t:
        t.add(str(src), arcname="hello.txt")
    with aestar.open(str(out), "rb", aes_key=KEY, level_or_option=level) as t:
        assert t.getnames() == ["hello.txt"]
        assert t.extractfile("hello.txt").read() == b"hello" * 100


def test_a_higher_integer_level_compresses_better_than_a_lower_one(tmp_path):
    from aesfile import zstd as aeszstd
    # Seeded, so every run compresses the same bytes. Random words in random order
    # leave level 19 much more to gain over level 1 than plain repetitions do.
    rng = random.Random(0)
    words = [rng.randbytes(rng.randint(3, 9)) for _ in range(500)]
    payload = b" ".join(rng.choices(words, k=50_000))
    sizes = {}
    for level in (1, 19):
        path = tmp_path / f"{level}.aes"
        with aeszstd.open(str(path), "wb", aes_key=KEY, level_or_option=level) as f:
            f.write(payload)
        sizes[level] = path.stat().st_size
    assert sizes[19] < sizes[1] * 0.9


@pytest.mark.parametrize("bad", [True, False, "3", 3.0, [1], (1, 3)])
def test_zstd_and_tar_refuse_an_invalid_level(tmp_path, bad):
    from aesfile import tar as aestar
    from aesfile import zstd as aeszstd
    with pytest.raises(TypeError):
        aeszstd.open(str(tmp_path / "z.aes"), "wb", aes_key=KEY, level_or_option=bad)
    with pytest.raises(TypeError):
        aestar.open(str(tmp_path / "t.aes"), "wb", aes_key=KEY, level_or_option=bad)


def test_a_dict_of_parameters_still_works(tmp_path):
    from aesfile import zstd as aeszstd
    path = tmp_path / "a.aes"
    option = {aeszstd.CParameter.compressionLevel: 5}
    with aeszstd.open(str(path), "wb", aes_key=KEY, level_or_option=option) as f:
        f.write(b"x" * 1000)
    with aeszstd.open(str(path), "rb", aes_key=KEY) as f:
        assert f.read() == b"x" * 1000


# ------------------------------------------------------------- a boolean is not a KDF profile (v6-C-13)

@pytest.mark.parametrize("value", [True, False])
def test_a_boolean_profile_is_refused(value):
    with pytest.raises(TypeError, match="boolean"):
        AesCryptor.kdf_params(value)
    with pytest.raises(TypeError):
        AesCryptor.derive("password", salt=b"0" * 16, profile=value)


def test_integer_and_default_profiles_still_work():
    assert AesCryptor.kdf_params(1)["key_len"] == 16
    assert AesCryptor.kdf_params(2)["key_len"] == 32
    assert AesCryptor.kdf_params(None) == AesCryptor.kdf_params(AesCryptor.KDF_PROFILES.default)
    salt, key = AesCryptor.derive("password", salt=b"0" * 16, profile=1)
    assert len(key) == 16
    # profile=True used to give exactly this key, silently
    with pytest.raises(TypeError):
        AesCryptor.derive("password", salt=b"0" * 16, profile=True)
    assert AesCryptor.derive("password", salt=b"0" * 16, profile=1)[1] == key


# ---------------------------------------------------- the reader: pending plaintext first (v5-2)

class CountingFile(io.BytesIO):
    """Counts the bytes taken from the encrypted file."""

    consumed = 0

    def read(self, size=-1):
        data = super().read(size)
        self.consumed += len(data)
        return data


def test_unsent_data_is_a_bytearray_and_decrypt_still_returns_bytes():
    cryptor = AesCryptor(aes_key=KEY)
    assert cryptor.unsent_data == b"" and isinstance(cryptor.unsent_data, bytearray)
    blob = cryptor.crypt(b"x" * 1000) + cryptor.finish()
    reader = AesCryptor(aes_key=KEY)
    assert isinstance(reader.decrypt(blob), bytes)
    assert isinstance(reader.unsent_data, bytearray)


def test_reader_does_not_take_more_ciphertext_while_plaintext_is_pending():
    """Before: 300 reads of 100 bytes consumed the whole file (one chunk of ciphertext per call)."""
    data = os.urandom(2 << 20)
    blob = encrypt(data, 64 * 1024)
    source = CountingFile(blob)
    reader = DecryptReader(source, lambda: AesCryptor(aes_key=KEY))
    got = b"".join(reader.read(100) for _ in range(300))
    assert got == data[:30000]
    assert source.consumed < len(blob) // 8


@pytest.mark.parametrize("size", [1, 7, 100, 4095, 8192, 65536, 65537, 1 << 20])
def test_round_trip_with_any_read_size(size):
    data = os.urandom(200_000)
    blob = encrypt(data, 4096)
    got = bytearray()
    with AesFile(fileobj=io.BytesIO(blob), mode="rb", aes_key=KEY) as f:
        while piece := f.read(size):
            got += piece
    assert bytes(got) == data


def test_small_reads_keep_the_memory_bounded():
    import gc
    import tracemalloc
    data = os.urandom(1 << 20) * 4
    blob = encrypt(data, 64 * 1024)
    # tracemalloc counts every thread of the process (xdist sends its reports from one):
    # a leak shows at every attempt, such a spike in one only, so keep the smallest peak
    peaks = []
    for _ in range(3):
        gc.collect()
        tracemalloc.start()
        try:
            total = 0
            with AesFile(fileobj=io.BytesIO(blob), mode="rb", aes_key=KEY) as f:
                while piece := f.read(8192):
                    total += len(piece)
            peaks.append(tracemalloc.get_traced_memory()[1])
        finally:
            tracemalloc.stop()
    peak = min(peaks)
    assert total == len(data)
    # the blob is held by the test (4 MiB): what the reader adds stays about a chunk
    assert peak < 3 * (1 << 20)


def test_text_mode_and_readlines_across_chunk_boundaries():
    lines = [("ligne %d é\n" % i).encode() for i in range(500)]
    blob = encrypt(b"".join(lines), 13)
    with AesFile(fileobj=io.BytesIO(blob), mode="rb", aes_key=KEY) as f:
        assert f.readline() == lines[0]
        assert f.peek(3)[:3] == b"lig"
        assert f.readlines() == lines[1:]
    with aesfile.open(io.BytesIO(blob), "rt", aes_key=KEY, encoding="utf-8") as t:
        assert t.read() == b"".join(lines).decode()


def test_seek_skips_by_large_blocks(monkeypatch):
    assert cofferfile.SEEK_BLOCK_SIZE >= 1 << 20
    block = cofferfile.SEEK_BLOCK_SIZE
    data = os.urandom(3 << 20)
    blob = encrypt(data, 64 * 1024)
    sizes = []
    original = DecryptReader.read

    def spy(self, size=-1):
        sizes.append(size)
        return original(self, size)

    with AesFile(fileobj=io.BytesIO(blob), mode="rb", aes_key=KEY) as f:
        monkeypatch.setattr(DecryptReader, "read", spy)
        assert f.seek(0, 2) == len(data)
        assert sizes and set(sizes) == {block}
        sizes.clear()
        assert f.seek(5 * (1 << 19)) == 5 * (1 << 19)
        assert sizes[0] == block and max(sizes) == block
        assert f.read(10) == data[5 * (1 << 19):5 * (1 << 19) + 10]


def test_seek_past_the_end_before_the_start_and_pending_plaintext_dropped():
    data = os.urandom(5000)
    with AesFile(fileobj=io.BytesIO(encrypt(data, 1000)), mode="rb", aes_key=KEY) as f:
        assert f.read(10) == data[:10]                    # 990 bytes of the chunk are pending
        assert f.seek(0) == 0
        assert f.read(20) == data[:20]
        assert f.seek(10 ** 9) == len(data)
        assert f.read() == b""
        assert f.seek(-10 ** 9, 2) == 0
        assert f.read(5) == data[:5]
        assert f.seek(-3, 1) == 2
        assert f.read(3) == data[2:5]


def test_truncation_and_tampering_are_reported_with_small_reads():
    from cofferfile.errors import TruncatedError
    data = os.urandom(3000)
    blob = encrypt(data, 100)
    # a missing end-of-stream chunk
    last = list(chunks(blob))[-1][0]
    f = AesFile(fileobj=io.BytesIO(blob[:last]), mode="rb", aes_key=KEY)
    with pytest.raises(TruncatedError):
        while f.read(13):
            pass
    # a modified byte of a payload: authentication fails, nothing after it is delivered
    bad = bytearray(blob)
    second = list(chunks(blob))[3][0]
    bad[second + META_SIZE + 20] ^= 1
    f = AesFile(fileobj=io.BytesIO(bytes(bad)), mode="rb", aes_key=KEY)
    got = bytearray()
    with pytest.raises(AuthenticationError):
        while piece := f.read(13):
            got += piece
    assert bytes(got) == data[:len(got)] and len(got) <= 300


def test_zstd_layer_reads_with_small_blocks():
    from aesfile import zstd as aeszstd
    data = os.urandom(5000) + b"abc" * 50_000
    out = Keep()
    with aeszstd.AesFile(None, "wb", fileobj=out, aes_key=KEY, chunk_size=512) as f:
        f.write(data)
    with aeszstd.AesFile(None, "rb", fileobj=io.BytesIO(out.getvalue()), aes_key=KEY) as f:
        got = bytearray()
        while piece := f.read(777):
            got += piece
    assert bytes(got) == data


# ------------------------------------------------------------------------- compatibility

def test_cryptor_base_class_is_still_what_aes_extends():
    assert issubclass(AesCryptor, Cryptor)
    assert AesCryptor.SUITE_VERSION == 1 and AesCryptor.AAD_SUITE == 1
