"""GPT-6 adversarial boundary regression tests for AesFile."""
import io, os, struct
import pytest
from cofferfile import MAX_CHUNK_SIZE
from aesfile import AesFile

KEY = os.urandom(32)
class Keep(io.BytesIO):
    def close(self): pass

def test_rejects_chunk_length_one_byte_over_limit_before_payload_read():
    hostile_header = struct.pack("<8I", MAX_CHUNK_SIZE + 1, 1, 1, 0, 0, 0, 0, 0)
    with AesFile(fileobj=Keep(hostile_header), mode="rb", aes_key=KEY) as f:
        with pytest.raises(ValueError, match="too large"):
            f.read(1)


def test_chunk_size_limit_is_inclusive_at_the_exact_boundary():
    """A chunk whose declared size equals the configured cap passes the size
    check and reaches authentication; only a size strictly above the cap is
    rejected as oversized (see the +1 regression test above)."""
    from cofferfile import AuthenticationError, META_STRUCT

    cap = 31  # AES-OCB tag (16) + nonce (15), with an empty ciphertext.
    header = META_STRUCT.pack(cap, 1, 1, 0, 0, 0, 0, 0)
    hostile_payload = bytes(cap)

    with AesFile(
        fileobj=Keep(header + hostile_payload),
        mode="rb",
        aes_key=KEY,
        max_chunk_size=cap,
    ) as f:
        with pytest.raises(AuthenticationError):
            f.read(1)
