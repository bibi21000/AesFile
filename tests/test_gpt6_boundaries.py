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
