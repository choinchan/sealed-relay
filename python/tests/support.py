"""Test-only helpers. The fixed-nonce route lives here, not in the library's public API."""
import base64

from sealed_relay import Profile

PROFILE = Profile(app="demo1", salt=b"demo-salt-v1", code_prefix="DEMO1")


def seal_fixed(keys, raw, about, nonce):
    """Seal `raw` bytes with a chosen 12-byte nonce (for vectors only; never reuse a nonce for real notes)."""
    assert len(nonce) == 12
    return keys._seal_bytes(raw, about, nonce)


def flip(sealed, index=20):
    raw = bytearray(base64.b64decode(sealed))
    raw[index] ^= 1
    return base64.b64encode(bytes(raw)).decode("ascii")
