"""Key splitting, sealing and opening of notes (Python side).

One 32-byte secret yields two things (HKDF-SHA256, salt from the Profile):
  token : a name tag shown to the relay (43 chars). The relay sees it on every request but keeps only its SHA-256.
  seal  : the AES-256-GCM key that locks the content. It never goes to the relay.

A note is base64(nonce 12 bytes + ciphertext + tag 16 bytes).
The "about" string is passed to AES-GCM as additional authenticated data, so a note
sealed for one purpose cannot be opened as another.
Swift/Sources/SealedRelay/Wire.swift follows the same rules (checked by vectors/vectors.json).
"""
import base64
import hashlib
import json
import os
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class Broken(Exception):
    """Wrong key, wrong purpose, or altered note."""


@dataclass(frozen=True)
class Profile:
    """App-specific names, supplied from outside so the library has none of its own.

    app         purpose-string prefix, e.g. "demo1" -> "demo1:req", "demo1:res:<nonce>"
    salt        HKDF salt (bytes)
    code_prefix prefix of the pairing code, e.g. "DEMO1" -> "DEMO1-<43 chars>"
    """
    app: str
    salt: bytes
    code_prefix: str

    @property
    def request_about(self):
        return self.app + ":req"

    def reply_about(self, nonce):
        return f"{self.app}:res:{nonce}"

    def ask_about(self, req_id):
        """A request pushed from the home side to a client; the id is bound so the relay cannot swap it."""
        return f"{self.app}:ask:{req_id}"

    def _code_pattern(self):
        return re.compile(re.escape(self.code_prefix) + r"-([A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])")

    def make_code(self, secret):
        return self.code_prefix + "-" + b64url(secret)

    def find_code(self, text):
        """Find a pairing code inside surrounding text (e.g. a copied chat message)."""
        m = self._code_pattern().search(text)
        return base64.urlsafe_b64decode(m.group(1) + "=") if m else None


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class Keys:
    def __init__(self, secret, profile):
        if len(secret) != 32:
            raise ValueError("secret must be 32 bytes")
        self.profile = profile
        self.token = b64url(self._derive(secret, profile.salt, b"token"))
        self.hash = hashlib.sha256(self.token.encode("ascii")).hexdigest()
        self._aes = AESGCM(self._derive(secret, profile.salt, b"seal"))

    @staticmethod
    def _derive(secret, salt, info):
        return HKDF(algorithm=SHA256(), length=32, salt=salt, info=info).derive(secret)

    def seal(self, data, about):
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        return self._seal_bytes(raw, about, os.urandom(12))

    def _seal_bytes(self, raw, about, nonce):
        # The fixed-nonce route exists only for tests/vectors (tests/support.py);
        # the public seal() always draws a fresh random nonce.
        return base64.b64encode(nonce + self._aes.encrypt(nonce, raw, about.encode("utf-8"))).decode("ascii")

    def open(self, sealed, about):
        try:
            raw = base64.b64decode(sealed, validate=True)
            data = json.loads(self._aes.decrypt(raw[:12], raw[12:], about.encode("utf-8")))
        except (InvalidTag, ValueError, RecursionError) as e:   # RecursionError: absurdly nested JSON
            raise Broken(type(e).__name__) from None
        if not isinstance(data, dict):
            raise Broken("not an object")
        return data
