"""Regenerates vectors/vectors.json. Fake secrets and fixed nonces only.

  python tools/make_vectors.py      (run from the repo root, needs `pip install cryptography`)
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))
sys.path.insert(0, str(ROOT / "python" / "tests"))

from sealed_relay import Keys  # noqa: E402
from support import PROFILE, flip, seal_fixed  # noqa: E402

SECRETS = {"a": bytes(range(32)), "b": bytes(range(32, 64))}
NONCE = bytes(range(100, 112))
REQ_NONCE = "00112233445566778899aabb"

out = {
    "profile": {"app": PROFILE.app, "salt_utf8": PROFILE.salt.decode(), "code_prefix": PROFILE.code_prefix},
    "keys": [], "seals": [], "rejects": [],
}
keys = {n: Keys(s, PROFILE) for n, s in SECRETS.items()}
for n, k in keys.items():
    out["keys"].append({"name": n, "secret_hex": SECRETS[n].hex(), "token": k.token, "hash": k.hash,
                        "code": PROFILE.make_code(SECRETS[n])})

plains = [
    ("a", PROFILE.request_about, json.dumps({"op": "ping", "ts": 1700000000.0, "nonce": REQ_NONCE}, ensure_ascii=False)),
    ("a", PROFILE.reply_about(REQ_NONCE), json.dumps({"ok": True, "said": "받았어요"}, ensure_ascii=False)),
    ("b", PROFILE.ask_about("0123456789abcdef01234567"), json.dumps({"req": "0123456789abcdef01234567", "n": 3}, ensure_ascii=False)),
]
for key, about, plain in plains:
    out["seals"].append({"key": key, "about": about, "plain": plain, "nonce_hex": NONCE.hex(),
                         "sealed": seal_fixed(keys[key], plain.encode("utf-8"), about, NONCE)})

first = out["seals"][0]
out["rejects"] = [
    {"why": "altered note", "key": "a", "about": first["about"], "sealed": flip(first["sealed"])},
    {"why": "other purpose", "key": "a", "about": PROFILE.reply_about(REQ_NONCE), "sealed": first["sealed"]},
    {"why": "other key", "key": "b", "about": first["about"], "sealed": first["sealed"]},
]
(ROOT / "vectors" / "vectors.json").write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print("wrote vectors/vectors.json")
