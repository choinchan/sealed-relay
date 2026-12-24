import json
import pathlib
import unittest

from sealed_relay import Broken, Keys
from support import PROFILE, seal_fixed

VECTORS = json.loads((pathlib.Path(__file__).resolve().parents[2] / "vectors" / "vectors.json").read_text("utf-8"))


class VectorTest(unittest.TestCase):
    def keys(self):
        return {k["name"]: Keys(bytes.fromhex(k["secret_hex"]), PROFILE) for k in VECTORS["keys"]}

    def test_profile_matches(self):
        p = VECTORS["profile"]
        self.assertEqual((p["app"], p["salt_utf8"].encode(), p["code_prefix"]), (PROFILE.app, PROFILE.salt, PROFILE.code_prefix))

    def test_key_derivation(self):
        keys = self.keys()
        for k in VECTORS["keys"]:
            self.assertEqual(keys[k["name"]].token, k["token"])
            self.assertEqual(keys[k["name"]].hash, k["hash"])
            self.assertEqual(PROFILE.make_code(bytes.fromhex(k["secret_hex"])), k["code"])
            self.assertEqual(PROFILE.find_code("x " + k["code"] + " y"), bytes.fromhex(k["secret_hex"]))

    def test_seal_is_reproduced_and_opens(self):
        keys = self.keys()
        for s in VECTORS["seals"]:
            k = keys[s["key"]]
            self.assertEqual(seal_fixed(k, s["plain"].encode("utf-8"), s["about"], bytes.fromhex(s["nonce_hex"])), s["sealed"])
            self.assertEqual(k.open(s["sealed"], s["about"]), json.loads(s["plain"]))

    def test_rejects(self):
        keys = self.keys()
        for r in VECTORS["rejects"]:
            with self.assertRaises(Broken, msg=r["why"]):
                keys[r["key"]].open(r["sealed"], r["about"])


if __name__ == "__main__":
    unittest.main()
