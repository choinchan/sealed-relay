import base64
import os
import unittest

from sealed_relay import Broken, Keys, Profile
from support import PROFILE, flip

SECRET = bytes(range(32))


class WireTest(unittest.TestCase):
    def setUp(self):
        self.keys = Keys(SECRET, PROFILE)

    def test_round_trip(self):
        sealed = self.keys.seal({"op": "ping", "text": "한글"}, "demo1:req")
        self.assertEqual(self.keys.open(sealed, "demo1:req"), {"op": "ping", "text": "한글"})

    def test_same_content_seals_differently_each_time(self):
        a, b = (self.keys.seal({"x": 1}, "demo1:req") for _ in range(2))
        self.assertNotEqual(a, b)

    def test_altered_note_is_refused(self):
        sealed = self.keys.seal({"op": "ping"}, "demo1:req")
        with self.assertRaises(Broken):
            self.keys.open(flip(sealed), "demo1:req")

    def test_other_purpose_is_refused(self):
        sealed = self.keys.seal({"op": "ping"}, "demo1:req")
        with self.assertRaises(Broken):
            self.keys.open(sealed, "demo1:res:abc")

    def test_reply_is_bound_to_its_request_nonce(self):
        sealed = self.keys.seal({"ok": True}, PROFILE.reply_about("n1"))
        self.keys.open(sealed, PROFILE.reply_about("n1"))
        with self.assertRaises(Broken):
            self.keys.open(sealed, PROFILE.reply_about("n2"))

    def test_other_key_is_refused(self):
        sealed = self.keys.seal({"op": "ping"}, "demo1:req")
        with self.assertRaises(Broken):
            Keys(os.urandom(32), PROFILE).open(sealed, "demo1:req")

    def test_other_salt_gives_other_keys(self):
        other = Keys(SECRET, Profile("demo1", b"another-salt", "DEMO1"))
        self.assertNotEqual(other.token, self.keys.token)

    def test_garbage_is_refused_not_crashing(self):
        for junk in ["", "!!!", "AAAA", base64.b64encode(b"x" * 11).decode(), base64.b64encode(b"x" * 40).decode()]:
            with self.assertRaises(Broken):
                self.keys.open(junk, "demo1:req")

    def test_non_object_content_is_refused(self):
        sealed = self.keys._seal_bytes(b"[1,2]", "demo1:req", os.urandom(12))
        with self.assertRaises(Broken):
            self.keys.open(sealed, "demo1:req")

    def test_secret_length(self):
        with self.assertRaises(ValueError):
            Keys(b"short", PROFILE)

    def test_code_find(self):
        code = PROFILE.make_code(SECRET)
        self.assertEqual(PROFILE.find_code(f"copy this:\n```\n{code}\n```\nonce only"), SECRET)
        self.assertIsNone(PROFILE.find_code(code[:-1]))       # truncated
        self.assertIsNone(PROFILE.find_code(code + "A"))      # one char too long


if __name__ == "__main__":
    unittest.main()
