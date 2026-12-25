import unittest

from sealed_relay import Keys, Receiver, Refused, Sender
from support import PROFILE, seal_fixed


class Clock:
    def __init__(self, now=1_700_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


class EnvelopeTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.keys = Keys(bytes(range(32)), PROFILE)
        self.rx = Receiver(PROFILE, {self.keys.hash: self.keys}, max_age=30, clock=self.clock)
        self.tx = Sender(self.keys, clock=self.clock)

    def refused(self, who, sealed):
        with self.assertRaises(Refused) as cm:
            self.rx.open(who, sealed)
        return cm.exception.reason

    def test_request_and_reply(self):
        nonce, sealed = self.tx.request({"op": "ping"})
        req = self.rx.open(self.keys.hash, sealed)
        self.assertEqual(req.body["op"], "ping")
        self.assertEqual(self.tx.read_reply(nonce, req.reply({"ok": True})), {"ok": True})

    def test_reply_of_another_request_is_not_accepted(self):
        n1, s1 = self.tx.request({"op": "a"})
        n2, s2 = self.tx.request({"op": "b"})
        reply1 = self.rx.open(self.keys.hash, s1).reply({"ok": 1})
        self.rx.open(self.keys.hash, s2)
        with self.assertRaises(Exception):
            self.tx.read_reply(n2, reply1)

    def test_same_nonce_twice_is_refused(self):
        _, sealed = self.tx.request({"op": "ping"}, nonce="fixed-nonce-0001")
        self.rx.open(self.keys.hash, sealed)
        self.assertEqual(self.refused(self.keys.hash, sealed), "replay")
        # a re-sealed note that reuses the nonce is refused as well
        _, again = self.tx.request({"op": "ping"}, nonce="fixed-nonce-0001")
        self.assertEqual(self.refused(self.keys.hash, again), "replay")

    def test_old_note_is_refused_and_future_too(self):
        _, sealed = self.tx.request({"op": "ping"})
        self.clock.now += 31
        self.assertEqual(self.refused(self.keys.hash, sealed), "stale")
        self.clock.now -= 62
        self.assertEqual(self.refused(self.keys.hash, sealed), "stale")

    def test_odd_times_are_malformed(self):
        for ts in (float("nan"), float("inf"), float("-inf"), 10 ** 400):
            sealed = self.keys.seal({"ts": ts, "nonce": "odd-time-0001"}, PROFILE.request_about)
            self.assertEqual(self.refused(self.keys.hash, sealed), "malformed")

    def test_very_deep_json_is_broken_not_a_crash(self):
        sealed = seal_fixed(self.keys, b"[" * 100_000, PROFILE.request_about, bytes(12))
        self.assertEqual(self.refused(self.keys.hash, sealed), "broken")

    def test_edge_of_window_is_accepted(self):
        _, sealed = self.tx.request({"op": "ping"})
        self.clock.now += 30
        self.rx.open(self.keys.hash, sealed)

    def test_stale_note_does_not_burn_its_nonce(self):
        _, sealed = self.tx.request({"op": "ping"})
        self.clock.now += 31
        self.refused(self.keys.hash, sealed)
        self.clock.now -= 31
        self.rx.open(self.keys.hash, sealed)

    def test_nonce_memory_is_forgotten_after_a_while(self):
        _, sealed = self.tx.request({"op": "ping"})
        self.rx.open(self.keys.hash, sealed)
        self.clock.now += 61
        self.rx.open(self.keys.hash, self.tx.request({"op": "x"})[1])
        self.assertEqual(len(self.rx.used), 1)

    def test_restart_does_not_accept_a_used_note_again(self):
        _, sealed = self.tx.request({"op": "ping"})
        self.rx.open(self.keys.hash, sealed)
        self.clock.now += 1
        self.rx = Receiver(PROFILE, {self.keys.hash: self.keys}, max_age=30, clock=self.clock)
        self.assertEqual(self.refused(self.keys.hash, sealed), "stale")
        _, fresh = self.tx.request({"op": "ping"})
        self.assertEqual(self.rx.open(self.keys.hash, fresh).body["op"], "ping")

    def test_unknown_sender_is_refused(self):
        stranger = Keys(bytes(range(50, 82)), PROFILE)
        _, sealed = Sender(stranger, clock=self.clock).request({"op": "ping"})
        self.assertEqual(self.refused(stranger.hash, sealed), "unknown_sender")

    def test_known_hash_with_other_key_is_broken(self):
        stranger = Keys(bytes(range(50, 82)), PROFILE)
        _, sealed = Sender(stranger, clock=self.clock).request({"op": "ping"})
        self.assertEqual(self.refused(self.keys.hash, sealed), "broken")

    def test_wrong_purpose_is_refused(self):
        sealed = self.keys.seal({"op": "ping", "ts": self.clock(), "nonce": "n" * 12}, PROFILE.ask_about("x"))
        self.assertEqual(self.refused(self.keys.hash, sealed), "broken")

    def test_missing_or_bad_fields_are_malformed(self):
        bad = [{"op": "x"}, {"ts": 1.0}, {"nonce": "n" * 12, "ts": "now"}, {"nonce": "short", "ts": 1.0},
               {"nonce": "n" * 12, "ts": True}, {"nonce": 5, "ts": 1.0}]
        for body in bad:
            sealed = self.keys.seal(body, PROFILE.request_about)
            self.assertEqual(self.refused(self.keys.hash, sealed), "malformed", body)

    def test_fixed_nonce_helper_is_the_only_deterministic_route(self):
        a = seal_fixed(self.keys, b"{}", "demo1:req", bytes(12))
        self.assertEqual(a, seal_fixed(self.keys, b"{}", "demo1:req", bytes(12)))
        self.assertNotEqual(self.keys.seal({}, "demo1:req"), self.keys.seal({}, "demo1:req"))


if __name__ == "__main__":
    unittest.main()
