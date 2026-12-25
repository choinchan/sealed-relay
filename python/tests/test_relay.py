import http.client
import json
import socket
import threading
import time
import unittest

from sealed_relay import Keys, Receiver, Refused, Sender
from sealed_relay.relay import Hub, Limits, Problem, Server
from support import PROFILE

HOME = Keys(bytes(range(100, 132)), PROFILE)
PHONE = Keys(bytes(range(32)), PROFILE)
STRANGER = Keys(bytes(range(50, 82)), PROFILE)
FAST = Limits(hold=0.3, answer=0.6, alive=0.5, drain_seconds=0.3)


def post(port, path, data, keys, raw=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("POST", path, raw if raw is not None else json.dumps(data), {"Authorization": "Bearer " + keys.token})
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, json.loads(body) if body else {}


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class Home(threading.Thread):
    """A home machine: fetches notes from the relay, answers with a Receiver. mode: answer | silent | refuse."""

    def __init__(self, port, mode="answer"):
        super().__init__(daemon=True)
        self.port, self.mode, self.stop, self.taken = port, mode, False, 0
        self.rx = Receiver(PROFILE, {PHONE.hash: PHONE})

    def run(self):
        while not self.stop:
            try:
                s, call = post(self.port, "/v1/next", {"clients": [PHONE.hash]}, HOME)
            except OSError:
                return
            if s != 200:
                continue
            self.taken += 1
            if self.mode == "silent":
                continue
            try:
                body = self.rx.open(call["who"], call["body"]).reply({"ok": True}) if self.mode == "answer" else ""
            except Refused:
                body = ""
            post(self.port, "/v1/reply", {"id": call["id"], "body": body, "clients": [PHONE.hash]}, HOME)


class RelayCase(unittest.TestCase):
    limits = FAST

    def setUp(self):
        self.server = Server(0, HOME.hash, self.limits)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.homes = []

    def tearDown(self):
        for h in self.homes:
            h.stop = True
        self.server.shutdown()
        self.server.server_close()

    def start_home(self, mode="answer"):
        h = Home(self.port, mode)
        self.homes.append(h)
        h.start()
        end = time.time() + 3
        while not self.server.hub.online() and time.time() < end:
            time.sleep(0.01)
        return h

    def call(self, keys=PHONE, sealed=None):
        sealed = sealed or Sender(keys).request({"op": "ping"})[1]
        return post(self.port, "/v1/call", {"body": sealed}, keys)


class CallTest(RelayCase):
    def test_round_trip_through_relay(self):
        self.start_home()
        sender = Sender(PHONE)
        nonce, sealed = sender.request({"op": "ping"})
        status, body = post(self.port, "/v1/call", {"body": sealed}, PHONE)
        self.assertEqual(status, 200)
        self.assertEqual(sender.read_reply(nonce, body["body"]), {"ok": True})

    def test_home_offline(self):
        self.assertEqual(self.call(), (503, {"error": "home_offline"}))

    def test_unknown_client_is_refused_by_relay(self):
        self.start_home()
        self.assertEqual(self.call(STRANGER), (401, {"error": "unknown_client"}))

    def test_client_cannot_act_as_home(self):
        self.assertEqual(post(self.port, "/v1/next", {"clients": []}, PHONE)[0], 401)

    def test_missing_token_is_refused(self):
        self.assertEqual(post(self.port, "/v1/call", {"body": "AAAA"}, type("K", (), {"token": "x"})())[0], 401)

    def test_replayed_note_is_dropped_by_home(self):
        self.start_home()
        sealed = Sender(PHONE).request({"op": "ping"})[1]
        self.assertEqual(self.call(sealed=sealed)[0], 200)
        self.assertEqual(self.call(sealed=sealed), (409, {"error": "rejected"}))

    def test_no_answer(self):
        home = self.start_home("silent")
        t0 = time.time()
        self.assertEqual(self.call(), (504, {"error": "no_answer"}))
        self.assertGreaterEqual(home.taken, 1)
        self.assertLess(time.time() - t0, 3)

    def test_oversize_body_is_refused_with_an_answer(self):
        self.start_home()
        status, body = post(self.port, "/v1/call", {"body": "A" * 20000}, PHONE)
        self.assertEqual((status, body), (413, {"error": "size"}))

    def test_very_deep_json_gets_an_answer(self):
        s, d = post(self.port, "/v1/call", None, STRANGER, raw="[" * 15_000)
        self.assertEqual((s, d["error"]), (400, "json"))

    def test_bad_body_characters(self):
        self.start_home()
        self.assertEqual(post(self.port, "/v1/call", {"body": "not base64!"}, PHONE)[0], 400)


class RefuseTest(RelayCase):
    def test_claiming_a_huge_size_does_not_tie_up_the_server(self):
        """Headers say 60000 bytes, none are sent. The refusal must arrive at once and the
        connection must be closed after at most drain_seconds."""
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        head = (f"POST /v1/call HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {PHONE.token}\r\n"
                "Content-Length: 60000\r\n\r\n")
        t0 = time.time()
        s.sendall(head.encode())
        first = s.recv(4096)
        got_answer_after = time.time() - t0
        self.assertIn(b" 413 ", first)
        self.assertLess(got_answer_after, 0.25)
        while s.recv(4096):          # the server closes after draining
            pass
        self.assertLess(time.time() - t0, 2)
        s.close()

    def test_a_full_oversize_upload_still_sees_the_refusal(self):
        # Without draining, closing with unread data can turn the refusal into a connection reset.
        for _ in range(5):
            status, body = post(self.port, "/v1/call", None, PHONE, raw=json.dumps({"body": "A" * 50000}))
            self.assertEqual((status, body), (413, {"error": "size"}))

    def test_size_header_that_is_not_a_number(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        s.sendall(f"POST /v1/call HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {PHONE.token}\r\nContent-Length: -5\r\n\r\n".encode())
        self.assertIn(b" 413 ", s.recv(4096))
        s.close()

    def test_home_may_send_bigger_bodies_but_others_may_not(self):
        big = "A" * 100000
        self.assertEqual(post(self.port, "/v1/reply", {"id": "x", "body": big, "clients": []}, HOME)[0], 200)
        self.assertEqual(post(self.port, "/v1/reply", {"id": "x", "body": big, "clients": []}, PHONE)[0], 413)


class AskTest(unittest.TestCase):
    """Held asks, with an injected clock so expiry needs no waiting."""

    def setUp(self):
        self.clock = FakeClock()
        self.hub = Hub(HOME.hash, Limits(ask_life=120), clock=self.clock)
        self.hub.answer("none", "", {PHONE.hash})           # the home announces which clients exist

    def test_hold_then_expire(self):
        self.hub.ask("a" * 24, PHONE.hash, "QUJD", ttl=10)
        got = self.hub.pending(PHONE.hash, -1, 0)
        self.assertEqual([i["id"] for i in got["items"]], ["a" * 24])
        self.assertEqual(got["items"][0]["left"], 10.0)
        self.clock.now += 9.9
        self.assertEqual(len(self.hub.pending(PHONE.hash, got["version"], 0)["items"]), 1)
        self.clock.now += 0.2
        after = self.hub.pending(PHONE.hash, got["version"], 0)
        self.assertEqual(after["items"], [])
        self.assertNotEqual(after["version"], got["version"])

    def test_ttl_is_capped(self):
        self.hub.ask("b" * 24, PHONE.hash, "QUJD", ttl=99999)
        self.assertEqual(self.hub.pending(PHONE.hash, -1, 0)["items"][0]["left"], 120.0)
        self.clock.now += 120.1
        self.assertEqual(self.hub.pending(PHONE.hash, -1, 0)["items"], [])

    def test_unknown_client_and_limits(self):
        with self.assertRaises(Problem) as cm:
            self.hub.ask("c" * 24, STRANGER.hash, "QUJD", 10)
        self.assertEqual(cm.exception.error, "unknown_client")
        for i in range(4):
            self.hub.ask(f"{i:024x}", PHONE.hash, "QUJD", 10)
        with self.assertRaises(Problem) as cm:
            self.hub.ask("d" * 24, PHONE.hash, "QUJD", 10)
        self.assertEqual(cm.exception.error, "busy")
        with self.assertRaises(Problem) as cm:
            self.hub.ask(f"{0:024x}", PHONE.hash, "QUJD", 10)
        self.assertIn(cm.exception.error, ("busy", "duplicate"))

    def test_expired_slot_is_reusable(self):
        for i in range(4):
            self.hub.ask(f"{i:024x}", PHONE.hash, "QUJD", 5)
        self.clock.now += 6
        self.hub.ask("e" * 24, PHONE.hash, "QUJD", 5)

    def test_drop_and_forgotten_client(self):
        self.hub.ask("f" * 24, PHONE.hash, "QUJD", 10)
        self.hub.drop("f" * 24)
        self.assertEqual(self.hub.pending(PHONE.hash, -1, 0)["items"], [])
        self.hub.ask("f" * 24, PHONE.hash, "QUJD", 10)
        self.hub.answer("none", "", set())                   # client removed by the home: its asks are gone
        self.assertEqual(self.hub.asks, {})

    def test_unknown_client_cannot_poll(self):
        with self.assertRaises(Problem):
            self.hub.pending(STRANGER.hash, -1, 0)


class AskOverHttpTest(RelayCase):
    def test_home_posts_and_client_fetches(self):
        ask_id = "0123456789abcdef01234567"
        sealed = PHONE.seal({"req": ask_id}, PROFILE.ask_about(ask_id))
        post(self.port, "/v1/reply", {"id": "x", "body": "", "clients": [PHONE.hash]}, HOME)
        self.assertEqual(post(self.port, "/v1/ask", {"id": ask_id, "to": PHONE.hash, "body": sealed, "ttl": 5}, HOME)[0], 200)
        status, body = post(self.port, "/v1/pending", {"have": -1, "wait": 0}, PHONE)
        self.assertEqual(status, 200)
        self.assertEqual(PHONE.open(body["items"][0]["body"], PROFILE.ask_about(ask_id)), {"req": ask_id})
        self.assertEqual(post(self.port, "/v1/ask", {"id": ask_id, "to": PHONE.hash, "body": sealed}, PHONE)[0], 401)

    def test_long_poll_wakes_when_an_ask_arrives(self):
        post(self.port, "/v1/reply", {"id": "x", "body": "", "clients": [PHONE.hash]}, HOME)
        _, first = post(self.port, "/v1/pending", {"have": -1, "wait": 0}, PHONE)
        result = []
        t = threading.Thread(target=lambda: result.append(post(self.port, "/v1/pending", {"have": first["version"], "wait": 5}, PHONE)))
        t.start()
        time.sleep(0.1)
        post(self.port, "/v1/ask", {"id": "1" * 24, "to": PHONE.hash, "body": "QUJD", "ttl": 5}, HOME)
        t.join(3)
        self.assertEqual(len(result[0][1]["items"]), 1)


if __name__ == "__main__":
    unittest.main()
