"""Request/reply envelope on top of wire: timestamp + nonce, replay and staleness checks.

Sender (client side):   nonce, sealed = Sender(keys).request({"op": "ping"})
                        answer = Sender(keys).read_reply(nonce, reply_sealed)
Receiver (home side):   req = Receiver(profile, directory).open(who_hash, sealed)
                        reply = req.reply({"ok": True})

Every refusal is a Refused with a short `reason`:
  unknown_sender, broken, malformed, stale, replay
"""
import math
import time
import uuid

from .wire import Broken


class Refused(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class Sender:
    def __init__(self, keys, clock=time.time):
        self.keys, self.clock = keys, clock

    def request(self, op, nonce=None):
        """Returns (nonce, sealed). `nonce` is for tests; normally leave it out."""
        nonce = nonce or uuid.uuid4().hex
        body = {**op, "ts": self.clock(), "nonce": nonce}
        return nonce, self.keys.seal(body, self.keys.profile.request_about)

    def read_reply(self, nonce, sealed):
        return self.keys.open(sealed, self.keys.profile.reply_about(nonce))


class Request:
    def __init__(self, keys, body, nonce):
        self.keys, self.body, self.nonce = keys, body, nonce

    def reply(self, answer):
        return self.keys.seal(answer, self.keys.profile.reply_about(self.nonce))


def _is_time(value):
    """A plain finite number. NaN would pass every "too old?" comparison; a huge int cannot be compared to a float."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


class Receiver:
    """directory: {sender hash (Keys.hash): Keys}. max_age: allowed clock gap in seconds."""

    def __init__(self, profile, directory, max_age=30, clock=time.time):
        self.profile, self.directory, self.max_age, self.clock = profile, directory, max_age, clock
        self.used = {}
        # Nonces are kept in memory only. Notes written before this receiver started are refused,
        # so restarting it cannot make an already used note acceptable again.
        self.started = clock()

    def open(self, who, sealed):
        keys = self.directory.get(who)
        if keys is None:
            raise Refused("unknown_sender")
        try:
            body = keys.open(sealed, self.profile.request_about)
        except Broken:
            raise Refused("broken") from None
        nonce, ts = body.get("nonce"), body.get("ts")
        if not isinstance(nonce, str) or not 8 <= len(nonce) <= 64 or not _is_time(ts):
            raise Refused("malformed")
        now = self.clock()
        self.used = {n: t for n, t in self.used.items() if t > now}
        if abs(now - ts) > self.max_age or ts < self.started:
            raise Refused("stale")
        if nonce in self.used:
            raise Refused("replay")
        # A nonce is remembered for as long as a note with it could still look fresh.
        self.used[nonce] = now + 2 * self.max_age
        return Request(keys, body, nonce)
