"""In-memory relay (standard library only).

Passes sealed notes from clients to one "home" machine and returns the home's answer in
the same HTTP request. The relay cannot read the notes (AES-GCM) and stores nothing on disk.
A note the home never picks up is dropped, so it can never fire late.

  client -> POST /v1/call    {"body": sealed}                 -> {"body": sealed reply}
  home   -> POST /v1/next    {"clients": [hash, ...]}         -> 204 or {"id","who","body"}
  home   -> POST /v1/reply   {"id","body","clients": [...]}
  home   -> POST /v1/ask     {"id","to","body","ttl"}         held in memory until the client fetches it or ttl ends
  home   -> POST /v1/drop    {"id"}
  client -> POST /v1/pending {"have": n, "wait": s}           long-poll for held asks

Auth: "Authorization: Bearer <43-char token>". The relay keeps only SHA-256(token). The home
is the single hash given in the config; the home tells the relay which client hashes are allowed.

  python -m sealed_relay.relay --port 19321 --config relay.json     {"home_sha256": "<64 hex>"}
"""
import argparse
import collections
import hashlib
import hmac
import json
import re
import secrets
import socket
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


@dataclass(frozen=True)
class Limits:
    max_body: int = 16 * 1024        # client-facing routes
    big_body: int = 512 * 1024       # /v1/ask and /v1/reply, home key only (e.g. attachments)
    hold: float = 25                 # s the home's "anything new?" request is held
    answer: float = 9                # s a client waits for the home's answer
    alive: float = 5                 # s the home counts as online after its last request
    drain: int = 64 * 1024           # most we read-and-discard when refusing (see Handler.refuse)
    drain_seconds: float = 1         # longest we spend draining
    max_queue: int = 8
    ask_hold: float = 25             # longest long-poll for held asks
    ask_life: float = 120            # longest an ask is held
    max_asks: int = 4                # held asks per client
    max_poll: int = 4                # simultaneous polls per client


TOKEN = re.compile(r"Bearer ([A-Za-z0-9_-]{43})")
HASH = re.compile(r"[0-9a-f]{64}")
ASK_ID = re.compile(r"[0-9a-f]{24}")


class Problem(Exception):
    def __init__(self, status, error):
        super().__init__(error)
        self.status, self.error = status, error


class Call:
    def __init__(self, who, body):
        self.id, self.who, self.body = secrets.token_hex(12), who, body
        self.done, self.reply = False, None


class Hub:
    def __init__(self, home_sha256, limits=None, clock=time.monotonic):
        if not HASH.fullmatch(home_sha256):
            raise ValueError("home_sha256 must be 64 lowercase hex chars")
        self.home, self.limits, self.clock = home_sha256, limits or Limits(), clock
        self.cond = threading.Condition()
        self.clients = set()
        self.queue = collections.deque()
        self.sent = {}
        self.turn = 0          # number of the latest "next" request; an older, dropped one must not steal a note
        self.waiting = False
        self.seen = None
        self.asks = {}                          # client hash -> {ask id: (sealed, expiry)}  (memory only)
        self.version = collections.Counter()    # client hash -> times its ask list changed
        self.polls = collections.Counter()

    def online(self):
        return self.waiting or (self.seen is not None and self.clock() - self.seen < self.limits.alive)

    def _known(self, clients):
        """Replace the allowed-client list; asks held for clients no longer known are dropped."""
        self.clients = clients
        for who in [w for w in self.asks if w not in clients]:
            del self.asks[who]

    def next(self, clients):
        end = self.clock() + self.limits.hold
        with self.cond:
            self.turn += 1
            mine = self.turn
            self._known(clients)
            self.waiting = True
            self.cond.notify_all()
            try:
                while mine == self.turn:
                    if self.queue:
                        call = self.queue.popleft()
                        self.sent[call.id] = call
                        return call
                    left = end - self.clock()
                    if left <= 0:
                        return None
                    self.cond.wait(left)
                return None
            finally:
                if mine == self.turn:
                    self.waiting = False
                    self.seen = self.clock()

    def answer(self, call_id, body, clients):
        with self.cond:
            self.seen = self.clock()
            self._known(clients)
            call = self.sent.get(call_id)
            if call:
                call.done, call.reply = True, body
                self.cond.notify_all()

    def call(self, who, body):
        end = self.clock() + self.limits.answer
        with self.cond:
            if not self.online():
                raise Problem(503, "home_offline")
            if who not in self.clients:
                raise Problem(401, "unknown_client")
            if len(self.queue) >= self.limits.max_queue:
                raise Problem(429, "busy")
            call = Call(who, body)
            self.queue.append(call)
            self.cond.notify_all()
            try:
                while not call.done:
                    left = end - self.clock()
                    if left <= 0:
                        break
                    self.cond.wait(left)
                if call.done:
                    if not call.reply:
                        raise Problem(409, "rejected")
                    return call.reply
                if call in self.queue:       # never picked up = certainly not acted on
                    self.queue.remove(call)
                    raise Problem(503, "home_offline")
                raise Problem(504, "no_answer")
            finally:
                self.sent.pop(call.id, None)

    # ---- asks: the home posts, the client fetches. Content is sealed; the relay cannot read it.
    def _prune(self, who, now):
        items = self.asks.get(who, {})
        gone = [k for k, (_, end) in items.items() if end <= now]
        for k in gone:
            del items[k]
        if gone:
            self.version[who] += 1
        return items

    def ask(self, ask_id, to, body, ttl):
        with self.cond:
            if to not in self.clients:
                raise Problem(409, "unknown_client")
            items = self.asks.setdefault(to, {})
            self._prune(to, self.clock())
            if ask_id in items:
                raise Problem(409, "duplicate")
            if len(items) >= self.limits.max_asks:
                raise Problem(429, "busy")
            items[ask_id] = (body, self.clock() + min(ttl, self.limits.ask_life))
            self.version[to] += 1
            self.cond.notify_all()

    def drop(self, ask_id):
        with self.cond:
            for who, items in self.asks.items():
                if items.pop(ask_id, None) is not None:
                    self.version[who] += 1
                    self.cond.notify_all()

    def pending(self, who, have, wait):
        """If `have` differs from the current version answer now; otherwise wait (up to ask_hold) for a change."""
        end = self.clock() + min(wait, self.limits.ask_hold)
        with self.cond:
            if who not in self.clients:
                raise Problem(401, "unknown_client")
            if self.polls[who] >= self.limits.max_poll:
                raise Problem(429, "busy")
            self.polls[who] += 1
            try:
                while True:
                    now = self.clock()
                    items = self._prune(who, now)
                    if self.version[who] != have or now >= end:
                        return {"version": self.version[who],
                                "items": [{"id": k, "body": b, "left": round(e - now, 1)} for k, (b, e) in items.items()]}
                    soonest = min([e for _, e in items.values()] + [end])
                    self.cond.wait(max(soonest - now, 0.01))
            finally:
                self.polls[who] -= 1


class Handler(BaseHTTPRequestHandler):
    server_version = "relay"
    sys_version = ""
    timeout = 60

    def log_message(self, *args):
        pass

    def send(self, status, data=None):
        raw = b"" if data is None else json.dumps(data).encode("ascii")
        self.send_response(status)
        if raw:
            self.send_header("Content-Type", "application/json")
        if status != 204:
            self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def read(self, limit):
        size = self.headers.get("Content-Length", "")
        if not re.fullmatch(r"[0-9]{1,7}", size) or int(size) > limit:
            raise Problem(413, "size")
        self.unread = 0
        try:
            data = json.loads(self.rfile.read(int(size)))
        except (ValueError, RecursionError):        # RecursionError: absurdly nested JSON
            raise Problem(400, "json") from None
        if not isinstance(data, dict):
            raise Problem(400, "json")
        return data

    def refuse(self, status, error):
        """Send the refusal first, then read and discard what is still unread for at most
        `drain_seconds` / `drain` bytes before closing. If we closed without reading, the
        sender could see a connection error instead of our refusal; if we read without
        limit, a request that only claims a huge size would tie this thread up."""
        limits = self.server.hub.limits
        self.send(status, {"error": error})
        self.close_connection = True
        left, self.unread = min(self.unread, limits.drain), 0
        if not left:
            return
        self.wfile.flush()
        self.connection.shutdown(socket.SHUT_WR)
        self.connection.settimeout(limits.drain_seconds)
        end = time.monotonic() + limits.drain_seconds
        while left > 0 and time.monotonic() < end:
            got = self.rfile.read1(min(left, 8192))
            if not got:
                break
            left -= len(got)

    @staticmethod
    def sealed(data, allow_empty=False):
        body = data.get("body", "")
        if not isinstance(body, str) or not (body or allow_empty) or not re.fullmatch(r"[A-Za-z0-9+/=]*", body):
            raise Problem(400, "body")
        return body

    @staticmethod
    def client_list(data):
        value = data.get("clients")
        if not isinstance(value, list) or len(value) > 8 or not all(isinstance(v, str) and HASH.fullmatch(v) for v in value):
            raise Problem(400, "clients")
        return set(value)

    @staticmethod
    def number(data, key, low, high, default, whole=False):
        value = data.get(key, default)
        kinds = int if whole else (int, float)
        if isinstance(value, bool) or not isinstance(value, kinds) or not low <= value <= high:
            raise Problem(400, key)
        return value

    @staticmethod
    def text(data, key, pattern):
        value = data.get(key)
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise Problem(400, key)
        return value

    def do_POST(self):
        hub = self.server.hub
        limits = hub.limits
        size = self.headers.get("Content-Length", "")
        self.unread = int(size) if re.fullmatch(r"[0-9]{1,7}", size) else 0
        try:
            found = TOKEN.fullmatch(self.headers.get("Authorization", ""))
            if not found:
                raise Problem(401, "token")
            who = hashlib.sha256(found.group(1).encode("ascii")).hexdigest()
            big = self.path in ("/v1/ask", "/v1/reply") and hmac.compare_digest(who, hub.home)
            data = self.read(limits.big_body if big else limits.max_body)   # unknown callers always get the small limit
            if self.path == "/v1/call":
                return self.send(200, {"body": hub.call(who, self.sealed(data))})
            if self.path == "/v1/pending":
                have = self.number(data, "have", -1, 2 ** 31, -1, whole=True)
                return self.send(200, hub.pending(who, have, self.number(data, "wait", 0, 60, 0)))
            if self.path not in ("/v1/next", "/v1/reply", "/v1/ask", "/v1/drop"):
                raise Problem(404, "path")
            if not hmac.compare_digest(who, hub.home):
                raise Problem(401, "unknown_home")
            if self.path == "/v1/ask":
                hub.ask(self.text(data, "id", ASK_ID), self.text(data, "to", HASH), self.sealed(data),
                        self.number(data, "ttl", 1, limits.ask_life, limits.ask_life))
                return self.send(200, {})
            if self.path == "/v1/drop":
                hub.drop(self.text(data, "id", ASK_ID))
                return self.send(200, {})
            clients = self.client_list(data)
            if self.path == "/v1/reply":
                hub.answer(str(data.get("id", "")), self.sealed(data, allow_empty=True), clients)
                return self.send(200, {})
            call = hub.next(clients)
            if call is None:
                return self.send(204)
            return self.send(200, {"id": call.id, "who": call.who, "body": call.body})
        except Problem as p:
            try:
                self.refuse(p.status, p.error)
            except OSError:             # sender hung up first, or timed out
                self.close_connection = True
        except (ConnectionError, TimeoutError):
            self.close_connection = True


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port, home_sha256, limits=None, clock=time.monotonic, host="127.0.0.1"):
        super().__init__((host, port), Handler)
        self.hub = Hub(home_sha256, limits, clock)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=19321)
    ap.add_argument("--config", required=True)
    a = ap.parse_args()
    with open(a.config, encoding="utf-8") as f:
        conf = json.load(f)
    Server(a.port, conf["home_sha256"]).serve_forever()


if __name__ == "__main__":
    main()
