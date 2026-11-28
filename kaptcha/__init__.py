"""Kaptcha — a text-first CAPTCHA by Anticloud.

Design goals
------------
* No images, no audio dependency, screen-reader friendly.
* Human-trivial, script-expensive: a short language task plus a proof-of-work
  nonce that a headless browser must actually compute.
* Single-use, time-boxed challenges and HMAC-signed tickets, so a solved
  challenge cannot be replayed or forged.
* Small, dependency-free core (stdlib only) that can be embedded in any Python
  service or run as the standalone origin in ``kaptcha/server.py``.

Apache License 2.0. See LICENSE.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import random
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass

__version__ = "1.0.0"
__all__ = ["Kaptcha", "Challenge", "Ticket", "KaptchaError"]

DEFAULT_TTL = 180
TICKET_TTL = 600
DEFAULT_BITS = 14
MAX_BITS = 20
MIN_BITS = 8


class KaptchaError(Exception):
    """Raised for invalid, expired or replayed challenges and tickets."""


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _norm(answer: str) -> str:
    return " ".join(str(answer or "").strip().lower().split())


def _answer_hash(answer: str) -> str:
    return hashlib.sha256(_norm(answer).encode("utf-8")).hexdigest()


def _leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits


# --- challenge templates -------------------------------------------------
# Each template returns (prompt, answer). They are deliberately diverse so a
# regex tuned to one shape does not generalise, while every prompt is plain
# text a person can read in one line.
WORDS = ("amber", "harbor", "lantern", "meadow", "silver", "cobalt", "willow",
         "granite", "orchid", "pepper", "saffron", "tundra", "velvet", "walnut",
         "cinder", "dahlia", "ember", "fjord", "garnet", "hazel", "indigo",
         "juniper", "kestrel", "lilac", "marble", "nectar", "onyx", "pewter",
         "quartz", "rowan", "sage", "thistle", "umber", "violet", "wren",
         "yarrow", "zephyr", "birch", "cedar", "flint", "glade", "heron")
COLOURS = ("copper", "crimson", "teal", "ochre", "ivory", "maroon")


def _t_word_position(rng: random.Random):
    words = rng.sample(WORDS, 5)
    pos = rng.randint(2, 5)
    prompt = ("Type the %s word of: %s"
              % (("second", "third", "fourth", "fifth")[pos - 2],
                 " ".join(words)))
    return prompt, words[pos - 1]


def _t_arithmetic(rng: random.Random):
    a = rng.randint(11, 39)
    b = rng.randint(3, 19)
    op = rng.choice(("+", "-"))
    if op == "+":
        return "What is %d plus %d? Answer with the number only." % (a, b), str(a + b)
    if a < b:
        a, b = b, a
    return "What is %d minus %d? Answer with the number only." % (a, b), str(a - b)


def _t_odd_one_out(rng: random.Random):
    colour = rng.choice(COLOURS)
    others = rng.sample([w for w in WORDS if w not in COLOURS], 2)
    items = [colour] + others
    rng.shuffle(items)
    return ("Type the colour in this list: %s" % ", ".join(items)), colour


def _t_reverse(rng: random.Random):
    word = rng.choice([w for w in WORDS if len(w) <= 6])
    return "Type this word backwards: %s" % word, word[::-1]


def _t_sort(rng: random.Random):
    nums = rng.sample(range(10, 99), 3)
    order = rng.choice(("smallest", "largest"))
    answer = str(min(nums) if order == "smallest" else max(nums))
    return ("Of these numbers, type the %s: %d, %d, %d"
            % (order, nums[0], nums[1], nums[2])), answer


TEMPLATES = (_t_word_position, _t_arithmetic, _t_odd_one_out, _t_reverse,
             _t_sort)


@dataclass
class Challenge:
    id: str
    prompt: str
    bits: int
    issued_at: int
    expires_at: int
    answer_hash: str

    def public(self) -> dict:
        return {"id": self.id, "prompt": self.prompt, "pow_bits": self.bits,
                "issued_at": self.issued_at, "expires_at": self.expires_at}


@dataclass
class Ticket:
    token: str
    expires_at: int
    jti: str


class Kaptcha:
    """Issue and verify text challenges.

    ``db`` is a path to a SQLite file (shared by every worker). Challenges are
    single-use: a successful solve marks the row used, and a failed or expired
    challenge cannot be redeemed. ``secret`` signs tickets; keep it stable
    across restarts or outstanding tickets stop verifying.
    """

    def __init__(self, db: str | None = None, secret: str | bytes | None = None,
                 ttl: int = DEFAULT_TTL, ticket_ttl: int = TICKET_TTL,
                 bits: int = DEFAULT_BITS):
        self.ttl = max(30, int(ttl))
        self.ticket_ttl = max(60, int(ticket_ttl))
        self.bits = max(MIN_BITS, min(int(bits), MAX_BITS))
        self.secret = self._load_secret(secret)
        self.db = db or os.environ.get("KAPTCHA_DB", "/var/lib/kaptcha/kaptcha.db")
        parent = os.path.dirname(self.db)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    # -- setup ----------------------------------------------------------
    @staticmethod
    def _load_secret(secret) -> bytes:
        if isinstance(secret, bytes) and secret:
            return secret
        if isinstance(secret, str) and secret:
            return secret.encode("utf-8")
        env = os.environ.get("KAPTCHA_SECRET")
        if env:
            return env.encode("utf-8")
        path = os.environ.get("KAPTCHA_SECRET_FILE", "/root/.kaptcha_secret")
        try:
            with open(path, "rb") as fh:
                data = fh.read().strip()
            if data:
                return data
        except OSError:
            pass
        data = secrets.token_hex(32).encode("ascii")
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
        except OSError:
            pass
        return data

    def _connect(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db, timeout=30)
        c.execute("pragma journal_mode=WAL")
        c.execute("pragma synchronous=NORMAL")
        c.execute("pragma busy_timeout=30000")
        return c

    def _init_db(self) -> None:
        with self._lock:
            c = self._connect()
            try:
                c.executescript("""
                create table if not exists challenges (
                    id text primary key,
                    prompt text not null,
                    answer_hash text not null,
                    bits integer not null,
                    issued_at integer not null,
                    expires_at integer not null,
                    used integer not null default 0,
                    solved_at integer
                );
                create index if not exists challenges_expires
                    on challenges(expires_at);
                create table if not exists tickets (
                    jti text primary key,
                    issued_at integer not null,
                    expires_at integer not null,
                    ip_hash text
                );
                create index if not exists tickets_expires
                    on tickets(expires_at);
                """)
                c.commit()
            finally:
                c.close()

    # -- issuing --------------------------------------------------------
    def new_challenge(self, bits: int | None = None, prompt: str | None = None,
                      answer: str | None = None) -> Challenge:
        """Issue a challenge.

        ``prompt``/``answer`` are an integration and test hook; leave them
        unset to draw a random template.
        """
        if answer is not None:
            prompt = prompt or "Type the answer"
        else:
            rng = random.SystemRandom()
            prompt, answer = rng.choice(TEMPLATES)(rng)
        now = int(time.time())
        cid = secrets.token_hex(12)
        level = max(MIN_BITS, min(int(bits if bits is not None else self.bits),
                                  MAX_BITS))
        ch = Challenge(id=cid, prompt=prompt, bits=level, issued_at=now,
                       expires_at=now + self.ttl, answer_hash=_answer_hash(answer))
        with self._lock:
            c = self._connect()
            try:
                c.execute(
                    "insert into challenges(id,prompt,answer_hash,bits,"
                    "issued_at,expires_at) values(?,?,?,?,?,?)",
                    (ch.id, ch.prompt, ch.answer_hash, ch.bits, ch.issued_at,
                     ch.expires_at))
                c.commit()
            finally:
                c.close()
        return ch

    # -- solving --------------------------------------------------------
    def solve(self, challenge_id: str, answer: str, nonce: str,
              ip: str | None = None) -> Ticket:
        """Verify answer + proof of work and return a signed ticket."""
        now = int(time.time())
        with self._lock:
            c = self._connect()
            try:
                row = c.execute(
                    "select answer_hash,bits,expires_at,used from challenges "
                    "where id=?", (challenge_id,)).fetchone()
                if not row:
                    raise KaptchaError("unknown challenge")
                answer_hash, bits, expires_at, used = row
                if used:
                    raise KaptchaError("challenge already used")
                if now > int(expires_at):
                    raise KaptchaError("challenge expired")
                if not hmac.compare_digest(str(answer_hash),
                                           _answer_hash(answer)):
                    raise KaptchaError("wrong answer")
                if not self._pow_ok(challenge_id, str(answer_hash), str(bits),
                                    nonce):
                    raise KaptchaError("proof of work not met")
                cur = c.execute(
                    "update challenges set used=1, solved_at=? "
                    "where id=? and used=0", (now, challenge_id))
                if cur.rowcount != 1:
                    raise KaptchaError("challenge already used")
                jti = secrets.token_hex(16)
                exp = now + self.ticket_ttl
                c.execute("insert into tickets(jti,issued_at,expires_at,ip_hash) "
                          "values(?,?,?,?)",
                          (jti, now, exp, self._ip_hash(ip)))
                c.commit()
            finally:
                c.close()
        return Ticket(token=self._sign(jti, exp), expires_at=exp, jti=jti)

    @staticmethod
    def _pow_ok(cid: str, answer_hash: str, bits: str, nonce: str) -> bool:
        seed = ("%s:%s:%s" % (cid, answer_hash, nonce)).encode("utf-8")
        return _leading_zero_bits(hashlib.sha256(seed).digest()) >= int(bits)

    # -- tickets --------------------------------------------------------
    def _sign(self, jti: str, exp: int) -> str:
        body = _b64(json.dumps({"jti": jti, "exp": exp},
                               separators=(",", ":")).encode("utf-8"))
        mac = hmac.new(self.secret, body.encode("ascii"), hashlib.sha256).digest()
        return body + "." + _b64(mac)

    def verify(self, token: str, consume: bool = False,
               ip: str | None = None) -> bool:
        try:
            body, mac = str(token or "").split(".", 1)
        except ValueError:
            return False
        want = hmac.new(self.secret, body.encode("ascii"),
                        hashlib.sha256).digest()
        try:
            got = _unb64(mac)
        except Exception:  # noqa: BLE001
            return False
        if not hmac.compare_digest(want, got):
            return False
        try:
            payload = json.loads(_unb64(body).decode("utf-8"))
            jti = str(payload["jti"])
            exp = int(payload["exp"])
        except Exception:  # noqa: BLE001
            return False
        if exp < int(time.time()):
            return False
        c = self._connect()
        try:
            row = c.execute("select expires_at,ip_hash from tickets where jti=?",
                            (jti,)).fetchone()
            if not row or int(row[0]) < int(time.time()):
                return False
            if ip is not None and row[1] and row[1] != self._ip_hash(ip):
                return False
            if consume:
                c.execute("delete from tickets where jti=?", (jti,))
                c.commit()
            return True
        finally:
            c.close()

    @staticmethod
    def _ip_hash(ip: str | None) -> str | None:
        if not ip:
            return None
        return hashlib.sha256(("kaptcha:" + ip).encode("utf-8")).hexdigest()[:32]

    # -- housekeeping ---------------------------------------------------
    def purge(self, horizon: int = 86400) -> int:
        """Delete challenges and tickets older than ``horizon`` seconds."""
        cutoff = int(time.time()) - max(300, int(horizon))
        with self._lock:
            c = self._connect()
            try:
                a = c.execute("delete from challenges where expires_at<?",
                              (cutoff,)).rowcount
                b = c.execute("delete from tickets where expires_at<?",
                              (cutoff,)).rowcount
                c.commit()
                return int(a) + int(b)
            finally:
                c.close()

    def stats(self) -> dict:
        c = self._connect()
        try:
            now = int(time.time())
            issued = c.execute("select count(*) from challenges").fetchone()[0]
            solved = c.execute(
                "select count(*) from challenges where used=1").fetchone()[0]
            live = c.execute(
                "select count(*) from challenges where used=0 and expires_at>?",
                (now,)).fetchone()[0]
            tickets = c.execute(
                "select count(*) from tickets where expires_at>?",
                (now,)).fetchone()[0]
            return {"issued": issued, "solved": solved, "live": live,
                    "active_tickets": tickets, "version": __version__}
        finally:
            c.close()
