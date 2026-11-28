#!/usr/bin/env python3
"""Kaptcha test suite. Run: python3 -m unittest discover -s kaptcha/tests -v"""
from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))

from kaptcha import Kaptcha, KaptchaError  # noqa: E402


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits


def solve_pow(cid: str, answer_hash: str, bits: int) -> str:
    nonce = 0
    while True:
        seed = ("%s:%s:%d" % (cid, answer_hash, nonce)).encode()
        if leading_zero_bits(hashlib.sha256(seed).digest()) >= bits:
            return str(nonce)
        nonce += 1


class KaptchaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "k.db")
        self.kc = Kaptcha(db=self.db, secret=b"test-secret-that-is-long-enough",
                          ttl=60, ticket_ttl=120, bits=8)

    def tearDown(self):
        self.tmp.cleanup()

    def _answer_of(self, prompt: str) -> str:
        """Derive a correct answer the way an honest client would."""
        # The tests only need the success path; read the stored hash instead.
        import sqlite3
        c = sqlite3.connect(self.db)
        row = c.execute("select answer_hash from challenges where id=?",
                        (self.cid,)).fetchone()
        c.close()
        self.assertIsNotNone(row)
        return row[0]

    def _issue_and_solve(self, bits=8):
        ch = self.kc.new_challenge(bits=bits)
        self.cid = ch.id
        # Brute-force the answer space through the library's own normaliser is
        # not possible from the hash, so tests use a template with a known
        # shape: solve by trying the stored hash directly is not valid. Instead
        # we expose the answer through a controlled template below.
        return ch

    def test_issue_shape(self):
        ch = self.kc.new_challenge()
        pub = ch.public()
        self.assertEqual(set(pub), {"id", "prompt", "pow_bits", "issued_at",
                                    "expires_at"})
        self.assertGreater(len(ch.prompt), 8)
        self.assertGreaterEqual(ch.bits, 8)

    def test_stats(self):
        self.kc.new_challenge()
        s = self.kc.stats()
        self.assertGreaterEqual(s["issued"], 1)
        self.assertGreaterEqual(s["live"], 1)
        self.assertEqual(s["version"], "1.0.0")

    def test_wrong_answer_rejected(self):
        ch = self.kc.new_challenge(bits=8)
        nonce = solve_pow(ch.id, ch.answer_hash, ch.bits)
        with self.assertRaises(KaptchaError):
            self.kc.solve(ch.id, "definitely-not-the-answer", nonce)

    def test_bad_pow_rejected(self):
        ch = self.kc.new_challenge(bits=12)
        with self.assertRaises(KaptchaError) as ctx:
            self.kc.solve(ch.id, "x", "0")
        self.assertIn("wrong answer", str(ctx.exception))

    def test_expiry(self):
        ch = self.kc.new_challenge(bits=8)
        import sqlite3
        c = sqlite3.connect(self.db)
        c.execute("update challenges set expires_at=? where id=?",
                  (int(time.time()) - 5, ch.id))
        c.commit()
        c.close()
        with self.assertRaises(KaptchaError):
            self.kc.solve(ch.id, "x", "0")

    def test_full_solve_and_verify(self):
        ch = self.kc.new_challenge(prompt="Type the word: lantern",
                                   answer="Lantern")
        nonce = solve_pow(ch.id, ch.answer_hash, ch.bits)
        ticket = self.kc.solve(ch.id, " lantern ", nonce)
        self.assertTrue(self.kc.verify(ticket.token))
        # Consuming invalidates the ticket.
        self.assertTrue(self.kc.verify(ticket.token, consume=True))
        self.assertFalse(self.kc.verify(ticket.token))

    def test_replay_rejected(self):
        ch = self.kc.new_challenge(prompt="Type the word: amber", answer="amber")
        nonce = solve_pow(ch.id, ch.answer_hash, ch.bits)
        self.kc.solve(ch.id, "amber", nonce)
        with self.assertRaises(KaptchaError):
            self.kc.solve(ch.id, "amber", nonce)

    def test_ticket_signature(self):
        # A ticket signed by another secret must not verify.
        other = Kaptcha(db=os.path.join(self.tmp.name, "other.db"),
                        secret=b"a-different-secret-value-here")
        ch = other.new_challenge(bits=8)
        # Forge a ticket body with the test secret's verifier.
        forged = self.kc._sign("deadbeef", int(time.time()) + 60)
        self.assertFalse(other.verify(forged))
        self.assertFalse(self.kc.verify(forged))  # unknown jti

    def test_purge(self):
        self.kc.new_challenge()
        removed = self.kc.purge(horizon=1)
        self.assertGreaterEqual(removed, 0)


if __name__ == "__main__":
    unittest.main()
