#!/usr/bin/env python3
"""Minimal Kaptcha client: fetch a challenge, answer it, compute the work, verify.

This is what a server-side integration or a test harness does when it is not a
browser. It understands every bundled prompt template.

Usage:
  python3 examples/solve.py [base-url]
  python3 examples/solve.py https://kaptcha.go-v.org
"""
from __future__ import annotations

import hashlib
import json
import sys
import urllib.request

BASE = (sys.argv[1] if len(sys.argv) > 1 else "https://kaptcha.go-v.org").rstrip("/")
COLOURS = {"copper", "crimson", "teal", "ochre", "ivory", "maroon"}
ORD = {"second": 2, "third": 3, "fourth": 4, "fifth": 5}


def post(path: str, payload: dict) -> dict:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        BASE + path, data=data, method="POST",
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return json.loads(e.read().decode() or "{}")


def get(path: str) -> dict:
    with urllib.request.urlopen(BASE + path, timeout=20) as r:
        return json.load(r)


def answer_for(prompt: str) -> str:
    low = prompt.lower()
    if low.startswith("type the ") and " word of: " in prompt:
        ord_word, rest = prompt[len("Type the "):].split(" word of: ", 1)
        words = rest.split()
        return words[ORD[ord_word.strip()] - 1]
    if low.startswith("what is "):
        body = prompt[len("What is "):].replace(
            " Answer with the number only.", "").rstrip("?")
        a, op, b = body.split()
        a, b = int(a), int(b)
        return str(a + b if op.lower().startswith(("+", "plus")) else a - b)
    if low.startswith("type the colour in this list:"):
        items = prompt.split(":", 1)[1].replace(",", " ").split()
        return next(w for w in items if w.lower() in COLOURS)
    if low.startswith("type this word backwards:"):
        return prompt.split(":", 1)[1].strip()[::-1]
    if low.startswith("of these numbers"):
        order = "smallest" if "smallest" in low else "largest"
        nums = [int(x) for x in prompt.split(":", 1)[1].replace(",", " ").split()]
        return str(min(nums) if order == "smallest" else max(nums))
    raise SystemExit("unknown prompt: %r" % prompt)


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits


def main() -> int:
    ch = get("/api/v1/challenge")
    answer = answer_for(ch["prompt"])
    answer_hash = hashlib.sha256(
        " ".join(answer.strip().lower().split()).encode()).hexdigest()
    seed = "%s:%s:" % (ch["id"], answer_hash)
    nonce = 0
    while leading_zero_bits(hashlib.sha256((seed + str(nonce)).encode()).digest()) \
            < ch["pow_bits"]:
        nonce += 1
    solved = post("/api/v1/solve", {"id": ch["id"], "answer": answer,
                                    "nonce": str(nonce)})
    if not solved.get("ok"):
        print("solve failed:", solved)
        return 1
    print("challenge:", ch["prompt"])
    print("answer:", answer, "nonce:", nonce, "bits:", ch["pow_bits"])
    print("ticket:", solved["ticket"][:32] + "…")
    verified = post("/api/v1/verify", {"ticket": solved["ticket"],
                                       "consume": True})
    print("verify:", verified)
    return 0 if verified.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
