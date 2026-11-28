# Kaptcha

A text-first CAPTCHA by Anticloud FZ LLE. Apache License 2.0.

Kaptcha replaces "click the traffic lights" with one readable line and a small
proof of work. It is built for accessibility, for bots that must pay a real CPU
cost, and for teams that do not want a third-party script on their login page.

## Why it is different

| | Image CAPTCHA | reCAPTCHA | Kaptcha |
|---|---|---|---|
| Works with a screen reader | No | Partly | Yes, plain text |
| Third-party requests | Often | Yes | None |
| Cost per solve | GPU farm | Free/paid tiers | One SHA-256 loop |
| Self-hostable | Rare | No | Yes, 1 file + SQLite |
| Licence | Varies | Proprietary | Apache 2.0 |

Kaptcha is not a replacement for rate limiting, WAF rules or account-level
abuse detection. It is the step that makes scripted form submission expensive
without asking a person to identify a bus.

## How it works

1. `GET /api/v1/challenge` returns `{id, prompt, pow_bits, expires_at}`.
2. The person answers the prompt. The client computes
   `sha256(id + ":" + sha256(answer) + ":" + nonce)` and searches for a nonce
   with `pow_bits` leading zero bits.
3. `POST /api/v1/solve` checks the answer, the work, the expiry and single use,
   then returns an HMAC-signed ticket.
4. Your server calls `POST /api/v1/verify` with the ticket before accepting the
   form. `consume: true` makes the ticket single-use.

Challenges expire after 30 seconds by default; tickets after 10 minutes.
Difficulty is 14 bits by default (~16k hashes, well under a second in a browser)
and can be raised to 20 bits for high-abuse endpoints.

## Run it

```bash
pip install -e .            # or just add the directory to PYTHONPATH
KAPTCHA_DB=/var/lib/kaptcha/kaptcha.db python3 -m kaptcha.server
# http://127.0.0.1:8944/      demo
# http://127.0.0.1:8944/docs  integration guide
```

Environment variables: `KAPTCHA_PORT`, `KAPTCHA_DB`, `KAPTCHA_SECRET` (or
`KAPTCHA_SECRET_FILE`, default `/root/.kaptcha_secret`), `KAPTCHA_RATE_CHALLENGE`,
`KAPTCHA_RATE_SOLVE`.

## Embed

```html
<div id="kaptcha"></div>
<script src="https://kaptcha.go-v.org/static/kaptcha.js"></script>
<script>
Kaptcha.mount(document.getElementById('kaptcha'), {
  onSolved: function (ticket) {
    document.querySelector('[name=kaptcha]').value = ticket;
  }
});
</script>
```

Server-side, before accepting the request:

```python
from kaptcha import Kaptcha
kc = Kaptcha(db="/var/lib/kaptcha/kaptcha.db")
if not kc.verify(form["kaptcha"], consume=True, ip=client_ip):
    raise PermissionError("captcha failed")
```

A working form that refuses to submit without a ticket is at
`https://kaptcha.go-v.org/form`; its handler is `POST /api/v1/demo-form`,
which verifies and consumes the ticket before accepting the fields.

## Library use

```python
from kaptcha import Kaptcha
kc = Kaptcha(db="kaptcha.db")
ch = kc.new_challenge()          # ch.prompt, ch.id, ch.bits
# ... client answers and computes the nonce ...
ticket = kc.solve(ch.id, answer, nonce, ip=ip)
assert kc.verify(ticket.token, consume=True, ip=ip)
```

## Security notes

* Tickets are HMAC-SHA256 over a JSON body and are checked against a ticket
  table, so a valid signature alone is not enough.
* Challenges are single-use and time-boxed in SQLite; a solved challenge cannot
  be replayed even across worker processes.
* Per-IP fixed-window limits apply to challenge and solve endpoints. Put a
  reverse proxy in front for TLS and for network-level limits.
* Proof of work is a cost multiplier, not a proof of humanity. Pair Kaptcha
  with rate limits, email/phone verification and account anomaly rules.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Nine tests cover issuing, a full solve, wrong answers, bad work, expiry,
replay, ticket forgery, consumption and purge.

## Commercial use

Apache 2.0 permits commercial use, modification and redistribution. Anticloud
offers a hosted endpoint at `https://kaptcha.go-v.org` and optional support;
self-hosting is free and requires no key.

Copyright 2026 Anticloud FZ LLE. Contact: ops@go-v.org
