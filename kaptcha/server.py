#!/usr/bin/env python3
"""Kaptcha origin — the standalone HTTP service for the Kaptcha library.

Endpoints
---------
GET  /                     human demo (mounts the JS widget)
GET  /docs                 integration guide + OpenAPI fragment
GET  /api/v1/challenge     issue a challenge  {"id","prompt","pow_bits",...}
POST /api/v1/solve         {"id","answer","nonce"} -> {"ok","ticket"}
POST /api/v1/verify        {"ticket"} -> {"ok"}
GET  /healthz              liveness + counters
GET  /metrics              JSON counters for dashboards
GET  /static/kaptcha.js    embeddable widget
GET  /robots.txt           crawl policy

Apache License 2.0. See ../LICENSE.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from kaptcha import Kaptcha, KaptchaError, __version__  # noqa: E402

PORT = int(os.environ.get("KAPTCHA_PORT", "8944"))
_HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.environ.get("KAPTCHA_STATIC") or os.path.join(
    os.path.dirname(_HERE), "static")
if not os.path.isdir(STATIC):
    STATIC = os.path.join(_HERE, "static")
CORS_ORIGINS = "*"
RATE_WINDOW = 60
RATE_CHALLENGE = int(os.environ.get("KAPTCHA_RATE_CHALLENGE", "40"))
RATE_SOLVE = int(os.environ.get("KAPTCHA_RATE_SOLVE", "40"))

KC = Kaptcha()
_LOCK = threading.Lock()
_BUCKETS: dict[tuple[str, str], list] = {}


def client_ip(handler) -> str:
    fwd = handler.headers.get("X-Forwarded-For", "")
    if fwd:
        return fwd.split(",")[0].strip()
    return handler.client_address[0]


def take(ip: str, kind: str, limit: int) -> tuple[bool, int]:
    """Fixed-window counter. Returns (allowed, retry_after_seconds)."""
    now = int(time.time())
    key = (ip, kind)
    with _LOCK:
        start, count = _BUCKETS.get(key, (now, 0))
        if now - start >= RATE_WINDOW:
            start, count = now, 0
        count += 1
        _BUCKETS[key] = (start, count)
        if len(_BUCKETS) > 50000:
            for k in [k for k, v in _BUCKETS.items() if now - v[0] >= RATE_WINDOW]:
                _BUCKETS.pop(k, None)
    if count > limit:
        return False, max(1, RATE_WINDOW - (now - start))
    return True, 0


DEMO = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Kaptcha — text-first CAPTCHA</title>
<style>
:root{color-scheme:light dark;--bg:#0b0e14;--fg:#f5f7fb;--mut:#9aa4b2;--card:#141a24;--line:#253044;--accent:#3b82f6}
*{box-sizing:border-box}body{margin:0;font:16px/1.55 -apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",Roboto,sans-serif;background:radial-gradient(1200px 600px at 20% -10%,#16233a,var(--bg));color:var(--fg);min-height:100svh}
main{max-width:720px;margin:0 auto;padding:48px 20px 80px}
h1{font-size:clamp(28px,6vw,44px);letter-spacing:-.03em;margin:0 0 8px}
p.lede{color:var(--mut);margin:0 0 28px}
.card{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:22px;box-shadow:0 20px 60px rgba(0,0,0,.35)}
button{appearance:none;border:0;border-radius:12px;padding:12px 18px;font:inherit;font-weight:600;background:var(--accent);color:#fff;cursor:pointer}
button[disabled]{opacity:.55;cursor:progress}
input{width:100%;margin:12px 0;padding:12px 14px;border-radius:12px;border:1px solid var(--line);background:#0d1219;color:var(--fg);font:inherit}
.prompt{font-weight:600;font-size:18px}
.state{color:var(--mut);font-size:14px;margin-top:10px;min-height:20px}
.ok{color:#34d399}.bad{color:#f87171}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.92em}
</style></head><body><main>
<h1>Kaptcha</h1>
<p class="lede">A text-first CAPTCHA: read one line, answer it, and compute a small proof of work. No images, no audio, screen-reader friendly. Apache 2.0.</p>
<div class="card" id="kaptcha"></div>
<p class="state" id="st"></p>
<p style="color:var(--mut);margin-top:28px">API: <code>GET /api/v1/challenge</code> · <code>POST /api/v1/solve</code> · <code>POST /api/v1/verify</code></p>
</main>
<script src="/static/kaptcha.js"></script>
<script>
Kaptcha.mount(document.getElementById('kaptcha'), {
  endpoint: '',
  onSolved: function (t) {
    document.getElementById('st').className='state ok';
    document.getElementById('st').textContent='Solved. Ticket valid for 10 minutes: ' + t.slice(0,24) + '…';
  }
});
</script></body></html>
"""


FORM = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Kaptcha — form demo</title>
<style>
:root{color-scheme:dark;--bg:#0b0e14;--fg:#f5f7fb;--mut:#9aa4b2;--card:#141a24;--line:#253044;--accent:#3b82f6}
*{box-sizing:border-box}body{margin:0;font:16px/1.55 -apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:560px;margin:0 auto;padding:44px 20px}
h1{letter-spacing:-.03em;margin:0 0 6px}p.lede{color:var(--mut);margin:0 0 22px}
.card{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:20px}
label{display:block;font-size:13px;color:var(--mut);margin:14px 0 6px}
input{width:100%;padding:11px 13px;border-radius:11px;border:1px solid var(--line);background:#0d1219;color:var(--fg);font:inherit}
button{appearance:none;border:0;border-radius:11px;padding:12px 18px;font:inherit;font-weight:700;background:var(--accent);color:#fff;cursor:pointer;margin-top:18px}
button[disabled]{opacity:.55}.state{color:var(--mut);font-size:14px;margin-top:12px}
.ok{color:#34d399}.bad{color:#f87171}.prompt{font-weight:600}
</style></head><body><main>
<h1>Form demo</h1>
<p class="lede">A real form that refuses to submit without a Kaptcha ticket. The server verifies and consumes the ticket before it accepts the fields.</p>
<form class="card" id="f">
  <label for="name">Name</label><input id="name" name="name" required autocomplete="name">
  <label for="email">Email</label><input id="email" name="email" type="email" required autocomplete="email">
  <div id="kaptcha" style="margin-top:18px"></div>
  <button type="submit" id="send" disabled>Send</button>
  <p class="state" id="st" role="status" aria-live="polite"></p>
</form>
<p class="state"><a href="/docs" style="color:#7ab3ff">Integration docs</a> · <a href="/" style="color:#7ab3ff">Kaptcha home</a></p>
</main>
<script src="/static/kaptcha.js"></script>
<script>
var ticket = null, send = document.getElementById('send'), st = document.getElementById('st');
Kaptcha.mount(document.getElementById('kaptcha'), {onSolved: function (t) { ticket = t; send.disabled = false; }});
document.getElementById('f').addEventListener('submit', function (e) {
  e.preventDefault();
  if (!ticket) { st.className='state bad'; st.textContent='Solve the challenge first.'; return; }
  fetch('/api/v1/demo-form', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({name: document.getElementById('name').value,
                          email: document.getElementById('email').value, ticket: ticket})})
    .then(function (r) { return r.json(); })
    .then(function (d) {
      st.className = 'state ' + (d.ok ? 'ok' : 'bad');
      st.textContent = d.ok ? ('Accepted for ' + d.name + '. Ticket consumed.') : ('Rejected: ' + d.error);
    });
});
</script></body></html>
"""

DOCS = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Kaptcha docs</title>
<style>body{margin:0;font:16px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#0b0e14;color:#e8edf5}
main{max-width:820px;margin:0 auto;padding:48px 20px 90px}h1,h2{letter-spacing:-.02em}
pre{background:#111823;border:1px solid #22304a;border-radius:12px;padding:16px;overflow:auto;font-size:14px}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}p{color:#b9c3d1}a{color:#7ab3ff}</style></head><body><main>
<h1>Kaptcha docs</h1>
<p>One text prompt plus a SHA-256 proof of work. Issue a challenge, solve it, receive a signed ticket, verify the ticket server-side. Tickets are single-use when consumed.</p>
<h2>1. Issue</h2><pre>GET /api/v1/challenge?bits=14
{"id":"…","prompt":"Type the third word of: …","pow_bits":14,"expires_at":1790000000}</pre>
<h2>2. Solve</h2><pre>POST /api/v1/solve
{"id":"…","answer":"lantern","nonce":"481923"}
{ "ok": true, "ticket": "eyJ…​.…", "expires_at": 1790000600 }</pre>
<p>The nonce must satisfy <code>sha256(id + ":" + sha256(answer) + ":" + nonce)</code> with at least <code>pow_bits</code> leading zero bits. The bundled widget does this in a Web Worker.</p>
<h2>3. Verify server-side</h2><pre>POST /api/v1/verify
{"ticket":"…","consume":true}
{"ok": true}</pre>
<h2>Embed</h2><pre>&lt;div id="kaptcha"&gt;&lt;/div&gt;
&lt;script src="https://kaptcha.go-v.org/static/kaptcha.js"&gt;&lt;/script&gt;
&lt;script&gt;Kaptcha.mount(document.getElementById('kaptcha'), {
  onSolved: function (ticket) { document.querySelector('[name=token]').value = ticket; }
});&lt;/script&gt;</pre>
<h2>Limits</h2>
<p>30-second challenge lifetime, 10-minute ticket lifetime, per-IP request limits, single use. Difficulty adapts from 8 to 20 bits. No images, no third-party scripts, no cookies.</p>
<p><a href="/">Back to the demo</a></p>
</main></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "kaptcha/" + __version__

    def log_message(self, fmt, *args):  # keep the origin quiet under load
        pass

    # -- helpers --------------------------------------------------------
    def _send(self, status: int, body: bytes, ctype: str,
              extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", CORS_ORIGINS)
        self.send_header("Connection", "close")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def json(self, status: int, obj: dict, extra: dict | None = None) -> None:
        self._send(status, json.dumps(obj).encode("utf-8"),
                   "application/json; charset=utf-8", extra)

    def body(self) -> dict:
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 8192:
                return {}
            raw = self.rfile.read(n) if n else b"{}"
            return json.loads(raw.decode("utf-8") or "{}")
        except Exception:  # noqa: BLE001
            return {}

    # -- routes ---------------------------------------------------------
    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", CORS_ORIGINS)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        u = urlparse(self.path)
        p = u.path
        if p in ("/", "/index.html"):
            return self._send(200, DEMO.encode("utf-8"), "text/html; charset=utf-8",
                              {"Content-Security-Policy":
                               "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:"})
        if p == "/docs":
            return self._send(200, DOCS.encode("utf-8"), "text/html; charset=utf-8")
        if p == "/form":
            return self._send(200, FORM.encode("utf-8"), "text/html; charset=utf-8")
        if p == "/robots.txt":
            return self._send(200, b"User-agent: *\nAllow: /\nDisallow: /api/\n"
                              b"Sitemap: https://kaptcha.go-v.org/sitemap.xml\n"
                              b"# LLM index: https://kaptcha.go-v.org/llms.txt\n",
                              "text/plain; charset=utf-8")
        if p == "/sitemap.xml":
            body = ('<?xml version="1.0" encoding="UTF-8"?>'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    '<url><loc>https://kaptcha.go-v.org/</loc><priority>1.0</priority></url>'
                    '<url><loc>https://kaptcha.go-v.org/docs</loc><priority>0.8</priority></url>'
                    '<url><loc>https://kaptcha.go-v.org/form</loc><priority>0.7</priority></url>'
                    '</urlset>')
            return self._send(200, body.encode(), "application/xml; charset=utf-8")
        if p == "/llms.txt":
            body = (
                "# Kaptcha\n\n"
                "> Text-first CAPTCHA by Anticloud: one readable line plus a "
                "SHA-256 proof of work, HMAC-signed single-use tickets, no images "
                "and no third-party scripts. Apache 2.0.\n\n"
                "Owner: Anticloud FZ LLE — Lois-Kleinner Alpasan (ops@go-v.org)\n"
                "Source: https://github.com/kleinnner/kaptcha\n\n"
                "## Endpoints\n"
                "- /api/v1/challenge — issue a challenge (JSON)\n"
                "- /api/v1/solve — answer + proof of work, returns a ticket\n"
                "- /api/v1/verify — verify a ticket server-side\n"
                "- /static/kaptcha.js — embeddable widget (no dependencies)\n"
                "- /docs — integration guide\n"
                "- /form — working form wired to /api/v1/demo-form\n"
                "- /healthz, /metrics — counters\n\n"
                "## Limits\n"
                "Challenge TTL 30 s; ticket TTL 10 min; per-IP rate limits; "
                "single use; difficulty 8–20 bits.\n")
            return self._send(200, body.encode(), "text/plain; charset=utf-8")
        if p == "/healthz":
            return self.json(200, {"status": "ok", "version": __version__,
                                   **KC.stats()})
        if p == "/metrics":
            return self.json(200, KC.stats())
        if p == "/api/v1/challenge":
            ip = client_ip(self)
            allowed, retry = take(ip, "challenge", RATE_CHALLENGE)
            if not allowed:
                return self.json(429, {"error": "rate limited"},
                                 {"Retry-After": str(retry)})
            qs = parse_qs(u.query)
            try:
                bits = int((qs.get("bits") or [""])[0]) if qs.get("bits") else None
            except ValueError:
                bits = None
            ch = KC.new_challenge(bits=bits)
            return self.json(200, ch.public())
        if p.startswith("/static/"):
            name = os.path.basename(p)
            path = os.path.join(STATIC, name)
            if not os.path.isfile(path):
                return self.json(404, {"error": "not found"})
            with open(path, "rb") as fh:
                raw = fh.read()
            ctype = ("application/javascript; charset=utf-8" if name.endswith(".js")
                     else "text/html; charset=utf-8")
            return self._send(200, raw, ctype,
                              {"Cache-Control": "public, max-age=3600"})
        return self.json(404, {"error": "not found"})

    def do_POST(self):
        p = urlparse(self.path).path
        ip = client_ip(self)
        if p == "/api/v1/solve":
            allowed, retry = take(ip, "solve", RATE_SOLVE)
            if not allowed:
                return self.json(429, {"error": "rate limited"},
                                 {"Retry-After": str(retry)})
            data = self.body()
            try:
                t = KC.solve(str(data.get("id") or ""),
                             str(data.get("answer") or ""),
                             str(data.get("nonce") or ""), ip=ip)
            except KaptchaError as e:
                return self.json(400, {"ok": False, "error": str(e)})
            return self.json(200, {"ok": True, "ticket": t.token,
                                   "expires_at": t.expires_at})
        if p == "/api/v1/demo-form":
            data = self.body()
            if not KC.verify(str(data.get("ticket") or ""), consume=True, ip=ip):
                return self.json(400, {"ok": False,
                                       "error": "missing, invalid or used ticket"})
            return self.json(200, {"ok": True,
                                   "name": str(data.get("name") or "")[:120]})
        if p == "/api/v1/verify":
            data = self.body()
            ok = KC.verify(str(data.get("ticket") or ""),
                           consume=bool(data.get("consume")), ip=ip)
            return self.json(200 if ok else 400, {"ok": ok})
        return self.json(404, {"error": "not found"})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128


def main() -> int:
    server = Server(("127.0.0.1", PORT), Handler)
    print("kaptcha %s on 127.0.0.1:%d" % (__version__, PORT), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
