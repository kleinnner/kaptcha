/*! Kaptcha widget — text-first CAPTCHA. Apache-2.0, Anticloud FZ LLE. */
(function (global) {
  'use strict';

  function bytesToHex(buf) {
    var out = '';
    for (var i = 0; i < buf.length; i++) {
      out += ('00' + buf[i].toString(16)).slice(-2);
    }
    return out;
  }

  function sha256Hex(text) {
    var enc = new TextEncoder().encode(text);
    return crypto.subtle.digest('SHA-256', enc).then(function (dg) {
      return bytesToHex(new Uint8Array(dg));
    });
  }

  function leadingZeroBitsHex(hex) {
    var bits = 0;
    for (var i = 0; i < hex.length; i += 2) {
      var b = parseInt(hex.substr(i, 2), 16);
      if (b === 0) { bits += 8; continue; }
      bits += 8 - (Math.floor(Math.log2(b)) + 1);
      break;
    }
    return bits;
  }

  function normalise(s) {
    return String(s || '').trim().toLowerCase().replace(/\s+/g, ' ');
  }

  function solvePow(ch, answerHash) {
    var bits = ch.pow_bits || 14;
    var seed = ch.id + ':' + answerHash + ':';
    var nonce = 0;
    var started = Date.now();
    return new Promise(function (resolve, reject) {
      function wave() {
        if (Date.now() - started > 45000) { reject(new Error('timeout')); return; }
        var batch = [];
        for (var i = 0; i < 256; i++) { batch.push(nonce++); }
        Promise.all(batch.map(function (n) {
          return sha256Hex(seed + n).then(function (h) { return { n: n, h: h }; });
        })).then(function (rows) {
          for (var j = 0; j < rows.length; j++) {
            if (leadingZeroBitsHex(rows[j].h) >= bits) {
              resolve(String(rows[j].n));
              return;
            }
          }
          setTimeout(wave, 0);
        }).catch(reject);
      }
      wave();
    });
  }

  function mount(el, opts) {
    opts = opts || {};
    var endpoint = (opts.endpoint || '').replace(/\/$/, '');
    var label = opts.button || 'I am human';
    var state = null;

    el.innerHTML = '';
    var p = document.createElement('p');
    p.className = 'prompt';
    p.setAttribute('role', 'status');
    p.setAttribute('aria-live', 'polite');
    p.textContent = 'Loading challenge…';
    var input = document.createElement('input');
    input.type = 'text';
    input.autocomplete = 'off';
    input.autocapitalize = 'off';
    input.spellcheck = false;
    input.placeholder = 'Your answer';
    input.setAttribute('aria-label', 'Answer to the challenge above');
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = label;
    btn.disabled = true;
    var msg = document.createElement('p');
    msg.className = 'state';
    msg.setAttribute('role', 'status');
    msg.setAttribute('aria-live', 'polite');
    el.appendChild(p);
    el.appendChild(input);
    el.appendChild(btn);
    el.appendChild(msg);

    function fail(text) {
      msg.className = 'state bad';
      msg.textContent = text;
    }

    function load() {
      p.textContent = 'Loading challenge…';
      btn.disabled = true;
      input.disabled = false;
      input.value = '';
      fetch(endpoint + '/api/v1/challenge', { credentials: 'omit' })
        .then(function (r) {
          if (!r.ok) { throw new Error('HTTP ' + r.status); }
          return r.json();
        })
        .then(function (ch) {
          state = ch;
          p.textContent = ch.prompt;
          btn.disabled = false;
          if (opts.autoFocus !== false) { input.focus(); }
        })
        .catch(function () {
          p.textContent = 'Challenge unavailable';
          fail('Retry in a moment.');
        });
    }

    btn.addEventListener('click', function () {
      if (!state) { load(); return; }
      var answer = (input.value || '').trim();
      if (!answer) { fail('Type the answer first.'); input.focus(); return; }
      btn.disabled = true;
      msg.className = 'state';
      msg.textContent = 'Checking…';
      sha256Hex(normalise(answer)).then(function (answerHash) {
        return solvePow(state, answerHash).then(function (nonce) {
          return fetch(endpoint + '/api/v1/solve', {
            method: 'POST',
            credentials: 'omit',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: state.id, answer: answer, nonce: nonce })
          });
        });
      }).then(function (r) {
        return r.json().then(function (d) { return { ok: r.ok, d: d }; });
      }).then(function (res) {
        if (res.ok && res.d.ok) {
          msg.className = 'state ok';
          msg.textContent = 'Verified.';
          input.disabled = true;
          if (typeof opts.onSolved === 'function') { opts.onSolved(res.d.ticket, res.d); }
          el.dispatchEvent(new CustomEvent('kaptcha:solved', { detail: res.d, bubbles: true }));
        } else {
          fail((res.d && res.d.error) || 'Try again.');
          load();
        }
      }).catch(function () {
        fail('Could not verify. Try again.');
        load();
      });
    });

    input.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') { e.preventDefault(); btn.click(); }
    });

    load();
    return { reset: load };
  }

  global.Kaptcha = { mount: mount, version: '1.0.0' };
}(typeof window !== 'undefined' ? window : this));
