#!/usr/bin/env python3
"""
Collection server for the ColdLight awareness test.

Receives hit records from the payload, stores them in SQLite (de-duplicated by
run_id), and serves a small dashboard. Run this ON YOUR OWN engagement infra.

    python coldlight_collector.py --token "$(python -c 'import secrets;print(secrets.token_urlsafe(24))')"
    # or via the CLI:
    python coldlight.py serve --token <token>

Security posture
----------------
Two separate tokens, because they are trusted by different people:

  - the INGEST token authenticates `POST /awareness/hit`. It is baked into the
    payload and therefore handed to the target population: a stick left in a
    car park carries it, and `--stage-config` writes it onto the stick in
    cleartext. Treat it as public the moment a campaign starts.
  - the DASHBOARD token authenticates `GET /api/stats`. It never leaves the
    operator. `serve()` refuses to start if the two match, because reusing one
    secret for both means anyone who picks up a stick can read the engagement.

  - Constant-time comparison on both; auth failures are counted and logged.
  - Per-IP rate limiting on every public route, over a table that is pruned
    and capped -- an unbounded table keyed on a value the client chooses is a
    memory leak with a rate limiter painted on it.
  - A hard request-body size cap and a bounded drain.
  - Labels supplied in the landing-page URL are constrained to a character set
    that cannot carry markup. A label that fails is recorded as `(invalid)`
    rather than dropped: a click is an observation, and under-counting a real
    click is worse than losing its label.
  - Every response carries a nonce-based CSP and the dashboard builds its DOM
    with textContent, so a hostile value in the data cannot become markup in
    the operator's browser. Both, not either: the encoding is the fix and the
    CSP is what catches the next one.
  - Binds to 127.0.0.1 by default. If you expose it, put it behind HTTPS/a
    reverse proxy -- do not serve plain http:// on a hostile network.

Endpoints:
    POST /awareness/hit   (ingest token)     JSON hit record -> stored, deduped
    GET  /api/stats       (dashboard token)  aggregate metrics as JSON
    GET  /land                               click-tracking landing page, public
    GET  /                                   dashboard shell; data needs a token
    GET  /healthz                            liveness check, no auth
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import coldlight_report as rr
import coldlight_safelist

MAX_BODY = 64 * 1024          # reject bodies larger than 64 KiB
RATE_MAX = 60                 # max requests ...
RATE_WINDOW = 60.0           # ... per IP per this many seconds

# Cap on the per-key rate table. The key is a network address, which the
# client influences, so without a cap the limiter is itself the cheapest way
# to exhaust the server's memory.
RATE_MAX_KEYS = 4096

# Ceiling on connections being served at once. Thread-per-connection with no
# ceiling lets a client turn open sockets into server memory; a refused
# connection is a failure an operator can see and act on.
MAX_CONNECTIONS = 64

# Below this, a token is guessable and the one endpoint where it would be
# guessed answers as fast as the network allows. Enforced in serve(), the
# operator entry point -- tests construct CollectorServer directly.
MIN_TOKEN_LENGTH = 16

# Labels that arrive in the landing-page URL. Deliberately narrow: this is an
# identifier an operator chose for a campaign, not free text, so there is
# nothing to lose by excluding every character that can start markup.
SAFE_LABEL = re.compile(r"\A[A-Za-z0-9._:-]{1,64}\Z")
INVALID_LABEL = "(invalid)"

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost", ""}


def _log(message: str) -> None:
    """Write one line to stderr, always.

    The handler used to silence logging altogether, which meant a token being
    guessed against /api/stats left no trace at all. A framework whose whole
    claim is that "checked and clean" must never look like "nobody looked"
    cannot ship a server that throws away the evidence it was attacked.
    """
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    print(f"[coldlight {stamp}] {message}", file=sys.stderr, flush=True)


def _printable(value: str, limit: int = 200) -> str:
    """A value safe to put in a log line.

    Request targets reach the log, so a value carrying control characters
    could forge a line and make the log say whatever its author wanted. The
    log is evidence; evidence the subject can write is not evidence.
    """
    return "".join(c if c.isprintable() else "?" for c in str(value))[:limit]


def _safe_label(value: str) -> tuple[str, bool]:
    """Constrain a URL-supplied label; report whether it had to be replaced.

    A click is an OBSERVATION. An unusable label must not discard it, so the
    record is kept under INVALID_LABEL: the count stays true and the attacker's
    string never reaches the database. Dropping the hit would under-report a
    real click, which is the one trade this project will not make for
    tidiness.
    """
    value = (value or "").strip()
    if not value:
        return "", True
    if SAFE_LABEL.match(value):
        return value, True
    return INVALID_LABEL, False


def _security_headers(nonce: str = "") -> dict[str, str]:
    """Headers set on every response this server sends.

    The CSP is nonce-based, not 'unsafe-inline'. That is the whole point:
    'unsafe-inline' permits inline event handlers, so it would have allowed
    exactly the `<img src=x onerror=...>` payload this is here to stop -- a
    header that looks like a control and is not one. A nonce cannot be carried
    by an injected attribute handler, so the dashboard's own script and style
    run and nothing else does.
    """
    csp = ("default-src 'none'; base-uri 'none'; form-action 'none'; "
           "frame-ancestors 'none'; img-src 'none'; connect-src 'self'")
    if nonce:
        csp += f"; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'"
    return {
        "Content-Security-Policy": csp,
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "X-Frame-Options": "DENY",
        "Cache-Control": "no-store",
    }


DASHBOARD_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ColdLight Awareness Dashboard</title>
<style nonce="__CSP_NONCE__">
 :root{color-scheme:light dark;--bg:#f5f6f8;--card:#fff;--fg:#1c1d21;--mut:#667;--accent:#d9480f;--bar:#4c6ef5}
 @media(prefers-color-scheme:dark){:root{--bg:#16171b;--card:#202127;--fg:#e9eaee;--mut:#99a;--bar:#5c7cfa}}
 *{box-sizing:border-box}body{font-family:system-ui,Segoe UI,Roboto,sans-serif;margin:0;background:var(--bg);color:var(--fg);padding:1.5rem}
 h1{font-size:1.3rem;margin:0 0 1rem}.row{display:flex;gap:1rem;flex-wrap:wrap;margin-bottom:1.25rem}
 .tile{background:var(--card);border-radius:12px;padding:1rem 1.25rem;min-width:140px;box-shadow:0 2px 10px rgba(0,0,0,.08);border-top:4px solid var(--accent)}
 .tile .n{font-size:2rem;font-weight:700}.tile .l{color:var(--mut);font-size:.8rem;text-transform:uppercase;letter-spacing:.04em}
 .card{background:var(--card);border-radius:12px;padding:1.25rem;box-shadow:0 2px 10px rgba(0,0,0,.08);margin-bottom:1.25rem}
 table{width:100%;border-collapse:collapse;font-size:.9rem}th,td{text-align:left;padding:.4rem .6rem;border-bottom:1px solid rgba(128,128,128,.2)}
 th{color:var(--mut);font-weight:600}input{padding:.5rem;border-radius:8px;border:1px solid #8884;background:var(--card);color:var(--fg)}
 button{padding:.5rem .9rem;border:0;border-radius:8px;background:var(--bar);color:#fff;cursor:pointer}
 .bar{fill:var(--bar)}.axis{fill:var(--mut);font-size:10px}.muted{color:var(--mut)}
 .hide{display:none}.err{color:var(--accent)}.ch{margin:.2rem 0 1rem}
</style></head><body>
<h1>ColdLight Awareness Dashboard</h1>
<div id="auth" class="card">
  <p class="muted">Enter the collector token to load data.</p>
  <input id="tok" type="password" placeholder="dashboard token" size="36">
  <button id="go">Load</button>
  <span id="err" class="err"></span>
</div>
<div id="dash" class="hide">
  <div class="row" id="tiles"></div>
  <p class="muted" id="vec"></p>
  <div class="card"><h3 class="ch">Runs by day</h3><div id="chart"></div></div>
  <div class="card"><h3 class="ch">Per engagement</h3><div id="eng"></div></div>
  <p class="muted" id="ts"></p>
</div>
<script nonce="__CSP_NONCE__">
 // Nothing in here may build markup from a value. Every figure below
 // arrives from the database, and /land accepts a record from anyone who can
 // load a URL -- so the engagement label, the user agent and the timestamps
 // are all strings an attacker may have chosen. textContent and Number() are
 // what keep them data.
 const $=id=>document.getElementById(id);
 function el(tag,text,cls){
   const n=document.createElement(tag);
   if(text!==undefined&&text!==null)n.textContent=String(text);
   if(cls)n.className=cls;
   return n;
 }
 function sv(tag,attrs,text){
   const n=document.createElementNS('http://www.w3.org/2000/svg',tag);
   for(const k in attrs)n.setAttribute(k,String(attrs[k]));
   if(text!==undefined)n.textContent=String(text);
   return n;
 }
 function num(v){const n=Number(v);return Number.isFinite(n)?n:0}
 function saveTok(){try{sessionStorage.setItem('coldlight_tok',$('tok').value.trim())}catch(e){}load()}
 function tok(){try{return sessionStorage.getItem('coldlight_tok')||''}catch(e){return ''}}
 async function load(){
   const t=tok(); if(!t)return;
   let r; try{r=await fetch('/api/stats',{headers:{Authorization:'Bearer '+t}})}catch(e){$('err').textContent='network error';return}
   if(r.status===401){$('err').textContent='bad token -- this is the dashboard token, not the payload\'s ingest token';return}
   if(r.status===503){$('err').textContent='the server has no dashboard token configured';return}
   if(r.status===429){$('err').textContent='rate limited; wait a minute';return}
   if(!r.ok){$('err').textContent='error '+r.status;return}
   const s=await r.json(); render(s);
   $('auth').classList.add('hide'); $('dash').classList.remove('hide');
 }
 function tile(n,l){
   const d=el('div',null,'tile');
   d.appendChild(el('div',n,'n'));
   d.appendChild(el('div',l,'l'));
   return d;
 }
 function render(s){
   $('tiles').replaceChildren(
     tile(num(s.total_runs),'Total runs'),
     tile(num(s.unique_hosts),'Unique hosts'),
     tile(num(s.unique_users),'Unique users'));
   const vec=Object.entries(s.by_vector||{}).map(([k,v])=>k+' '+num(v)).join(', ')||'none';
   const ex=num(s.excluded_runs);
   $('vec').textContent='By vector: '+vec+(ex?('  |  excluded (safe-listed): '+ex):'');
   const days=Object.entries(s.by_day||{});
   if(days.length){
     const peak=Math.max(...days.map(d=>num(d[1])))||1;
     const W=Math.max(360,days.length*44),H=160,bw=28;
     const svg=sv('svg',{width:'100%',viewBox:'0 0 '+W+' '+H});
     days.forEach((d,i)=>{
       const c=num(d[1]),h=Math.round((H-30)*c/peak),x=10+i*44,y=H-20-h;
       svg.appendChild(sv('rect',{'class':'bar',x:x,y:y,width:bw,height:h,rx:3}));
       svg.appendChild(sv('text',{'class':'axis',x:x+bw/2,y:y-4,'text-anchor':'middle'},c));
       svg.appendChild(sv('text',{'class':'axis',x:x+bw/2,y:H-6,'text-anchor':'middle'},String(d[0]).slice(5,10)));
     });
     $('chart').replaceChildren(svg);
   }else $('chart').replaceChildren(el('p','No runs yet.','muted'));
   const rows=Object.entries(s.per_engagement||{});
   const table=el('table'),head=el('tr');
   ['Engagement','Runs','Hosts','First run','Last run'].forEach(h=>head.appendChild(el('th',h)));
   table.appendChild(head);
   if(!rows.length){
     const tr=el('tr'),td=el('td','No data yet.','muted');
     td.setAttribute('colspan','5');tr.appendChild(td);table.appendChild(tr);
   }
   rows.forEach(([k,v])=>{
     const tr=el('tr');
     tr.appendChild(el('td',k));
     tr.appendChild(el('td',num(v.count)));
     tr.appendChild(el('td',num(v.unique_hosts)));
     tr.appendChild(el('td',v.first_run||''));
     tr.appendChild(el('td',v.last_run||''));
     table.appendChild(tr);
   });
   $('eng').replaceChildren(table);
   $('ts').textContent='Loaded '+new Date().toLocaleString();
 }
 $('go').addEventListener('click',saveTok);
 $('tok').addEventListener('keydown',e=>{if(e.key==='Enter')saveTok()});
 load();
</script></body></html>"""


# Benign training page shown when someone clicks the awareness link / scans the QR.
# It records the click and teaches -- it NEVER asks for a password or any input.
LANDING_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Awareness Test</title>
<style nonce="__CSP_NONCE__">
 :root{color-scheme:light dark;--bg:#f5f6f8;--card:#fff;--fg:#1c1d21;--mut:#667;--accent:#d9480f}
 @media(prefers-color-scheme:dark){:root{--bg:#16171b;--card:#202127;--fg:#e9eaee;--mut:#99a}}
 body{font-family:system-ui,Segoe UI,Roboto,sans-serif;margin:0;background:var(--bg);color:var(--fg);
   display:flex;justify-content:center;padding:2rem 1rem}
 .card{max-width:620px;background:var(--card);border-radius:14px;padding:2rem 2.25rem;
   box-shadow:0 8px 30px rgba(0,0,0,.12);border-top:6px solid var(--accent)}
 h1{font-size:1.35rem;margin:.2rem 0 1rem}.flag{font-size:2.5rem}.ok{color:#2b8a3e;font-weight:600}
 ul{padding-left:1.2rem}li{margin:.35rem 0}.mut{color:var(--mut);font-size:.9rem;margin-top:1.25rem}
</style></head><body>
<div class="card">
 <div class="flag">&#9888;&#65039;</div>
 <h1>This was a security awareness test</h1>
 <p>You followed a link from a message or code you weren't expecting. In a real
    attack, that page could have tried to steal your password or install malware.</p>
 <p class="ok">Nothing happened here. We did <strong>not</strong> ask for your
    password, and nothing was installed.</p>
 <h2 style="font-size:1.05rem">Before you click next time</h2>
 <ul>
   <li>Check the sender and hover the link before clicking.</li>
   <li>Never enter your password on a page you reached from an unexpected link or QR code.</li>
   <li>Report suspicious messages to IT / Security.</li>
 </ul>
 <p class="mut">Authorized security-awareness exercise. You're not in trouble.</p>
</div></body></html>"""


class CollectorServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, token: str, db_path: str,
                 safelist: list[str] | None = None,
                 retention_days: int | None = None,
                 admin_token: str | None = None,
                 trust_forwarded_for: bool = False,
                 access_log: bool = False):
        super().__init__(addr, CollectorHandler)
        # The ingest token ships inside the payload. The dashboard token does
        # not. They are separate fields because they are separate trust
        # decisions, and a single field made that distinction impossible to
        # express. `admin_token` of None means no read access is configured
        # at all -- /api/stats answers 503, never the ingest token.
        self.token = token
        self.admin_token = admin_token
        self.conn = rr.connect(db_path)
        self.lock = threading.Lock()
        self.rate: dict[str, deque] = defaultdict(deque)
        self.safelist = safelist or []
        self.stop = threading.Event()
        self.trust_forwarded_for = trust_forwarded_for
        self.access_log = access_log
        # Counters, so "nobody tried" and "nobody recorded it" are different
        # answers. Read by the operator from the shutdown summary.
        self.auth_failures = 0
        self.rate_rejections = 0
        self.invalid_labels = 0
        self.retention_failures = 0
        self.refused_connections = 0
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        if retention_days:
            self._start_retention(retention_days)

    # -- resource ceiling -------------------------------------------------
    def process_request(self, request, client_address):
        """Refuse a connection rather than spawn an unbounded thread for it.

        Thread-per-connection with no ceiling means any client can convert
        open sockets into server memory. A refused connection is a failure the
        operator can see; an out-of-memory kill mid-campaign is not.
        """
        if not self._slots.acquire(blocking=False):
            with self.lock:
                self.refused_connections += 1
            _log(f"{client_address[0]} refused: {MAX_CONNECTIONS} connections "
                 f"already in flight")
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    # -- rate table -------------------------------------------------------
    def prune_rate(self, now: float, keep: str) -> int:
        """Drop keys with nothing left inside the window. Caller holds the lock.

        The table is keyed on a network address, which the client influences,
        and nothing ever removed an entry -- so the limiter was the cheapest
        way to exhaust the server's memory. `keep` is the key being served
        right now, whose deque is legitimately empty on a first request.
        """
        dead = [key for key, q in self.rate.items()
                if key != keep and (not q or q[-1] < now - RATE_WINDOW)]
        for key in dead:
            del self.rate[key]
        return len(dead)

    def note_auth_failure(self, who: str, what: str) -> None:
        with self.lock:
            self.auth_failures += 1
            total = self.auth_failures
        _log(f"{_printable(who, 64)} presented a bad or missing token for "
             f"{what} (auth failures this run: {total})")

    # -- retention --------------------------------------------------------
    def _start_retention(self, days: int, interval: float = 3600.0) -> None:
        def loop():
            while not self.stop.wait(interval):
                try:
                    with self.lock:
                        n = rr.purge(self.conn, older_than_days=days)
                except Exception as exc:          # noqa: BLE001
                    # Swallowing this made the retention promise unfalsifiable:
                    # purging could fail every hour for the length of an
                    # engagement and the operator would believe the data was
                    # gone. A promise about deletion that can fail in silence
                    # is worse than no promise.
                    with self.lock:
                        self.retention_failures += 1
                        total = self.retention_failures
                    _log(f"RETENTION PURGE FAILED ({total} so far): {exc} -- "
                         f"hits older than {days}d are STILL ON DISK")
                    continue
                if n:
                    _log(f"retention purged {n} hits older than {days}d")
        threading.Thread(target=loop, daemon=True).start()

    def counters(self) -> dict[str, int]:
        """What this run saw. Printed on shutdown so a quiet run and an
        attacked one do not look the same afterwards."""
        with self.lock:
            return {
                "auth_failures": self.auth_failures,
                "rate_rejections": self.rate_rejections,
                "invalid_labels": self.invalid_labels,
                "refused_connections": self.refused_connections,
                "retention_failures": self.retention_failures,
            }

    def shutdown(self):
        self.stop.set()
        super().shutdown()


class CollectorHandler(BaseHTTPRequestHandler):
    server_version = "ColdLightCollector/2.0"

    # -- helpers ----------------------------------------------------------
    def _json(self, code: int, obj: dict, *, close: bool = False) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        # A JSON reply gets the headers too. nosniff is the one that matters
        # here: without it a browser may decide an error body is HTML.
        for key, value in _security_headers().items():
            self.send_header(key, value)
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)
        try:
            self.wfile.flush()
        except OSError:
            pass

    def _drain(self, limit: int) -> None:
        """Discard up to `limit` bytes of the request body.

        If we reply without reading a body the client is still sending,
        closing the socket makes the OS send an RST and the client sees a
        connection reset instead of our status code. Draining a BOUNDED
        amount avoids that. The bound matters: we must never let a client
        make us read unbounded data, so a genuinely enormous body still gets
        cut off.
        """
        remaining = max(0, int(limit))
        while remaining > 0:
            try:
                chunk = self.rfile.read(min(remaining, 8192))
            except OSError:
                return
            if not chunk:
                return
            remaining -= len(chunk)

    def _presented_token(self) -> str:
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:]
        return self.headers.get("X-ColdLight-Token", "")

    def _authorized(self, expected: str | None) -> bool:
        """Constant-time check against ONE named secret.

        The caller says which token it expects, so the ingest token can never
        satisfy a read. It used to take no argument, which made that confusion
        unrepresentable in the code and therefore impossible to review.
        """
        presented = self._presented_token()
        if not presented or not expected:
            return False
        return hmac.compare_digest(presented, expected)

    def _rate_key(self) -> str:
        """What the rate limiter counts against.

        The socket peer, unless the operator has said a proxy in front of us
        sets X-Forwarded-For. Behind a proxy the socket peer is the PROXY, so
        every client in the world shares one bucket and a single target can
        starve collection for the whole campaign -- and trusting the header
        without a proxy lets any client pick its own bucket. Both are wrong
        by default, so the operator states which deployment this is.
        """
        if self.server.trust_forwarded_for:
            # `headers` is not set while the request LINE is still being
            # parsed, and a malformed one is reported from inside that parse.
            headers = getattr(self, "headers", None)
            forwarded = headers.get("X-Forwarded-For", "") if headers else ""
            if forwarded:
                # The last hop is the one our own proxy appended; earlier
                # entries are client-supplied and may be invented.
                return forwarded.split(",")[-1].strip()[:64]
        return self.client_address[0]

    def _rate_limited(self) -> bool:
        key = self._rate_key()
        now = time.monotonic()
        with self.server.lock:
            q = self.server.rate[key]
            while q and q[0] < now - RATE_WINDOW:
                q.popleft()
            if len(self.server.rate) > RATE_MAX_KEYS:
                self.server.prune_rate(now, keep=key)
            if len(q) >= RATE_MAX:
                self.server.rate_rejections += 1
                return True
            q.append(now)
        return False

    def _is_https(self) -> bool:
        """Whether the client's leg of this connection was encrypted.

        Only answerable from a header a proxy set, so only believed when the
        operator has said there is a proxy. Used to decide whether the visitor
        cookie may carry `Secure`: setting it on a plain-http deployment would
        stop the cookie working and break click de-duplication.
        """
        if not self.server.trust_forwarded_for:
            return False
        return self.headers.get("X-Forwarded-Proto", "").lower() == "https"

    def _html(self, body: bytes, *, cookie: str | None = None) -> None:
        nonce = secrets.token_urlsafe(16)
        body = body.replace(b"__CSP_NONCE__", nonce.encode("ascii"))
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for key, value in _security_headers(nonce).items():
            self.send_header(key, value)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def _visitor(self) -> tuple[str, bool]:
        """Return (visitor_id, is_new). Reuses the `rv` cookie for click dedup."""
        try:
            jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
            if "rv" in jar and jar["rv"].value:
                return jar["rv"].value[:64], False
        except Exception:
            pass
        return uuid.uuid4().hex, True

    def log_request(self, code="-", size="-"):
        """Log the requests that matter, not none of them.

        Successes stay quiet by default so a campaign does not drown the
        terminal, but every 4xx and 5xx is recorded: those are the ones that
        say someone is probing. `--access-log` records the rest.
        """
        try:
            numeric = int(code)
        except (TypeError, ValueError):
            numeric = 0
        if numeric < 400 and not self.server.access_log:
            return
        # A malformed request line is reported through send_error -> here
        # from INSIDE parse_request, so what has been assigned by this point
        # is not uniform. `command` is safe: parse_request opens by setting
        # it to None "in case of error on the first line". `path` is not --
        # it is only assigned once the line parses, and reading it turned a
        # clean 400 into a traceback, sent the client nothing at all, and
        # buried the security lines this log exists for.
        #
        # The path is also attacker-supplied, so it is sanitised: a value
        # that could forge log lines would let the subject of the record
        # write the record.
        raw_path = getattr(self, "path", "") or "-"
        target = _printable(raw_path.split("?")[0], 120)
        method = _printable(self.command or "-", 10)
        _log(f"{_printable(self._rate_key(), 64)} {method} {target} -> {code}")

    def log_message(self, fmt, *args):
        _log(_printable(fmt % args, 300))

    # -- routes -----------------------------------------------------------
    def do_GET(self):
        if self.path == "/healthz":
            self._json(200, {"status": "ok"})
            return

        parsed = urlparse(self.path)
        if parsed.path == "/land":
            # Public click-tracking landing page (no auth; targets have no
            # token). Everything this records is therefore supplied by
            # whoever loaded the URL, which includes people who were never
            # targets at all.
            if self._rate_limited():
                self._json(429, {"error": "rate limited"})
                return
            qs = parse_qs(parsed.query)
            campaign, campaign_ok = _safe_label(qs.get("c", [""])[0])
            tag, tag_ok = _safe_label(qs.get("t", [""])[0])
            if not (campaign_ok and tag_ok):
                with self.server.lock:
                    self.server.invalid_labels += 1
                _log(f"{_printable(self._rate_key(), 64)} sent a landing-page "
                     f"label outside [A-Za-z0-9._:-]; the click is recorded as "
                     f"'{INVALID_LABEL}' and the label discarded")
            visitor, is_new = self._visitor()
            record = {
                "engagement_id": campaign,
                "run_id": f"click:{visitor}:{campaign}",   # dedup repeat visits
                "timestamp_utc": _now_iso(), "received_utc": _now_iso(),
                "hostname": "", "username": "",
                "os": self.headers.get("User-Agent", "")[:200],
                "ran_from": tag,
            }
            with self.server.lock:
                rr.insert_hit(self.server.conn, record, vector="link")
            cookie = None
            if is_new:
                cookie = f"rv={visitor}; Path=/; HttpOnly; SameSite=Lax"
                if self._is_https():
                    cookie += "; Secure"
            self._html(LANDING_HTML.encode("utf-8"), cookie=cookie)
            return
        if parsed.path == "/":
            self._html(DASHBOARD_HTML.encode("utf-8"))
            return
        if parsed.path == "/api/stats":
            # Rate limited BEFORE the token check, like ingest. This is the
            # one endpoint where a token would be guessed, and it was the one
            # endpoint with no limit and no log -- so guessing was free and
            # left no trace.
            if self._rate_limited():
                self._json(429, {"error": "rate limited"})
                return
            if self.server.admin_token is None:
                self._json(503, {"error": "no dashboard token configured"})
                return
            if not self._authorized(self.server.admin_token):
                self.server.note_auth_failure(self._rate_key(), "/api/stats")
                self._json(401, {"error": "unauthorized"})
                return
            with self.server.lock:
                stats = rr.compute_stats(self.server.conn)
            self._json(200, stats)
            return
        self._json(404, {"error": "not found"})

    def do_POST(self):
        if self.path.split("?")[0] != "/awareness/hit":
            self._json(404, {"error": "not found"})
            return
        if self._rate_limited():
            self._json(429, {"error": "rate limited"})
            return
        if not self._authorized(self.server.token):
            self.server.note_auth_failure(self._rate_key(), "/awareness/hit")
            self._json(401, {"error": "unauthorized"})
            return

        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            # Drain a bounded amount first so the client reads our 413 instead
            # of a connection reset, then close the connection.
            self._drain(min(length, MAX_BODY * 2))
            self._json(413, {"error": "bad or oversized body"}, close=True)
            return

        raw = self.rfile.read(length)
        try:
            record = json.loads(raw)
            if not isinstance(record, dict):
                raise ValueError
        except Exception:
            self._json(400, {"error": "invalid json"})
            return

        record["received_utc"] = _now_iso()
        excluded = coldlight_safelist.matches(
            self.server.safelist, record.get("hostname", ""), record.get("username", "")
        )
        with self.server.lock:
            is_new = rr.insert_hit(self.server.conn, record, excluded=excluded)
        self._json(200, {"status": "ok", "new": is_new, "excluded": excluded})


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Token arguments, defined once
# ---------------------------------------------------------------------------

def add_token_arguments(parser: argparse.ArgumentParser) -> None:
    """The token options, so `coldlight serve` and this module's own main()
    cannot describe them differently."""
    parser.add_argument("--token", default=None,
                        help="ingest token for the payload. Visible in `ps` to "
                             "every local user -- prefer --token-file or "
                             "COLDLIGHT_TOKEN")
    parser.add_argument("--token-file",
                        help="read the ingest token from this file instead of "
                             "the command line")
    parser.add_argument("--admin-token", default=None,
                        help="dashboard token for /api/stats. MUST differ from "
                             "--token, which ships inside the payload. "
                             "Generated and printed once if omitted")
    parser.add_argument("--admin-token-file",
                        help="read the dashboard token from this file")
    parser.add_argument("--trust-forwarded-for", action="store_true",
                        help="key rate limiting on the last X-Forwarded-For "
                             "hop. Only with a proxy you control: without one, "
                             "any client can choose its own bucket")
    parser.add_argument("--access-log", action="store_true",
                        help="log every request, not only 4xx/5xx")
    parser.add_argument("--allow-weak-token", action="store_true",
                        help=f"permit a token shorter than "
                             f"{MIN_TOKEN_LENGTH} characters (labs only)")


def _token_from(path: str | None, env_var: str, inline: str | None) -> str:
    """A file, then the environment, then the command line.

    The file comes first because it is the only one of the three that does not
    put the secret where another process can read it.
    """
    if path:
        return Path(path).read_text(encoding="utf-8").strip()
    from_env = os.environ.get(env_var, "").strip()
    if from_env:
        return from_env
    return (inline or "").strip()


def resolve_token(args: argparse.Namespace) -> str:
    return _token_from(getattr(args, "token_file", None),
                       "COLDLIGHT_TOKEN", getattr(args, "token", None))


def resolve_admin_token(args: argparse.Namespace) -> str | None:
    """None means "generate one", which is not the same as "reuse the ingest
    token" -- the distinction this server exists to keep."""
    resolved = _token_from(getattr(args, "admin_token_file", None),
                           "COLDLIGHT_ADMIN_TOKEN",
                           getattr(args, "admin_token", None))
    return resolved or None


def serve(host: str, port: int, token: str, db_path: str,
          safelist: list[str] | None = None, retention_days: int | None = None,
          admin_token: str | None = None, trust_forwarded_for: bool = False,
          access_log: bool = False, allow_weak_token: bool = False) -> None:
    """Start the collector. This is the operator entry point, so the checks
    that belong to a deployment rather than to the protocol live here."""
    if not token:
        raise SystemExit("An ingest --token is required (the payload must "
                         "authenticate).")
    if not allow_weak_token and len(token) < MIN_TOKEN_LENGTH:
        raise SystemExit(
            f"--token is {len(token)} characters; {MIN_TOKEN_LENGTH} is the "
            f"minimum. /api/stats answers as fast as the network allows, so a "
            f"short token is a guessable one.\n"
            f"  python -c \"import secrets;print(secrets.token_urlsafe(24))\"\n"
            f"  (--allow-weak-token if this is a lab and you mean it)")
    if admin_token and hmac.compare_digest(admin_token, token):
        raise SystemExit(
            "--admin-token must differ from --token.\n"
            "  The ingest token is baked into the payload and `--stage-config` "
            "writes it onto the stick in cleartext, so it belongs to anyone who "
            "picks one up. Reusing it for the dashboard hands them the "
            "engagement's results.")

    generated = admin_token is None
    if generated:
        admin_token = secrets.token_urlsafe(24)

    srv = CollectorServer((host, port), token, db_path,
                          safelist=safelist, retention_days=retention_days,
                          admin_token=admin_token,
                          trust_forwarded_for=trust_forwarded_for,
                          access_log=access_log)
    print(f"ColdLight collector on http://{host}:{port}  (db: {db_path})")
    print(f"  ingest : POST http://{host}:{port}/awareness/hit"
          f"  (the payload's token)")
    print(f"  dash   : http://{host}:{port}/")
    if generated:
        print("\n  No --admin-token was given, so one was generated for the "
              "dashboard.")
        print("  It is NOT the payload's token and must not go on the sticks:")
        print(f"\n      {admin_token}\n")
        print("  Shown once. Pass --admin-token (or --admin-token-file) to set "
              "your own.")
    if host not in LOOPBACK_HOSTS:
        print(f"\n  WARNING: bound to {host}, not loopback. Terminate TLS in "
              f"front of this;")
        print("  it speaks plain http and the ingest token travels in a header.")
        if not trust_forwarded_for:
            print("  Rate limiting keys on the socket peer, so behind a proxy "
                  "every client")
            print("  shares one bucket and one target can starve collection. "
                  "Pass")
            print("  --trust-forwarded-for ONLY if a proxy you control sets "
                  "X-Forwarded-For.")
    if safelist:
        print(f"  safelist: {len(safelist)} pattern(s) -> matching hits flagged excluded")
    if retention_days:
        print(f"  retention: auto-purge hits older than {retention_days} day(s)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down.")
    finally:
        counters = srv.counters()
        if any(counters.values()):
            print("  this run: " + ", ".join(f"{k}={v}" for k, v in
                                             counters.items() if v))
        else:
            print("  this run: no auth failures, no rate rejections, "
                  "no rejected labels")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ColdLight awareness-test collector.")
    ap.add_argument("--host", default="127.0.0.1",
                    help="bind address (default 127.0.0.1; only change on trusted infra)")
    ap.add_argument("--port", type=int, default=8000)
    add_token_arguments(ap)
    ap.add_argument("--db", default="hits.db", help="SQLite path (default hits.db)")
    ap.add_argument("--safelist", help="file of opt-out patterns (one per line)")
    ap.add_argument("--retention-days", type=int, default=None,
                    help="auto-purge hits older than N days")
    args = ap.parse_args(argv)
    patterns = coldlight_safelist.load_patterns(args.safelist) if args.safelist else []
    serve(args.host, args.port, resolve_token(args), args.db,
          safelist=patterns, retention_days=args.retention_days,
          admin_token=resolve_admin_token(args),
          trust_forwarded_for=args.trust_forwarded_for,
          access_log=args.access_log,
          allow_weak_token=args.allow_weak_token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
