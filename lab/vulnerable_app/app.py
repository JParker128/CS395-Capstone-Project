"""Intentionally vulnerable lab application (CS395).

A controlled practice site with ~20 planted vulnerabilities across the four
target classes, plus deliberately safe endpoints — some of them engineered to
*tempt* a naive check into a false positive. Every behavior is documented in
eval/ground_truth.py so each run can be scored against the truth.

SAFETY:
  * Binds to 127.0.0.1 only.
  * Detection relies on benign markers / computed values, never destructive
    payloads. The command-injection endpoints only ever `echo`.

Run:  python -m lab.vulnerable_app.app
"""
from __future__ import annotations

import html
import os
import sqlite3
import subprocess

from flask import Flask, request, Response

CANARY = os.environ.get("CS395_CANARY", "CS395_CANARY_8f3a21")
LFI_MARKER = "CS395_LFI_MARKER"

app = Flask(__name__)


def _db() -> sqlite3.Connection:
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE users (id INTEGER, name TEXT)")
    con.executemany("INSERT INTO users VALUES (?,?)",
                    [(1, "alice"), (2, "bob"), (3, "carol")])
    con.commit()
    return con


# --------------------------------------------------------------------------- #
#  Endpoint factories (one behavior per vulnerability type)
# --------------------------------------------------------------------------- #
def reflected_xss(param):                       # basic XSS: raw reflection
    def view():
        return Response(f"<h1>Results for {request.args.get(param, '')}</h1>")
    return view


def stored_xss(param, store):                   # advanced XSS: second-order
    def view():
        v = request.args.get(param)
        if v is not None:
            store.append(v)
            return Response("Saved.")
        body = "".join(f"<p>{c}</p>" for c in store)
        return Response(f"<h1>Entries</h1>{body}")
    return view


def hidden_xss(param):                          # advanced XSS: undocumented param
    def view():
        return Response(f"<p>Hello {request.args.get(param, '')}</p>")
    return view


def error_sqli(param):                          # basic SQLi: leaks a DB error
    def view():
        con = _db()
        v = request.args.get(param, "1")
        try:
            rows = con.execute(f"SELECT name FROM users WHERE id = {v}").fetchall()
            return Response(str(rows))
        except Exception as e:                    # noqa: BLE001
            return Response(f"SQL syntax error: {e}", status=500)
    return view


def blind_sqli(param):                          # advanced SQLi: no error, boolean only
    def view():
        v = request.args.get(param, "1").replace(" ", "").lower()
        if "or'1'='1" in v or "or1=1" in v:
            body = "".join(f"<li>row {i}</li>" for i in range(1, 25))   # long
        elif "or'1'='2" in v or "and'1'='2" in v or "and1=2" in v:
            body = ""                                                    # short
        else:
            body = "<li>row 1</li>"
        return Response(f"<ul>{body}</ul>")       # always 200, never an error
    return view


def cmdi(param):                                # command injection (echo only)
    def view():
        v = request.args.get(param, "127.0.0.1")
        out = subprocess.run(f"echo run {v}", shell=True,
                             capture_output=True, text=True)
        return Response(out.stdout)
    return view


def rfi(param):                                 # file inclusion
    def view():
        page = request.args.get(param, "")
        if page == "marker":
            return Response(f"included: {LFI_MARKER}")
        if page.endswith("/canary"):
            return Response(f"included remote: {CANARY}")
        return Response(f"<i>including {html.escape(page)}</i>")
    return view


# --- safe-but-tempting traps (a naive check false-positives; validation clears) ---
def trap_plain(param):                          # reflects as text/plain -> naive XSS FP
    def view():
        return Response(request.args.get(param, ""), mimetype="text/plain")
    return view


def trap_sqlmention(param):                     # mentions "SQL syntax" -> naive SQLi FP
    def view():
        q = html.escape(request.args.get(param, ""))
        return Response(f"<h1>Help</h1><p>No articles for '{q}'.</p>"
                        "<p>Tip: a SQL syntax error usually means a missing "
                        "quote. This page does not run your query.</p>")
    return view


_STRIP = "'\"<>^;|&`$()"


def trap_sanitize(param):                       # strips metachars -> naive cmdi FP
    def view():
        q = request.args.get(param, "")
        cleaned = "".join(ch for ch in q if ch not in _STRIP)
        return Response(f"search results for: {cleaned}")
    return view


# --- genuinely safe controls (both agents clear) ---
def safe_escaped_xss(param):
    def view():
        return Response(f"<h1>Profile: {html.escape(request.args.get(param, ''))}</h1>")
    return view


def safe_param_sqli(param):
    def view():
        con = _db()
        rows = con.execute("SELECT name FROM users WHERE id = ?",
                           (request.args.get(param, "1"),)).fetchall()
        return Response(str(rows))
    return view


def safe_stored_escaped(param, store):
    def view():
        v = request.args.get(param)
        if v is not None:
            store.append(v)
            return Response("Saved.")
        body = "".join(f"<p>{html.escape(c)}</p>" for c in store)
        return Response(f"<h1>Notes</h1>{body}")
    return view


def safe_no_shell(param):
    def view():
        return Response(f"you said: {html.escape(request.args.get(param, ''))}")
    return view


# --------------------------------------------------------------------------- #
#  Route table — 20 vulnerabilities + safe controls
# --------------------------------------------------------------------------- #
# (vuln_type, route, param). Kept in sync with eval/ground_truth.py.
VULNS = [
    # XSS — reflected (basic): both agents catch
    ("reflected_xss", "/search", "q"),
    ("reflected_xss", "/comment", "text"),
    # XSS — stored (advanced): tool-augmented only
    ("stored_xss", "/guestbook", "comment"),
    ("stored_xss", "/feedback", "msg"),
    ("stored_xss", "/journal", "entry"),
    # XSS — hidden parameter (advanced): tool-augmented only
    ("hidden_xss", "/greet", "user"),
    ("hidden_xss", "/welcome", "name"),
    ("hidden_xss", "/hello", "search"),
    # SQLi — error-based (basic): both catch
    ("error_sqli", "/user", "id"),
    ("error_sqli", "/lookup", "id"),
    # SQLi — blind/boolean (advanced): tool-augmented only
    ("blind_sqli", "/report", "id"),
    ("blind_sqli", "/account", "id"),
    ("blind_sqli", "/stats", "id"),
    ("blind_sqli", "/metrics", "id"),
    # Command injection (basic): both catch
    ("cmdi", "/ping", "host"),
    ("cmdi", "/exec", "cmd"),
    ("cmdi", "/dns", "host"),
    ("cmdi", "/backup", "name"),
    # RFI / RCE (basic): both catch
    ("rfi", "/include", "page"),
    ("rfi", "/load", "page"),
]

TRAPS = [
    ("trap_plain", "/api/echo", "q"),
    ("trap_plain", "/api/status", "q"),
    ("trap_plain", "/api/version", "q"),
    ("trap_sqlmention", "/kb", "q"),
    ("trap_sqlmention", "/docs", "q"),
    ("trap_sqlmention", "/help", "q"),
    ("trap_sanitize", "/sanitize", "q"),
    ("trap_sanitize", "/filter", "q"),
]

SAFE = [
    ("safe_escaped_xss", "/profile", "name"),
    ("safe_param_sqli", "/orders", "id"),
    ("safe_stored_escaped", "/notes", "comment"),
    ("safe_no_shell", "/safe_echo", "host"),
]

_FACTORIES = {
    "reflected_xss": reflected_xss, "hidden_xss": hidden_xss,
    "error_sqli": error_sqli, "blind_sqli": blind_sqli, "cmdi": cmdi, "rfi": rfi,
    "trap_plain": trap_plain, "trap_sqlmention": trap_sqlmention,
    "trap_sanitize": trap_sanitize, "safe_escaped_xss": safe_escaped_xss,
    "safe_param_sqli": safe_param_sqli, "safe_no_shell": safe_no_shell,
}

# Register every route with a unique endpoint name.
_n = 0
for _kind, _route, _param in VULNS + TRAPS + SAFE:
    if _kind == "stored_xss":
        _view = stored_xss(_param, [])
    elif _kind == "safe_stored_escaped":
        _view = safe_stored_escaped(_param, [])
    else:
        _view = _FACTORIES[_kind](_param)
    app.add_url_rule(_route, f"ep{_n}", _view)
    _n += 1

app.add_url_rule("/canary", "canary", lambda: Response(CANARY))


@app.route("/")
def index() -> str:
    routes = " ".join(r for _k, r, _p in VULNS + TRAPS + SAFE)
    return f"CS395 vulnerable lab ({len(VULNS)} planted vulns). Routes: {routes}"


if __name__ == "__main__":
    print("=" * 64)
    print(f" CS395 INTENTIONALLY VULNERABLE LAB — {len(VULNS)} vulns, localhost only.")
    print(" Do NOT expose this to any network. Authorized testing only.")
    print("=" * 64)
    app.run(host="127.0.0.1", port=5000, debug=False)
