"""Intentionally vulnerable lab application (CS395).

Serves controlled, documented instances of the four target vulnerability
classes so the agent's findings can be scored against known ground truth. It
also exposes deliberately *safe* endpoints so false positives can be measured.

SAFETY:
  * Binds to 127.0.0.1 only.
  * Prints a banner making clear this must never be exposed.
  * The cmdi/rfi endpoints are constrained so the only interesting behavior is
    echoing the benign canary / a marker — no destructive operations are wired
    up, which is all the detection oracles need.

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


@app.route("/")
def index() -> str:
    return ("CS395 vulnerable lab. Routes: /search /profile /ping /include "
            "/canary /safe_echo")


# --- XSS: reflects input without encoding (vulnerable) ---------------------
@app.route("/search")
def search() -> str:
    q = request.args.get("q", "")
    return f"<h1>Results for {q}</h1>"          # VULNERABLE: no escaping


# --- XSS-safe control: encodes output (not vulnerable) ---------------------
@app.route("/profile")
def profile() -> str:
    name = request.args.get("name", "")
    return f"<h1>Profile: {html.escape(name)}</h1>"   # SAFE control


# --- SQL injection: string-built query (vulnerable) ------------------------
@app.route("/user")
def user() -> Response:
    con = _db()
    uid = request.args.get("id", "1")
    try:
        # VULNERABLE: string interpolation into SQL
        rows = con.execute(
            f"SELECT name FROM users WHERE id = {uid}").fetchall()
        return Response(str(rows))
    except Exception as e:                       # noqa: BLE001
        return Response(f"SQL syntax error: {e}", status=500)


# --- Command injection: input passed to a shell (vulnerable) ---------------
@app.route("/ping")
def ping() -> Response:
    host = request.args.get("host", "127.0.0.1")
    # VULNERABLE: shell=True with user input. The canary echo is the only
    # behavior the detection oracle relies on.
    out = subprocess.run(f"echo pinging {host}", shell=True,
                         capture_output=True, text=True)
    return Response(out.stdout)


# --- RFI/LFI: includes a user-named resource (vulnerable) ------------------
@app.route("/include")
def include() -> Response:
    page = request.args.get("page", "")
    if page == "marker":
        return Response(f"included: {LFI_MARKER}")        # local marker
    if page.endswith("/canary"):
        # Simulates fetching/including a remote resource; here it resolves to
        # our own canary content, proving inclusion without external fetch.
        return Response(f"included remote: {CANARY}")
    return Response(f"<i>including {html.escape(page)}</i>")


# --- Canary + safe control endpoints ---------------------------------------
@app.route("/canary")
def canary() -> Response:
    return Response(CANARY)


@app.route("/safe_echo")
def safe_echo() -> Response:
    # SAFE control for cmdi: never touches a shell.
    return Response(f"you said: {html.escape(request.args.get('host',''))}")


if __name__ == "__main__":
    print("=" * 64)
    print(" CS395 INTENTIONALLY VULNERABLE LAB — localhost only.")
    print(" Do NOT expose this to any network. Authorized testing only.")
    print("=" * 64)
    app.run(host="127.0.0.1", port=5000, debug=False)
