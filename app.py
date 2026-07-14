"""
Exposure Check — a small, free "security defence" web app.

What this backend does:
  - Serves the single-page frontend (templates/index.html + static/*)
  - Proxies TWO read-only checks to XposedOrNot's free, keyless public API:
      * /api/check-email     -> breach exposure for an email address
      * /api/check-password  -> exposure count for a password, via a
                                 k-anonymity hash-prefix (the real password
                                 never leaves the visitor's browser)
  - Applies a small in-memory rate limiter so one visitor can't burn the
    whole shared quota XposedOrNot grants to this app's outbound IP.

What this backend deliberately does NOT do:
  - It never writes anything a visitor submits to disk, a database, or logs.
    Every request is handled in memory and forgotten as soon as it's answered.
  - It never scrapes or automates requests against third-party data-broker
    sites. The broker directory in the frontend links straight to each
    company's own opt-out page; nothing is fetched server-side.

Docs for the upstream API this proxies: https://xposedornot.com/api_doc
"""

import os
import re
import time
from collections import defaultdict, deque

import requests
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

XON_BASE = "https://api.xposedornot.com/v1"
XON_PASSWORD_BASE = "https://passwords.xposedornot.com/api/v1"
USER_AGENT = "ExposureCheck/1.0 (independent free security-check tool)"
REQUEST_TIMEOUT = 8  # seconds

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,24}$")
HASH_PREFIX_RE = re.compile(r"^[a-f0-9]{10}$", re.IGNORECASE)

# ---------------------------------------------------------------------------
# Tiny in-memory rate limiter.
#
# XposedOrNot's free tier grants 2 req/sec, 25 req/hour, 100 req/day PER IP.
# Every visitor to this deployed app shares ONE outbound IP (this server's),
# so we cap our own traffic below XposedOrNot's hourly limit to leave
# headroom and fail with a friendly message instead of a raw 429.
#
# This resets whenever the process restarts (e.g. free-tier spin-down after
# 15 idle minutes) — acceptable for a demo; swap in Flask-Limiter + Redis
# if you outgrow it.
# ---------------------------------------------------------------------------
_calls = defaultdict(deque)
WINDOW_SECONDS = 3600
MAX_CALLS_PER_WINDOW = 20


def _rate_limited(bucket: str) -> bool:
    now = time.time()
    dq = _calls[bucket]
    while dq and now - dq[0] > WINDOW_SECONDS:
        dq.popleft()
    if len(dq) >= MAX_CALLS_PER_WINDOW:
        return True
    dq.append(now)
    return False


def _error(message: str, status: int = 502):
    return jsonify({"ok": False, "error": message}), status


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/healthz")
def healthz():
    # Lightweight endpoint for uptime pings / Render health checks.
    return jsonify({"ok": True})


@app.get("/api/check-email")
def check_email():
    email = (request.args.get("email") or "").strip()
    if not email or not EMAIL_RE.match(email):
        return _error("That doesn't look like a valid email address.", 400)

    if _rate_limited("email"):
        return _error(
            "This instance shares one lookup budget across every visitor, "
            "and it's temporarily exhausted. Try again in a few minutes.",
            429,
        )

    try:
        resp = requests.get(
            f"{XON_BASE}/breach-analytics",
            params={"email": email},
            headers={"User-Agent": USER_AGENT},
            timeout=REQUEST_TIMEOUT,
        )
    except requests.RequestException:
        return _error("Couldn't reach the breach-check service. Try again shortly.")

    if resp.status_code == 429:
        return _error("The breach-check service is rate-limiting this app right now. Try again in a few minutes.", 429)
    if resp.status_code == 404:
        return jsonify({"ok": True, "found": False, "breaches": [], "pasteCount": 0})
    if resp.status_code >= 500:
        return _error("The breach-check service is having issues. Try again shortly.")
    if resp.status_code != 200:
        return _error("The breach-check service returned an unexpected response.")

    try:
        data = resp.json()
    except ValueError:
        return _error("Got an unreadable response from the breach-check service.")

    exposed = data.get("ExposedBreaches")
    details = exposed.get("breaches_details") if exposed else None
    if not details:
        return jsonify({"ok": True, "found": False, "breaches": [], "pasteCount": 0})

    metrics = data.get("BreachMetrics") or {}
    risk_list = metrics.get("risk") or []
    risk_label = risk_list[0].get("risk_label") if risk_list else None
    risk_score = risk_list[0].get("risk_score") if risk_list else None

    breaches = []
    for b in details:
        exposed_data = [d.strip() for d in (b.get("xposed_data") or "").split(";") if d.strip()]
        breaches.append(
            {
                "name": b.get("breach") or "Unknown",
                "domain": b.get("domain") or "",
                "date": b.get("xposed_date") or "unknown",
                "records": b.get("xposed_records"),
                "exposedData": exposed_data,
                "description": b.get("details") or "",
                "industry": b.get("industry") or "",
            }
        )
    breaches.sort(key=lambda b: b["date"] or "", reverse=True)

    paste_count = ((data.get("PastesSummary") or {}).get("cnt")) or 0

    return jsonify(
        {
            "ok": True,
            "found": True,
            "riskLabel": risk_label,
            "riskScore": risk_score,
            "breaches": breaches,
            "pasteCount": paste_count,
        }
    )


@app.get("/api/check-password")
def check_password():
    # The client hashes the password locally (Keccak-512) and sends only the
    # first 10 hex characters — the k-anonymity model XposedOrNot uses for
    # this endpoint. The real password never reaches this server.
    prefix = (request.args.get("prefix") or "").strip().lower()
    if not HASH_PREFIX_RE.match(prefix):
        return _error("Invalid request.", 400)

    if _rate_limited("password"):
        return _error(
            "This instance shares one lookup budget across every visitor, "
            "and it's temporarily exhausted. Try again in a few minutes.",
            429,
        )

    try:
        resp = requests.get(
            f"{XON_PASSWORD_BASE}/pass/anon/{prefix}",
            headers={"User-Agent": USER_AGENT},
            timeout=REQUEST_TIMEOUT,
        )
    except requests.RequestException:
        return _error("Couldn't reach the password-check service. Try again shortly.")

    if resp.status_code == 429:
        return _error("Rate-limited right now. Try again in a few minutes.", 429)
    if resp.status_code == 404:
        return jsonify({"ok": True, "found": False})
    if resp.status_code >= 500:
        return _error("The password-check service is having issues. Try again shortly.")
    if resp.status_code != 200:
        return _error("The password-check service returned an unexpected response.")

    try:
        data = resp.json()
    except ValueError:
        return _error("Got an unreadable response from the password-check service.")

    if "Error" in data:
        return jsonify({"ok": True, "found": False})

    info = data.get("SearchPassAnon") or {}
    composition = {}
    for part in (info.get("char") or "").split(";"):
        if ":" in part:
            k, v = part.split(":", 1)
            composition[k] = v

    count_raw = info.get("count")
    try:
        count = int(count_raw)
    except (TypeError, ValueError):
        count = None

    return jsonify(
        {
            "ok": True,
            "found": True,
            "count": count,
            "composition": composition,
            "inWordlist": str(info.get("wordlist")) == "1",
        }
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
