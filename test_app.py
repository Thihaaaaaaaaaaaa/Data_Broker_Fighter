"""
Mocked tests for app.py's proxy/parsing logic.

This sandbox's outbound network doesn't include api.xposedornot.com, so these
tests stand in a fake `requests.Response` built from the exact JSON shapes
published in XposedOrNot's own API docs (https://xposedornot.com/api_doc) and
check that our /api/check-email and /api/check-password routes parse them
correctly, including the "not found" / clean cases.
"""

from unittest.mock import patch, MagicMock

import app as appmodule

client = appmodule.app.test_client()


def _fake_response(status_code=200, json_data=None):
    r = MagicMock()
    r.status_code = status_code
    r.json.return_value = json_data or {}
    return r


def reset_rate_limiter():
    appmodule._calls.clear()


# ---------------------------------------------------------------------------
# /api/check-email
# ---------------------------------------------------------------------------

BREACH_FOUND_PAYLOAD = {
    "BreachMetrics": {
        "risk": [{"risk_label": "Low", "risk_score": 3}],
    },
    "BreachesSummary": {"site": "SweClockers"},
    "ExposedBreaches": {
        "breaches_details": [
            {
                "breach": "SweClockers",
                "details": "SweClockers experienced a data breach in early 2015.",
                "domain": "sweclockers.com",
                "industry": "Electronics",
                "password_risk": "hardtocrack",
                "searchable": "Yes",
                "verified": "Yes",
                "xposed_data": "Usernames;Email addresses;Passwords",
                "xposed_date": "2015",
                "xposed_records": 254967,
            }
        ]
    },
    "PastesSummary": {"cnt": 0, "domain": "", "tmpstmp": ""},
}

BREACH_CLEAN_PAYLOAD = {
    "BreachMetrics": None,
    "BreachesSummary": {"site": ""},
    "ExposedBreaches": None,
    "ExposedPastes": None,
    "PasteMetrics": None,
    "PastesSummary": {"cnt": 0, "domain": "", "tmpstmp": ""},
}


def test_check_email_rejects_bad_format():
    resp = client.get("/api/check-email?email=not-an-email")
    assert resp.status_code == 400
    assert resp.get_json()["ok"] is False
    print("PASS: bad email format -> 400")


def test_check_email_found():
    reset_rate_limiter()
    with patch.object(appmodule.requests, "get", return_value=_fake_response(200, BREACH_FOUND_PAYLOAD)):
        resp = client.get("/api/check-email?email=test@example.com")
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["ok"] is True
    assert body["found"] is True
    assert body["riskLabel"] == "Low"
    assert len(body["breaches"]) == 1
    assert body["breaches"][0]["name"] == "SweClockers"
    assert "Passwords" in body["breaches"][0]["exposedData"]
    print("PASS: check-email found ->", body["breaches"][0]["name"], body["riskLabel"])


def test_check_email_clean():
    reset_rate_limiter()
    with patch.object(appmodule.requests, "get", return_value=_fake_response(200, BREACH_CLEAN_PAYLOAD)):
        resp = client.get("/api/check-email?email=clean@example.com")
    body = resp.get_json()
    assert resp.status_code == 200
    assert body["found"] is False
    assert body["breaches"] == []
    print("PASS: check-email clean -> found=False")


def test_check_email_upstream_429():
    reset_rate_limiter()
    with patch.object(appmodule.requests, "get", return_value=_fake_response(429, {})):
        resp = client.get("/api/check-email?email=test@example.com")
    assert resp.status_code == 429
    print("PASS: upstream 429 propagates as friendly 429")


def test_check_email_local_rate_limit():
    reset_rate_limiter()
    with patch.object(appmodule.requests, "get", return_value=_fake_response(200, BREACH_CLEAN_PAYLOAD)):
        for _ in range(appmodule.MAX_CALLS_PER_WINDOW):
            r = client.get("/api/check-email?email=test@example.com")
            assert r.status_code == 200
        blocked = client.get("/api/check-email?email=test@example.com")
    assert blocked.status_code == 429
    print("PASS: local rate limiter kicks in after", appmodule.MAX_CALLS_PER_WINDOW, "calls")


# ---------------------------------------------------------------------------
# /api/check-password
# ---------------------------------------------------------------------------

PASSWORD_FOUND_PAYLOAD = {
    "SearchPassAnon": {
        "anon": "808d63ba47",
        "char": "D:6;A:0;S:0;L:6",
        "count": "11999477",
        "wordlist": 0,
    }
}

PASSWORD_CLEAN_PAYLOAD = {"Error": "Not found"}


def test_check_password_rejects_bad_prefix():
    resp = client.get("/api/check-password?prefix=not-hex!!")
    assert resp.status_code == 400
    print("PASS: bad hash prefix -> 400")


def test_check_password_found():
    reset_rate_limiter()
    with patch.object(appmodule.requests, "get", return_value=_fake_response(200, PASSWORD_FOUND_PAYLOAD)):
        resp = client.get("/api/check-password?prefix=808d63ba47")
    body = resp.get_json()
    assert body["found"] is True
    assert body["count"] == 11999477
    assert body["composition"]["L"] == "6"
    print("PASS: check-password found -> count", body["count"], "composition", body["composition"])


def test_check_password_clean():
    reset_rate_limiter()
    with patch.object(appmodule.requests, "get", return_value=_fake_response(200, PASSWORD_CLEAN_PAYLOAD)):
        resp = client.get("/api/check-password?prefix=aaaaaaaaaa")
    body = resp.get_json()
    assert body["found"] is False
    print("PASS: check-password clean -> found=False")


def test_index_page_renders():
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"Exposure Check" in resp.data or b"EXPOSURE" in resp.data.upper()
    print("PASS: index page renders 200 with expected content")


if __name__ == "__main__":
    tests = [v for k, v in list(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
    print(f"\n{len(tests)} tests passed.")
