#!/usr/bin/env python3
"""End-to-end smoke test through the Nginx proxy.

Usage: python3 scripts/smoke_nginx.py http://localhost:8080

Exercises login -> me -> refresh -> me -> investigations -> evil-origin
rejection against the public frontend entrypoint, proving the SPA-to-backend
path, cookie flags and the proxy trust model work in a real Docker network.
Prints only HTTP status codes; credentials come from the environment
(bootstrap admin values from .env, never printed).
"""

import json
import os
import sys
import urllib.error
import urllib.request

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080").rstrip("/")
ORIGIN = os.environ.get("LONEWOLF_SMOKE_ORIGIN", "http://localhost:8080")
EMAIL = os.environ.get("LONEWOLF_BOOTSTRAP_ADMIN_EMAIL", "admin@example.org")
PASSWORD = os.environ.get(
    "LONEWOLF_BOOTSTRAP_ADMIN_PASSWORD", "change-me-min-12-chars"
)


def request(method: str, path: str, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else b"{}"
    req = urllib.request.Request(
        BASE + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json", **(headers or {})},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def cookie_value(headers, name):
    for raw in headers.get_all("set-cookie") or []:
        part = raw.strip().split(";")[0]
        if part.startswith(name + "="):
            return part.split("=", 1)[1]
    return None


def main() -> int:
    results = []

    status, headers, body = request(
        "POST", "/api/v1/auth/login", {"email": EMAIL, "password": PASSWORD},
        {"Origin": ORIGIN},
    )
    assert status == 200, f"login failed: {status}"
    tokens = json.loads(body)
    refresh_cookie = cookie_value(headers, "lw_refresh")
    csrf_cookie = cookie_value(headers, "lw_csrf")
    assert refresh_cookie and csrf_cookie, "auth cookies missing"
    results.append(("login", status))

    set_cookies = " ".join(headers.get_all("set-cookie") or [])
    assert "HttpOnly" in set_cookies and "Path=/api/v1/auth" in set_cookies
    results.append(("cookie-flags", "ok"))

    status, _, body = request(
        "GET", "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert status == 200, f"me failed: {status}"
    results.append(("me", status))

    status, headers2, body = request(
        "POST", "/api/v1/auth/refresh", None,
        {
            "Origin": ORIGIN,
            "X-CSRF-Token": csrf_cookie,
            "Cookie": f"lw_refresh={refresh_cookie}",
        },
    )
    assert status == 200, f"refresh failed: {status}"
    new_tokens = json.loads(body)
    assert cookie_value(headers2, "lw_refresh")
    results.append(("refresh", status))

    status, _, _ = request(
        "GET", "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {new_tokens['access_token']}"},
    )
    assert status == 200, f"me after refresh failed: {status}"
    results.append(("me-after-refresh", status))

    status, _, body = request(
        "POST", "/api/v1/investigations",
        {"title": "CI smoke", "description": "smoke", "objective": "verify"},
        {
            "Origin": ORIGIN,
            "Authorization": f"Bearer {new_tokens['access_token']}",
            "X-CSRF-Token": csrf_cookie,
        },
    )
    assert status == 201, f"investigations failed: {status}"
    results.append(("investigations", status))

    status, _, _ = request(
        "POST", "/api/v1/auth/login", {"email": EMAIL, "password": PASSWORD},
        {"Origin": "https://evil.example.com"},
    )
    assert status == 403, f"evil origin not rejected: {status}"
    results.append(("evil-origin-login", status))

    for name, value in results:
        print(f"SMOKE {name}: {value}")
    print("SMOKE ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
