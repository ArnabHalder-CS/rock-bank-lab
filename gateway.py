"""
Unified Reverse Proxy Gateway for ROCK BANK LAB 2.0.

Provides a single IP and single entry point (`http://127.0.0.1:8080`) while
keeping the intentionally vulnerable ROCK Bank target (`:5000`) isolated from
the hardened Student Academy & Instructor Platform (`:5001`).

Routing:
- Host starting with `bank.` -> ROCK Bank upstream (`http://127.0.0.1:5000`)
- All other hosts (e.g. `127.0.0.1:8080`, `localhost:8080`) -> Academy & Instructor upstream (`http://127.0.0.1:5001`)
"""
import os
import requests
from flask import Flask, Response, jsonify, request

app = Flask(__name__, static_folder=None)

BANK_UPSTREAM = os.environ.get("BANK_UPSTREAM", "http://127.0.0.1:5000").rstrip("/")
PLATFORM_UPSTREAM = os.environ.get("PLATFORM_UPSTREAM", "http://127.0.0.1:5001").rstrip("/")

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "host",
}


def _upstream_ok(url: str) -> bool:
    try:
        r = requests.get(f"{url}/", timeout=1)
        return r.status_code < 500
    except Exception:
        return False


@app.route("/gateway/health")
def gateway_health():
    return jsonify({
        "gateway": "ok",
        "bank_upstream": BANK_UPSTREAM,
        "bank_reachable": _upstream_ok(BANK_UPSTREAM),
        "platform_upstream": PLATFORM_UPSTREAM,
        "platform_reachable": _upstream_ok(PLATFORM_UPSTREAM),
    })


@app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
@app.route("/<path:path>", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
def proxy(path: str):
    host_hdr = request.headers.get("Host", "").lower()
    upstream = BANK_UPSTREAM if host_hdr.startswith("bank.") else PLATFORM_UPSTREAM
    target_url = f"{upstream}/{path}"
    if request.query_string:
        target_url += "?" + request.query_string.decode("utf-8", errors="replace")

    fwd_headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in HOP_BY_HOP
    }
    fwd_headers["X-Forwarded-Host"] = request.headers.get("Host", "")
    fwd_headers["X-Forwarded-Proto"] = request.scheme

    try:
        resp = requests.request(
            method=request.method,
            url=target_url,
            headers=fwd_headers,
            data=request.get_data(),
            allow_redirects=False,
            timeout=15,
        )
    except requests.RequestException as exc:
        return Response(f"Upstream service unavailable ({upstream}): {exc}", status=502, mimetype="text/plain")

    out = Response(resp.content, status=resp.status_code)
    for k, v in resp.raw.headers.items() if getattr(resp, "raw", None) and resp.raw.headers else resp.headers.items():
        lk = k.lower()
        if lk in HOP_BY_HOP or lk == "content-encoding":
            continue
        if lk == "set-cookie":
            out.headers.add("Set-Cookie", v)
        else:
            out.headers[k] = v
    return out


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("GATEWAY_PORT", 8080))
    app.run(host=host, port=port, threaded=True, debug=False)
