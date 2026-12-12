"""
Standalone static server for ROCK BANK LAB Public Website.

Binds by default to http://127.0.0.1:4173 so it never conflicts with the
ROCK BANK LAB training platform (gateway :8080, bank :5000, academy :5001).
"""
import functools
import http.server
import os

ROOT = os.path.dirname(os.path.abspath(__file__))
HOST = os.environ.get("WEBSITE_HOST", "127.0.0.1")
PORT = int(os.environ.get("WEBSITE_PORT", "4173"))


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".json": "application/json; charset=utf-8",
        ".svg": "image/svg+xml",
        ".pdf": "application/pdf",
        ".zip": "application/zip",
    }


def main():
    handler = functools.partial(QuietHandler, directory=ROOT)
    with http.server.ThreadingHTTPServer((HOST, PORT), handler) as httpd:
        print(f"ROCK BANK LAB Public Website serving at http://{HOST}:{PORT}", flush=True)
        print("(Separate from training platform on :8080 / :5000 / :5001)", flush=True)
        httpd.serve_forever()


if __name__ == "__main__":
    main()
