"""Web UI for the Phish Link Checker (standard library only).

Run:
    python app.py            # serves on http://127.0.0.1:8001
    python app.py --port 8080

Everything runs locally; no URL you check is sent anywhere.
"""

from __future__ import annotations

import argparse
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import urllib.parse

from checker import analyse_url

FORM_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Phish Link Checker</title>
<style>
body {{ font-family: sans-serif; max-width: 720px; margin: 2em auto; padding: 0 1em; }}
label {{ display: block; margin-top: 1em; font-weight: bold; }}
input {{ width: 100%; padding: 0.5em; margin-top: 0.25em; }}
button {{ margin-top: 1em; padding: 0.6em 1.2em; font-size: 1em; }}
.verdict {{ font-size: 1.4em; font-weight: bold; }}
li {{ margin-bottom: 0.5em; }}
</style></head>
<body>
<h1>Phish Link Checker</h1>
<p>Paste a link before you click it. The check runs on this computer —
the URL is not sent to any service.</p>
<form method="post" action="/">
  <label>Link to check
    <input name="url" value="{url}" placeholder="https://example.com/login">
  </label>
  <label>Text the link shows (optional — e.g. what the email claims it is)
    <input name="display_text" value="{display_text}" placeholder="paypal.com">
  </label>
  <button type="submit">Check this link</button>
</form>
{result}
</body></html>
"""

RESULT_HTML = """<hr>
<p class="verdict">{url}</p>
<p class="verdict">Verdict: {verdict} (score {score}/100)</p>
<ul>{findings}</ul>
<h2>What to do</h2>
<ul>{advice}</ul>
"""


def _render_result(report) -> str:
    findings = "".join(
        f"<li><b>[{f.points} pts] {html.escape(f.check)}</b> — "
        f"{html.escape(f.detail)}</li>"
        for f in report.findings
    ) or "<li>No warning signs found.</li>"
    advice = "".join(f"<li>{html.escape(a)}</li>" for a in report.advice)
    return RESULT_HTML.format(
        url=html.escape(report.url),
        verdict=html.escape(report.verdict),
        score=report.score,
        findings=findings,
        advice=advice,
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep the console quiet
        pass

    def _send(self, body: str) -> None:
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        self._send(FORM_HTML.format(url="", display_text="", result=""))

    def do_POST(self) -> None:  # noqa: N802 - http.server naming
        length = int(self.headers.get("Content-Length", 0))
        fields = urllib.parse.parse_qs(
            self.rfile.read(length).decode("utf-8", "replace"))
        url = fields.get("url", [""])[0].strip()
        display_text = fields.get("display_text", [""])[0].strip() or None
        report = analyse_url(url, display_text)
        self._send(FORM_HTML.format(
            url=html.escape(url),
            display_text=html.escape(display_text or ""),
            result=_render_result(report),
        ))


def main() -> None:
    parser = argparse.ArgumentParser(description="Phish Link Checker web UI")
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Serving on http://{args.host}:{args.port} — press Ctrl+C to stop")
    server.serve_forever()


if __name__ == "__main__":
    main()
