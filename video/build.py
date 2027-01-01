"""Inline the logo, app screenshots and voice into video/build/index.html, then serve it on 127.0.0.1 so a
browser can record it. The recording is POSTed back to /save and written to video/out/.

    python video/build.py [port] [--short]
--short builds the posting cut (under 2 minutes) from video/short/voice: render("ReachSight-short", ...).
Open http://127.0.0.1:PORT/ and run  render("ReachSight-explainer", "ReachSight-explainer-phone")  in the page:
it draws every frame and writes finished MP4 files (1080p and 720p) to video/out/, no ffmpeg needed.
"""
import base64
import http.server
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def data_url(path, mime):
    with open(path, "rb") as fh:
        return f"data:{mime};base64," + base64.b64encode(fh.read()).decode()


def build(short=False):
    shots = os.path.join(HERE, "shots")   # the demo without its note, taken for the video (same 1400x860 window)
    data = {"logo": data_url(os.path.join(ROOT, "assets", "logo.png"), "image/png")}
    for k in ("app", "managed", "outbound", "services", "limits"):
        data[k] = data_url(os.path.join(shots, k + ".png"), "image/png")
    vdir = os.path.join(HERE, "short", "voice") if short else os.path.join(HERE, "voice")
    voice = [data_url(os.path.join(vdir, n), "audio/mpeg") for n in sorted(os.listdir(vdir)) if n.endswith(".mp3")]
    with open(os.path.join(HERE, "video.html"), encoding="utf-8") as fh:
        page = fh.read()
    if short:
        page = page.replace('const CUT = "full";', 'const CUT = "short";', 1)
    page = page.replace("const DATA = {}, VOICE = [];", f"const DATA = {json.dumps(data)}, VOICE = {json.dumps(voice)};", 1)
    os.makedirs(os.path.join(HERE, "build"), exist_ok=True)
    with open(os.path.join(HERE, "build", "index.html"), "w", encoding="utf-8") as fh:
        fh.write(page)
    print(f"built video/build/index.html ({len(page):,} bytes, {len(voice)} voice lines)")


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=os.path.join(HERE, "build"), **kw)

    def do_POST(self):
        m = re.match(r"/save\?name=([\w.-]+)&ext=(mp4|webm)$", self.path)
        if not m:
            self.send_error(404)
            return
        body = self.rfile.read(int(self.headers["Content-Length"]))
        out = os.path.join(HERE, "out")
        os.makedirs(out, exist_ok=True)
        p = os.path.join(out, f"{m.group(1)}.{m.group(2)}")
        with open(p, "wb") as fh:
            fh.write(body)
        print("saved", p, len(body), flush=True)
        self.send_response(200)
        self.end_headers()


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--short"]
    build(short="--short" in sys.argv)
    port = int(args[0]) if args else 8770
    print(f"serving http://127.0.0.1:{port}/", flush=True)
    http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
