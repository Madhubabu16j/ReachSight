"""Optional: ask questions about a report in plain words, answered by a model running on THIS computer (Ollama).

Off by default. Talks only to Ollama on 127.0.0.1 (never a remote address, never a paid service). The
report summary is sent to that local model; nothing leaves the computer. If Ollama is not running, it says so.
"""
import json
import os
import urllib.error
import urllib.request

from . import report

HOST = "http://127.0.0.1:11434"
SYSTEM = ("You explain a cloud network exposure report to a busy engineer. Answer only from the report JSON given. "
          "If the report does not say, answer 'The report does not say.' Name the exact public address, server and port. "
          "Use short, plain sentences.")


def models(host=HOST, timeout=3):
    with urllib.request.urlopen(host + "/api/tags", timeout=timeout) as r:  # noqa: S310 - fixed local URL
        return [m["name"] for m in json.load(r).get("models", [])]


def ask(question, topo, regions, warnings=(), model=None, host=HOST, timeout=180):
    if not host.startswith(("http://127.0.0.1:", "http://localhost:", "http://[::1]:")):
        raise ValueError("ask mode only talks to a model on this computer (127.0.0.1)")
    try:
        names = models(host)
    except (urllib.error.URLError, OSError):
        raise RuntimeError("Ollama is not running on this computer. Install it from ollama.com, run "
                           "'ollama pull llama3.2', then try again. (This mode is optional.)") from None
    if not names:
        raise RuntimeError("Ollama has no models. Run 'ollama pull llama3.2' first.")
    model = model or os.environ.get("REACHSIGHT_MODEL") or names[0]
    data = json.loads(report.to_json(topo, regions, warnings))
    for f in data["findings"]:  # keep the prompt small: the path detail is not needed to answer most questions
        f.pop("path", None)
    body = json.dumps({"model": model, "stream": False, "options": {"temperature": 0},
                       "messages": [{"role": "system", "content": SYSTEM},
                                    {"role": "user", "content": "REPORT JSON:\n" + json.dumps(data) + "\n\nQUESTION: " + question}]})
    req = urllib.request.Request(host + "/api/chat", data=body.encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed local URL
        return model, json.load(r)["message"]["content"].strip()
