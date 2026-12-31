"""Command line, HTML report, prove and ask modes, and the app window."""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from reachsight import ask, html, load, prove  # noqa: E402
from reachsight.__main__ import analyse, main  # noqa: E402
import test_gcp  # noqa: E402

FIX = os.path.join(HERE, "fixtures")


def quiet(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class Detect(unittest.TestCase):
    def test_folders_and_files(self):
        self.assertEqual(load.detect(os.path.join(FIX, "aws")), "aws")
        self.assertEqual(load.detect(os.path.join(FIX, "gcp")), "gcp")
        self.assertEqual(load.detect(os.path.join(FIX, "azure")), "azure")
        self.assertEqual(load.detect(os.path.join(FIX, "gcp", "gcp.json")), "gcp")
        with tempfile.TemporaryDirectory() as d:
            m = os.path.join(d, "model.json")
            quiet(["scan", os.path.join(FIX, "aws"), "--save-model", m, "--out", os.devnull])
            self.assertEqual(load.detect(m), "model")
            self.assertEqual(quiet(["scan", m])[0], 0)
            self.assertEqual(quiet(["scan", d + "/empty-missing"])[0], 2)

    def test_demo_covers_three_clouds(self):
        code, out, _ = quiet(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("11 public addresses checked -> 8 servers truly reachable", out)
        self.assertIn("would raise 8 'open to the internet' warnings", out)
        self.assertIn("fix: Change rule AllowOllama in nsg-ollama (it lets anyone in on 11434)", out)
        self.assertIn("support-bot can reach any website", out)
        for word in ("54.3.3.3", "52.5.5.5", "34.2.2.2", "[OPEN] aoai-chat-prod"):
            self.assertIn(word, out)

    def test_fail_on(self):
        self.assertEqual(quiet(["demo", "--fail-on", "reachable"])[0], 1)
        self.assertEqual(quiet(["demo", "--fail-on", "ai"])[0], 1)
        self.assertEqual(quiet(["demo", "--fail-on", "never"])[0], 0)

    def test_format_from_extension(self):
        with tempfile.TemporaryDirectory() as d:
            for ext, probe in (("html", "<!doctype html>"), ("json", '"format": "reachsight-report/1"'),
                               ("csv", "status,public_address"), ("sarif", '"version": "2.1.0"')):
                p = os.path.join(d, "r." + ext)
                self.assertEqual(quiet(["demo", "--out", p])[0], 0)
                with open(p, encoding="utf-8") as fh:
                    self.assertIn(probe, fh.read())

    def test_word_excel_pdf(self):
        import zipfile
        from xml.dom import minidom
        with tempfile.TemporaryDirectory() as d:
            for ext in ("docx", "xlsx", "pdf"):
                p = os.path.join(d, "r." + ext)
                self.assertEqual(quiet(["demo", "--out", p])[0], 0)
                if ext == "pdf":
                    with open(p, "rb") as fh:
                        b = fh.read()
                    self.assertTrue(b.startswith(b"%PDF-1.4") and b.rstrip().endswith(b"%%EOF"))
                    self.assertIn(b"THE INTERNET", b)
                    continue
                with zipfile.ZipFile(p) as z:
                    text = ""
                    for n in z.namelist():
                        if n.endswith(".xml") or n.endswith(".rels"):
                            minidom.parseString(z.read(n))  # every part is well-formed XML
                            text += z.read(n).decode("utf-8")
                self.assertIn("34.2.2.2", text)
                self.assertIn("THE INTERNET" if ext == "docx" else "aoai-chat-prod", text)
        self.assertEqual(quiet(["demo", "--format", "pdf"])[0], 2)  # binary needs --out


class Html(unittest.TestCase):
    def test_every_value_escaped(self):
        data = test_gcp.project()
        data["projects"]["p1"]["forwarding_rules"][0]["name"] = "<script>alert(1)</script>"
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "x"))
            with open(os.path.join(d, "x", "gcp.json"), "w", encoding="utf-8") as fh:
                json.dump(data, fh)
            topo, regions, warnings, _ = analyse([os.path.join(d, "x")])
        page = html.render(topo, regions, warnings)
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertIn("default-src 'none'", page)  # the page itself cannot load or run anything


class Prove(unittest.TestCase):
    def setUp(self):
        self.topo, self.regions, _, _ = analyse(load.demo_paths())

    def test_needs_consent(self):
        with self.assertRaises(PermissionError):
            prove.run(self.topo, self.regions, owned=False, out=lambda s: None)
        self.assertEqual(quiet(["prove", os.path.join(FIX, "aws")])[0], 2)

    def test_only_exported_addresses_and_rate_limited(self):
        calls, sleeps = [], []
        res = prove.run(self.topo, self.regions, True, out=lambda s: None,
                        connect=lambda ip, port: calls.append((ip, port)) or "refused", sleep=sleeps.append)
        public = {str(p) for p in ("34.1.1.1", "34.2.2.2", "34.3.3.3", "52.1.1.1", "52.5.5.5", "54.1.1.1", "54.2.2.2", "54.3.3.3")}
        self.assertTrue(calls and {ip for ip, _ in calls} <= public)
        self.assertIn(("52.5.5.5", 11434), calls)
        self.assertEqual(len(sleeps), len(calls) - 1)
        self.assertTrue(all(s >= 1 / prove.RATE for s in sleeps))
        self.assertLessEqual(len(res), prove.LIMIT)

    def test_refuses_demo(self):
        with mock.patch.object(prove, "run") as run:
            code, _, err = quiet(["prove", load.demo_paths()[0], "--i-own-these"])
        self.assertEqual(code, 2)
        self.assertIn("own export", err)
        run.assert_not_called()

    def test_port_text(self):
        self.assertEqual(prove.ports_from_text("22, 8888"), [22, 8888])
        self.assertEqual(prove.ports_from_text("1000-1100"), list(range(1000, 1010)))
        self.assertIn(11434, prove.ports_from_text("all ports"))


class Ask(unittest.TestCase):
    def test_local_only(self):
        topo, regions, w, _ = analyse(load.demo_paths())
        with self.assertRaises(ValueError):
            ask.ask("q", topo, regions, w, host="http://203.0.113.5:11434")
        with self.assertRaises(ValueError):
            ask.ask("q", topo, regions, w, host="https://api.example.com")

    def test_clear_message_without_ollama(self):
        topo, regions, w, _ = analyse(load.demo_paths())
        with self.assertRaises(RuntimeError) as cm:
            ask.ask("q", topo, regions, w, host="http://127.0.0.1:9")  # nothing listens on port 9
        self.assertIn("Ollama", str(cm.exception))


class Window(unittest.TestCase):
    def test_app_loads_demo(self):
        try:
            import tkinter as tk
            root = tk.Tk()
        except Exception as e:  # no display (CI on Linux without one), or Tk missing
            self.skipTest(f"no display: {e}")
        from reachsight import gui
        root.withdraw()
        app = gui.App(root)
        from reachsight.__main__ import analyse as an
        app.done(load.demo_paths(), "demo", an(load.demo_paths()), None)
        self.assertEqual(len(app.tree.get_children()), 8)
        self.assertEqual([v.get() for v in app.tile_vars], ["11", "8", "5", "3", "0"])
        app.show()
        self.assertIn("The whole path, gate by gate", app.detail.get("1.0", "end"))
        self.assertIn("step by step", app.detail.get("1.0", "end"))
        boxes = gui.chain(app.rows[app.tree.selection()[0]].path)
        self.assertEqual((boxes[0][1], boxes[-2][3], boxes[-1][0]), ("THE INTERNET", "srv", "the reply"))
        root.destroy()


if __name__ == "__main__":
    unittest.main()
