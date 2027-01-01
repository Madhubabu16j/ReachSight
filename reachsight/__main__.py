"""ReachSight command line.

    reachsight                          open the app
    reachsight scan EXPORT [EXPORT...]  read AWS, Azure or Google Cloud exports (found automatically) and report
    reachsight demo                     the same on the built-in demo estate (AWS · Azure · Google Cloud)
    reachsight live aws --region R      export with your own login into a temporary folder, then scan it
    reachsight diff OLD NEW             what changed between two scans (exports, Terraform, or saved JSON reports)
    reachsight prove EXPORT --i-own-these   optional: confirm open paths with plain TCP connections
    reachsight ask EXPORT "question"    optional: ask a model running on this computer (Ollama)
"""
import argparse
import json
import os
import sys

from . import __version__, engine, findings, ir, load

FORMATS = ("text", "html", "json", "csv", "sarif", "docx", "xlsx", "pdf")
BINARY = ("docx", "xlsx", "pdf")


def report_body(fmt, topo, regions, warnings, sources=()):
    if fmt == "text":
        return findings.text(topo, regions, warnings)
    if fmt == "html":
        from . import html
        return html.render(topo, regions, warnings, sources)
    if fmt in BINARY:
        try:
            from . import office
        except ImportError:   # the one-file copy leaves the Word/Excel/PDF writer out to stay small
            raise SystemExit(f"this copy has no .{fmt} writer: put reachsight-azure-app.py (the second file) in the "
                             "same folder and try again, or use --out report.html / .csv / .json") from None
        return office.WRITERS[fmt](topo, regions, warnings)
    from . import report
    return report.WRITERS[fmt](topo, regions, warnings)


def write_report(path, body):
    """Word, Excel and PDF are bytes; the others are text."""
    if isinstance(body, bytes):
        with open(path, "wb") as fh:
            fh.write(body)
    else:
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(body)


def analyse(paths, save_model=None):
    raw, warnings, kinds = load.load(paths)
    if save_model:
        with open(save_model, "w", encoding="utf-8") as fh:
            json.dump(raw, fh, indent=1)
    topo = ir.load(raw)
    return topo, engine.analyse(topo), warnings, kinds


def _fmt_from_name(name):
    ext = name.lower().rsplit(".", 1)[-1]
    return {"htm": "html", "html": "html", "json": "json", "csv": "csv", "sarif": "sarif", "docx": "docx", "xlsx": "xlsx",
            "pdf": "pdf"}.get(ext)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="reachsight", description="Which servers, and which AI, can the internet really "
                                 "reach? Offline and read-only, for AWS · Azure · Google Cloud.")
    ap.add_argument("--version", action="version", version=f"ReachSight {__version__}")
    sp = ap.add_subparsers(dest="cmd")
    for name, hlp in (("scan", "analyse export folders or saved models"), ("demo", "analyse the built-in demo estate")):
        sc = sp.add_parser(name, help=hlp)
        if name == "scan":
            sc.add_argument("paths", nargs="+", metavar="EXPORT", help="export folder or file (AWS, Azure, Google Cloud, or a saved model)")
        sc.add_argument("--format", choices=FORMATS, help="default: text on screen, or taken from --out's extension")
        sc.add_argument("--out", metavar="FILE", help="write the report to FILE")
        sc.add_argument("--save-model", metavar="FILE", help="also write the translated model")
        sc.add_argument("--fail-on", choices=["reachable", "ai", "never"], default="never",
                        help="exit code 1 if anything reachable / any AI asset reachable (for pipelines)")
        sc.add_argument("--full-outbound", action="store_true",
                        help="check where every server can send data, with no time limit (AI workloads always are)")
    pr = sp.add_parser("prove", help="optional: TCP-connect to the open paths (your own addresses only)")
    pr.add_argument("paths", nargs="+", metavar="EXPORT")
    pr.add_argument("--i-own-these", action="store_true", help="required: you own or may test these addresses")
    ak = sp.add_parser("ask", help="optional: ask a local Ollama model about the report")
    ak.add_argument("paths", nargs="+", metavar="EXPORT", help="exports, then the question as the last argument")
    ak.add_argument("--model", help="Ollama model name (default: the first one installed)")
    df = sp.add_parser("diff", help="what changed between two scans")
    df.add_argument("old", help="older scan: export folder, Terraform file, saved model or saved JSON report")
    df.add_argument("new", help="newer scan, same kinds")
    df.add_argument("--format", choices=("text", "json", "html"), help="default: text, or taken from --out")
    df.add_argument("--out", metavar="FILE")
    df.add_argument("--fail-on", choices=["new", "never"], default="never",
                    help="exit code 1 if the new scan opens anything the old one did not (for pipelines)")
    lv = sp.add_parser("live", help="export with your own cloud login, then scan (read-only)", add_help=False)
    lv.add_argument("cloud", choices=["aws", "azure", "gcp"])
    lv.add_argument("rest", nargs=argparse.REMAINDER,
                    help="the export options (for example --region eu-west-1), plus --report FILE and --keep FOLDER")
    sp.add_parser("gui", help="open the app")
    ex = sp.add_parser("export", help="read-only export with your own cloud login (aws, azure or gcp)", add_help=False)
    ex.add_argument("cloud", choices=["aws", "azure", "gcp"])
    ex.add_argument("rest", nargs=argparse.REMAINDER)
    a = ap.parse_args(argv)
    if getattr(a, "full_outbound", False):
        from . import egress
        egress.LIMIT = egress.EACH = None

    if a.cmd in (None, "gui"):
        if a.cmd is None and getattr(sys, "frozen", False) and sys.platform == "win32":
            import ctypes  # double-clicked Windows program: let the empty console window go
            ctypes.windll.kernel32.FreeConsole()
        from . import gui
        return gui.main()
    if a.cmd == "export":
        import importlib
        return importlib.import_module(f".export.{a.cloud}", __package__).main(a.rest) or 0

    from .collect import CollectError
    if a.cmd == "diff":
        return run_diff(a)
    if a.cmd == "live":
        return run_live(a)
    paths = load.demo_paths() if a.cmd == "demo" else a.paths
    question = None
    if a.cmd == "ask":
        if len(paths) < 2:
            ap.error("ask needs at least one export and a question")
        paths, question = paths[:-1], paths[-1]
    try:
        topo, regions, warnings, kinds = analyse(paths, getattr(a, "save_model", None))
    except (CollectError, ir.IRError, OSError, ValueError) as e:
        print(f"reachsight: {e}", file=sys.stderr)
        return 2

    if a.cmd == "prove":
        from . import prove
        demo = {os.path.normcase(os.path.abspath(p)) for p in load.demo_paths()}
        if any(os.path.normcase(os.path.abspath(p)) in demo for p in paths):
            print("reachsight: prove only works on your own export; the demo's addresses are made up "
                  "and belong to other people on the real internet", file=sys.stderr)
            return 2
        try:
            prove.run(topo, regions, a.i_own_these)
        except PermissionError as e:
            print(f"reachsight: {e}", file=sys.stderr)
            return 2
        return 0
    if a.cmd == "ask":
        from . import ask
        try:
            model, answer = ask.ask(question, topo, regions, warnings, a.model)
        except (RuntimeError, ValueError, OSError) as e:
            print(f"reachsight: {e}", file=sys.stderr)
            return 2
        print(f"[{model}, running on this computer]\n{answer}")
        return 0

    fmt = a.format or (_fmt_from_name(a.out) if a.out else None) or "text"
    if fmt in BINARY and not a.out:
        print(f"reachsight: a {fmt} report needs --out FILE", file=sys.stderr)
        return 2
    body = report_body(fmt, topo, regions, warnings, [p for p, _ in kinds] if a.cmd == "scan" else ["built-in demo"])
    if a.out:
        write_report(a.out, body)
        print(f"wrote {a.out}")
    else:
        try:
            print(body)
        except BrokenPipeError:
            pass
    if a.fail_on != "never":
        fs = [f for f in findings.build(topo, regions) if f.status != "blocked"]
        if a.fail_on == "ai":
            fs = [f for f in fs if f.ai] + [m for m in getattr(topo, "managed", []) if m.get("public") == "open" and m.get("ai", True)]
        return 1 if fs else 0
    return 0


def run_diff(a):
    from . import diff
    from .collect import CollectError
    try:
        d = diff.compare(diff.snapshot([a.old]), diff.snapshot([a.new]))
    except (CollectError, ir.IRError, OSError, ValueError) as e:
        print(f"reachsight: {e}", file=sys.stderr)
        return 2
    fmt = a.format or ({"json": "json", "html": "html", "htm": "html"}.get(a.out.lower().rsplit(".", 1)[-1])
                       if a.out else None) or "text"
    body = {"text": diff.text, "html": diff.html, "json": lambda x: json.dumps(x, indent=1)}[fmt](d)
    if a.out:
        with open(a.out, "w", encoding="utf-8", newline="") as fh:
            fh.write(body)
        print(f"wrote {a.out}")
    else:
        print(body)
    return 1 if a.fail_on == "new" and diff.worse(d) else 0


def _take(rest, flag):
    if flag in rest:
        i = rest.index(flag)
        if i + 1 >= len(rest):
            raise SystemExit(f"reachsight: {flag} needs a value")
        val = rest[i + 1]
        del rest[i:i + 2]
        return val
    return None


def run_live(a):
    import importlib
    import tempfile
    rest = list(a.rest)
    if "--out" in rest:
        print("reachsight: live chooses the export folder itself; use --keep FOLDER to keep it, "
              "and --report FILE for the report", file=sys.stderr)
        return 2
    report, keep = _take(rest, "--report"), _take(rest, "--keep")
    full = ["--full-outbound"] if "--full-outbound" in rest else []
    rest = [x for x in rest if x != "--full-outbound"]
    exporter = importlib.import_module(f".export.{a.cloud}", __package__)
    with tempfile.TemporaryDirectory(prefix="reachsight-") as tmp:
        folder = keep or tmp
        code = exporter.main(rest + ["--out", folder]) or 0
        if code:
            return code
        args = ["scan", folder] + (["--out", report] if report else []) + full
        import time
        began = time.monotonic()
        code = main(args)
        print(f"working out the paths and writing the report took {time.monotonic() - began:.1f}s")
        return code


if __name__ == "__main__":
    sys.exit(main())
