"""reachsight scan --azure <folder> | --aws <folder> | --gcp <folder> | --model <model.json>   [--save-model out.json]"""
import argparse
import json
import sys

from . import engine, findings, ir


def main(argv=None):
    ap = argparse.ArgumentParser(prog="reachsight", description="Which servers can the internet really reach, gate by gate.")
    sp = ap.add_subparsers(dest="cmd", required=True)
    sc = sp.add_parser("scan", help="analyse an export folder or a saved model (offline, read-only)")
    src = sc.add_mutually_exclusive_group(required=True)
    src.add_argument("--azure", metavar="FOLDER", help="folder written by export/azure_export.py")
    src.add_argument("--aws", metavar="FOLDER", help="folder written by export/aws_export.py")
    src.add_argument("--gcp", metavar="FOLDER", help="folder written by export/gcp_export.py")
    src.add_argument("--model", metavar="FILE", help="a ReachSight model JSON (reachsight-ir/1)")
    sc.add_argument("--save-model", metavar="FILE", help="also write the translated model")
    sc.add_argument("--format", choices=["text", "json", "csv", "sarif"], default="text")
    sc.add_argument("--out", metavar="FILE", help="write the report to FILE instead of the screen")
    a = ap.parse_args(argv)

    from .collect import CollectError
    warnings = []
    try:
        raw, warnings = load_input(a)
    except (CollectError, OSError, ValueError) as e:
        print(f"reachsight: {e}", file=sys.stderr)
        return 2
    if a.save_model:
        with open(a.save_model, "w", encoding="utf-8") as fh:
            json.dump(raw, fh, indent=1)
    try:
        topo = ir.load(raw)
    except ir.IRError as e:
        print(f"reachsight: {e}", file=sys.stderr)
        return 2
    regions = engine.analyse(topo)
    if a.format == "text":
        body = findings.text(topo, regions, warnings)
    else:
        from . import report
        body = report.WRITERS[a.format](topo, regions, warnings)
    if a.out:
        with open(a.out, "w", encoding="utf-8", newline="") as fh:
            fh.write(body)
        print(f"wrote {a.out}")
    else:
        print(body)
    return 0


def load_input(a):
    if a.azure:
        from .collect import azure
        return azure.convert_folder(a.azure)
    if a.aws:
        from .collect import aws
        return aws.convert_folder(a.aws)
    if a.gcp:
        from .collect import gcp
        return gcp.convert_folder(a.gcp)
    with open(a.model, encoding="utf-8") as fh:
        raw = json.load(fh)
    return raw, raw.get("warnings", [])


if __name__ == "__main__":
    sys.exit(main())
