"""pathlens scan --azure <folder> | --aws <folder> | --model <model.json>   [--save-model out.json]"""
import argparse
import json
import sys

from . import engine, findings, ir


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pathlens", description="Which servers can the internet really reach, gate by gate.")
    sp = ap.add_subparsers(dest="cmd", required=True)
    sc = sp.add_parser("scan", help="analyse an export folder or a saved model (offline, read-only)")
    src = sc.add_mutually_exclusive_group(required=True)
    src.add_argument("--azure", metavar="FOLDER", help="folder written by export/azure_export.py")
    src.add_argument("--aws", metavar="FOLDER", help="folder written by export/aws_export.py")
    src.add_argument("--model", metavar="FILE", help="a PathLens model JSON (pathlens-ir/1)")
    sc.add_argument("--save-model", metavar="FILE", help="also write the translated model")
    a = ap.parse_args(argv)

    warnings = []
    if a.azure:
        from .collect import azure
        raw, warnings = azure.convert_folder(a.azure)
    elif a.aws:
        from .collect import aws
        raw, warnings = aws.convert_folder(a.aws)
    else:
        with open(a.model, encoding="utf-8") as fh:
            raw = json.load(fh)
        warnings = raw.get("warnings", [])
    if a.save_model:
        with open(a.save_model, "w", encoding="utf-8") as fh:
            json.dump(raw, fh, indent=1)
    try:
        topo = ir.load(raw)
    except ir.IRError as e:
        print(f"pathlens: {e}", file=sys.stderr)
        return 2
    print(findings.text(topo, engine.analyse(topo), warnings))
    return 0


if __name__ == "__main__":
    sys.exit(main())
