"""Find out what a path holds (AWS, Azure or Google Cloud export, or a saved model) and load it.

Several paths can be scanned together, for example one export per cloud. Their models are merged into one;
names never collide because every cloud translator prefixes its own (eni:, nic:, vm:...).
"""
import json
import os

from .collect import CollectError

DEMO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo")
LISTS = ("networks", "subnets", "endpoints", "devices", "public_ips", "filters", "route_tables", "links",
         "routers", "assets", "managed")


def detect(path):
    """-> 'aws' | 'azure' | 'gcp' | 'terraform' | 'model'."""
    if os.path.isdir(path):
        names = set(os.listdir(path))
        if "aws.json" in names:
            return "aws"
        if "gcp.json" in names:
            return "gcp"
        if any(n.lower().endswith(".json") for n in names):
            return "azure"
        raise CollectError(f"{path}: no export files found (expected aws.json, gcp.json or Azure *.json files)")
    if not os.path.isfile(path):
        raise CollectError(f"{path}: no such file or folder")
    try:
        with open(path, encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as e:
        raise CollectError(f"{path}: not a JSON file ({e})") from None
    if isinstance(data, dict):
        if str(data.get("format", "")).startswith("reachsight-ir/"):
            return "model"
        from .collect import terraform
        if terraform.is_terraform(data):
            return "terraform"
        if "regions" in data:
            return "aws"
        if "projects" in data:
            return "gcp"
    return "azure"


def load_one(path, kind=None):
    kind = kind or detect(path)
    if kind == "aws":
        from .collect import aws
        raw, w = aws.convert_folder(path)
    elif kind == "gcp":
        from .collect import gcp
        raw, w = gcp.convert_folder(path)
    elif kind == "azure":
        from .collect import azure
        raw, w = azure.convert_folder(path)
    elif kind == "terraform":
        from .collect import terraform
        raw, w = terraform.convert_file(path)
    else:
        with open(path, encoding="utf-8-sig") as fh:
            raw = json.load(fh)
        w = list(raw.get("warnings") or []) if isinstance(raw, dict) else []
    return kind, raw, w


def load(paths):
    """-> (merged model dict, warnings, [(path, kind)])."""
    merged = {"format": "reachsight-ir/1", **{k: [] for k in LISTS}}
    warnings, kinds = [], []
    for p in paths:
        kind, raw, w = load_one(p)
        if not isinstance(raw, dict):
            raise CollectError(f"{p}: not a model")
        kinds.append((p, kind))
        for k in LISTS:
            merged[k] += list(raw.get(k) or [])
        tag = {"aws": "AWS", "azure": "Azure", "gcp": "Google Cloud", "terraform": "Terraform", "model": "model"}[kind]
        warnings += [f"{tag}: {x}" for x in w] if len(paths) > 1 else list(w)
    merged["warnings"] = warnings
    return merged, warnings, kinds


def demo_paths():
    return [os.path.join(DEMO, c) for c in ("aws", "azure", "gcp")]
