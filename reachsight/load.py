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


def export_problems(path, kind):
    """What the exporter could not read (permission, network or proxy errors), as it recorded it."""
    try:
        if kind == "azure" and os.path.isdir(path):
            f = os.path.join(path, "export-info.json")
        elif kind in ("aws", "gcp"):
            f = path if os.path.isfile(path) else os.path.join(path, kind + ".json")
        else:
            return []
        if not os.path.isfile(f):
            return []
        with open(f, encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    return [str(x) for x in (data.get("problems") or [])] if isinstance(data, dict) else []


ZIP_LIMIT = 2 * 1024 ** 3   # a real export is megabytes; anything near this is refused, not unpacked


def unzip(path):
    """A .zip of an export folder (as downloaded from a cloud's browser shell) -> the folder, unpacked to a temp place.
    Only .json files are taken, by their own names (no folders from the zip are trusted), and the size is capped."""
    if not (os.path.isfile(path) and path.lower().endswith(".zip")):
        return path
    import tempfile
    import zipfile
    try:
        zf = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as e:
        raise CollectError(f"{path}: not a zip file that can be opened ({e})") from None
    with zf:
        items = [i for i in zf.infolist() if not i.is_dir() and i.filename.lower().endswith(".json")
                 and "__macosx" not in i.filename.lower()]
        if not items:
            raise CollectError(f"{path}: the zip has no export files in it (.json). Zip the folder the export wrote.")
        if sum(i.file_size for i in items) > ZIP_LIMIT:
            raise CollectError(f"{path}: the zip unpacks to more than 2 GB, which no export is; refused")
        groups = {}
        for i in items:
            folder, name = os.path.split(i.filename.replace("\\", "/").rstrip("/"))
            groups.setdefault(folder, []).append((name, i))
        if len(groups) > 1:   # one export per zip; a zip of several folders is unclear, so say so
            raise CollectError(f"{path}: the zip holds more than one folder of export files "
                               f"({', '.join(sorted(g or '(top)' for g in groups)[:4])}); zip one export folder at a time")
        out = tempfile.mkdtemp(prefix="reachsight-zip-")
        for name, i in next(iter(groups.values())):
            with zf.open(i) as src, open(os.path.join(out, os.path.basename(name)), "wb") as dst:
                dst.write(src.read())
    return out


def load(paths):
    """-> (merged model dict, warnings, [(path, kind)])."""
    paths = [unzip(p) for p in paths]
    merged = {"format": "reachsight-ir/1", **{k: [] for k in LISTS}}
    warnings, kinds, problems = [], [], []
    for p in paths:
        kind, raw, w = load_one(p)
        if not isinstance(raw, dict):
            raise CollectError(f"{p}: not a model")
        kinds.append((p, kind))
        for k in LISTS:
            merged[k] += list(raw.get(k) or [])
        bad = export_problems(p, kind)
        problems += bad
        # anything the export could not read is unknown, never safe: say so in the report
        w = list(w) + [f"the export could not read {x}; paths through it are unknown" for x in bad[:8]]
        if len(bad) > 8:
            w.append(f"... and {len(bad) - 8} more things the export could not read (see the export's problems list)")
        tag = {"aws": "AWS", "azure": "Azure", "gcp": "Google Cloud", "terraform": "Terraform", "model": "model"}[kind]
        warnings += [f"{tag}: {x}" for x in w] if len(paths) > 1 else list(w)
    if problems and not any(merged[k] for k in ("networks", "endpoints", "public_ips", "managed")):
        # an empty report would read as "nothing is reachable"; refuse instead
        raise CollectError(f"nothing could be read from the export ({len(problems)} read errors; the first: {problems[0]}). "
                           "No report was written, because an empty report would look safe. Fix the error (sign-in, "
                           "permission, or a proxy's certificate) and export again.")
    merged["warnings"] = warnings
    return merged, warnings, kinds


def demo_paths():
    return [os.path.join(DEMO, c) for c in ("aws", "azure", "gcp")]
