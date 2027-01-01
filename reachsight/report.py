"""Machine-readable reports: JSON (everything), CSV (one row per finding), SARIF 2.1.0 (for code-scanning UIs)."""
import csv
import io
import json

from . import __version__, ai
from . import findings as fnd

LEVEL = {"reachable": "error", "restricted": "warning"}


def as_dicts(topo, regions):
    out = []
    for f in fnd.build(topo, regions):
        d = dict(vars(f))
        d["ai_label"] = ai.KINDS.get(d.get("ai")) if d.get("ai") else None
        if d.get("fix") is not None:
            d["fix"] = dict(vars(d["fix"]), text=fnd.fix_text(f.fix))
        out.append(d)
    return out


def egress_dicts(topo, regions):
    from . import egress
    return [dict(vars(x), ai_label=ai.KINDS.get(x.ai) if x.ai else None, sentence=egress.sentence(x))
            for x in egress.get(topo, regions)]


def to_json(topo, regions, warnings=()):
    fs = as_dicts(topo, regions)
    sm = fnd.summary(topo, regions)
    return json.dumps({"tool": "ReachSight", "version": __version__, "format": "reachsight-report/1",
                       "summary": {"public_addresses": len(topo.public), "servers": sm.servers,
                                   "reachable_targets": len({f["target"] for f in fs if f["status"] != "blocked"}),
                                   "ai_reachable": sum(1 for f in fs if f["status"] != "blocked" and f.get("ai")),
                                   "look_open_but_blocked": sm.looks_open_blocked,
                                   "single_rule_tool_warnings": sm.naive_warnings, "managed_ai_open": sm.managed_open,
                                   "text": fnd.summary_text(sm)},
                       "findings": fs, "managed_ai": fnd.ai_managed(topo), "cloud_services": fnd.paas(topo),
                       "egress": egress_dicts(topo, regions), "warnings": list(warnings)},
                      indent=1, default=str)


def safe_cell(v):
    """Stop spreadsheet formula injection: resource names come from the cloud and anyone may choose them."""
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


class _SafeWriter:
    def __init__(self, buf):
        self.w = csv.writer(buf)

    def writerow(self, row):
        self.w.writerow([safe_cell(v) for v in row])


def to_csv(topo, regions, warnings=()):
    buf = io.StringIO()
    w = _SafeWriter(buf)
    w.writerow(["status", "public_address", "public_name", "target", "target_name", "ports", "protocols", "sources",
                "ai", "ai_strength", "ai_reasons", "path_or_gates", "fix"])
    fs = as_dicts(topo, regions)
    reached = {f["entry"] for f in fs if f["status"] != "blocked"}
    for f in fs:
        if f["status"] == "blocked":
            label = "unknown" if f["unknown"] else "blocked"
            if f["entry"] in reached:
                label = "other traffic " + label
            gates = "blocked: " + "; ".join(f["blocked"]) + (" | unknown: " + "; ".join(f["unknown"]) if f["unknown"] else "")
            w.writerow([label, f["entry"], f["entry_name"], "", "", "", "", "",
                        "", "", "", gates, ""])
            continue
        w.writerow([f["status"], f["entry"], f["entry_name"], f["target"], f["target_name"], f["ports"],
                    "/".join(f["protocols"]), f["sources"], f["ai_label"] or "", f["ai_strength"] or "",
                    "; ".join(f["ai_reasons"]), " > ".join(f["path"]), (f.get("fix") or {}).get("text", "")])
    for m in getattr(topo, "managed", []):
        isai = m.get("ai", True)
        w.writerow([m.get("public"), m.get("endpoint"), m.get("name"), m.get("id"), m.get("service"), "443", "tcp",
                    m.get("from"), ai.KINDS["managed"] if isai else "", "strong" if isai else "",
                    "; ".join(m.get("reasons") or []), "", ""])
    for x in egress_dicts(topo, regions):
        w.writerow(["outbound " + x["word"], x["ip"], x["name"], x["endpoint"], x["name"], "", "", x["text"],
                    x["ai_label"] or "", x["ai_strength"] or "", "; ".join(x["ai_reasons"]),
                    " > ".join(x["path"]) or "; ".join(x["blocked"] + x["unknown"]), ""])
    return buf.getvalue()


def to_sarif(topo, regions, warnings=()):
    rules = [{"id": "PL001", "name": "InternetReachable", "shortDescription": {"text": "Reachable from the whole internet"}},
             {"id": "PL002", "name": "InternetRestricted", "shortDescription": {"text": "Reachable from some internet addresses"}},
             {"id": "PL003", "name": "AiInternetReachable", "shortDescription": {"text": "AI asset reachable from the internet"}},
             {"id": "PL004", "name": "ManagedAiPublic", "shortDescription": {"text": "Managed AI service open to the internet"}},
             {"id": "PL005", "name": "AiCanReachAnyWebsite", "shortDescription": {"text": "AI workload can send data to any website"}},
             {"id": "PL006", "name": "CloudServicePublic", "shortDescription": {"text": "Cloud service (storage, app, database) open to the internet"}}]
    results = []
    for f in as_dicts(topo, regions):
        if f["status"] == "blocked":
            continue
        rid = "PL003" if f.get("ai") else ("PL001" if f["status"] == "reachable" else "PL002")
        msg = f"{f['entry']} -> {f['target_name']}: ports {f['ports']} from {f['sources']}"
        if f.get("ai"):
            msg += f". AI ({f['ai_label']}): " + "; ".join(f["ai_reasons"])
        if f.get("fix"):
            msg += ". Fix: " + f["fix"]["text"]
        results.append({"ruleId": rid, "level": LEVEL[f["status"]], "message": {"text": msg},
                        "locations": [{"logicalLocations": [{"name": str(f["target"]), "kind": "resource"}]}],
                        "properties": {"path": f["path"], "public_address": f["entry"]}})
    for m in getattr(topo, "managed", []):
        if m.get("public") == "open":
            results.append({"ruleId": "PL004" if m.get("ai", True) else "PL006", "level": "error",
                            "message": {"text": f"{m['name']} ({m.get('service')}) accepts connections from anyone on the internet"},
                            "locations": [{"logicalLocations": [{"name": str(m.get("id")), "kind": "resource"}]}]})
    for x in egress_dicts(topo, regions):
        if x["ai"] and x["word"] == "anywhere":
            results.append({"ruleId": "PL005", "level": "warning", "message": {"text": x["sentence"] + f" ({x['text']})"},
                            "locations": [{"logicalLocations": [{"name": str(x["endpoint"]), "kind": "resource"}]}]})
    return json.dumps({"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                       "runs": [{"tool": {"driver": {"name": "ReachSight", "version": __version__, "rules": rules}},
                                 "results": results}]}, indent=1)


WRITERS = {"json": to_json, "csv": to_csv, "sarif": to_sarif}
