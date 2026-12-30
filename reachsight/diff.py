"""Compare two scans: what became reachable, what was closed, what changed.

Each side is anything `scan` reads (export folders, Terraform plan or state, a saved model) or a saved JSON
report (`scan --format json`). Everything is compared by name, so a report saved months ago still compares.
"""
import html as _html
import json
import os

from . import __version__

FORMAT = "reachsight-diff/1"


def _is_report(path):
    if not (os.path.isfile(path) and path.lower().endswith(".json")):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return None
    return d if isinstance(d, dict) and d.get("format") == "reachsight-report/1" else None


def snapshot(paths):
    """-> the JSON report (as a dict) for these paths."""
    if len(paths) == 1:
        d = _is_report(paths[0])
        if d is not None:
            return d
    from . import report
    from .__main__ import analyse
    topo, regions, warnings, _ = analyse(paths)
    return json.loads(report.to_json(topo, regions, warnings))


def _index(d):
    finds = {}
    for f in d.get("findings") or []:
        if f.get("status") == "blocked":
            continue
        key = f"{f.get('entry')} -> {f.get('asset_name') or f.get('target_name') or f.get('target')}"
        finds[key] = {"status": f.get("status"), "ports": f.get("ports"), "from": f.get("sources"),
                      "ai": f.get("ai_label"), "fix": (f.get("fix") or {}).get("text")}
    out = {x.get("name") or x.get("endpoint"): {"word": x.get("word"), "text": x.get("text"), "ai": x.get("ai_label")}
           for x in d.get("egress") or []}
    managed = {f"{m.get('service')}: {m.get('name')}": {"public": m.get("public"), "from": m.get("from")}
               for m in d.get("managed_ai") or []}
    return finds, out, managed


def compare(old, new):
    of, oe, om = _index(old)
    nf, ne, nm = _index(new)
    d = {"format": FORMAT, "version": __version__,
         "summary": {"old": (old.get("summary") or {}).get("text"), "new": (new.get("summary") or {}).get("text")},
         "new_reachable": [dict(nf[k], path=k) for k in sorted(set(nf) - set(of))],
         "closed": [dict(of[k], path=k) for k in sorted(set(of) - set(nf))],
         "changed": [], "egress": [], "managed": []}
    for k in sorted(set(of) & set(nf)):
        a, b = of[k], nf[k]
        what = [f"{f}: {a[f]} -> {b[f]}" for f in ("status", "ports", "from") if a[f] != b[f]]
        if what:
            d["changed"].append({"path": k, "ai": b["ai"], "what": what, "fix": b["fix"]})
    rank = {"none": 0, "named": 1, "limited": 2, "unknown": 3, "anywhere": 4}
    for k in sorted(set(oe) | set(ne), key=str):
        a, b = oe.get(k, {}).get("word"), ne.get(k, {}).get("word")
        if a != b:
            worse = rank.get(b, -1) > rank.get(a, -1)
            d["egress"].append({"server": k, "ai": (ne.get(k) or oe.get(k)).get("ai"), "old": a or "(not there)",
                                "new": b or "(gone)", "worse": bool(worse and b)})
    order = {"private": 0, "restricted": 1, "open": 2}
    for k in sorted(set(om) | set(nm)):
        a, b = om.get(k, {}).get("public"), nm.get(k, {}).get("public")
        if a != b:
            d["managed"].append({"service": k, "old": a or "(not there)", "new": b or "(gone)",
                                 "worse": bool(b) and order.get(b, 0) > order.get(a, -1)})
    d["counts"] = {"new_reachable": len(d["new_reachable"]), "closed": len(d["closed"]), "changed": len(d["changed"]),
                   "egress_worse": sum(x["worse"] for x in d["egress"]),
                   "managed_worse": sum(x["worse"] for x in d["managed"])}
    return d


def worse(d):
    """True when the new scan opens anything the old one did not."""
    c = d["counts"]
    return bool(c["new_reachable"] or c["egress_worse"] or c["managed_worse"]
                or any("status: restricted -> reachable" in w for x in d["changed"] for w in x["what"]))


def text(d):
    c = d["counts"]
    lines = [f"{c['new_reachable']} newly reachable, {c['closed']} closed, {c['changed']} changed, "
             f"{c['egress_worse']} outbound {'path' if c['egress_worse'] == 1 else 'paths'} wider, "
             f"{c['managed_worse']} managed AI {'service' if c['managed_worse'] == 1 else 'services'} more open.", ""]
    for title, rows, fmt in (
            ("Newly reachable from the internet", d["new_reachable"],
             lambda x: [f"[NEW] {x['path']}  ports {x['ports']} from {x['from']}" + (f"  [AI: {x['ai']}]" if x["ai"] else "")]
             + ([f"    fix: {x['fix']}"] if x["fix"] else [])),
            ("Closed since the old scan", d["closed"], lambda x: [f"[CLOSED] {x['path']}  (was ports {x['ports']})"]),
            ("Changed", d["changed"], lambda x: [f"[CHANGED] {x['path']}: " + "; ".join(x["what"])]),
            ("Outbound changes", d["egress"],
             lambda x: [f"[{_word(x)}] {x['server']}: {x['old']} -> {x['new']}"
                        + (f"  [AI: {x['ai']}]" if x["ai"] else "")]),
            ("Managed AI changes", d["managed"],
             lambda x: [f"[{'MORE OPEN' if x['worse'] else 'LESS OPEN'}] {x['service']}: {x['old']} -> {x['new']}"])):
        if rows:
            lines.append(title)
            for x in rows:
                lines += fmt(x)
            lines.append("")
    if not any(d[k] for k in ("new_reachable", "closed", "changed", "egress", "managed")):
        lines.append("Nothing changed.")
    return "\n".join(lines).rstrip() + "\n"


def _word(x):
    if x["new"] == "(gone)":
        return "SERVER GONE"
    if x["old"] == "(not there)":
        return "NEW SERVER" + (", CAN REACH ANYWHERE" if x["new"] == "anywhere" else "")
    return "WIDER" if x["worse"] else "NARROWER"


def html(d):
    from .html import CSS
    e = lambda x: _html.escape("" if x is None else str(x), quote=True)  # noqa: E731
    body = "".join(f"<div class='f{'' if bad else ' private'}'>{e(line)}</div>"
                   for line, bad in _html_rows(d))
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>ReachSight: what changed</title><style>{CSS}</style></head><body><main><h1>What changed</h1>"
            f"<p class='lead'>{e(text(d).splitlines()[0])}</p>{body or '<p>Nothing changed.</p>'}"
            f"<footer class='mute'>ReachSight {e(__version__)}. Made offline; nothing was sent anywhere.</footer>"
            "</main></body></html>")


def _html_rows(d):
    for x in d["new_reachable"]:
        yield f"NEW: {x['path']}, ports {x['ports']} from {x['from']}" + (f" (AI: {x['ai']})" if x["ai"] else ""), True
    for x in d["changed"]:
        yield f"CHANGED: {x['path']}: " + "; ".join(x["what"]), True
    for x in d["egress"]:
        yield f"OUTBOUND {_word(x)}: {x['server']}: {x['old']} -> {x['new']}", x["worse"]
    for x in d["managed"]:
        yield f"MANAGED AI {'MORE' if x['worse'] else 'LESS'} OPEN: {x['service']}: {x['old']} -> {x['new']}", x["worse"]
    for x in d["closed"]:
        yield f"CLOSED: {x['path']}", False
