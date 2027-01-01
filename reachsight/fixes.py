"""The one rule to change: for each reachable finding, a single rule whose removal closes it.

Not a guess. Every candidate rule on a reachable path is taken out of the model in turn and the whole
analysis is run again; a rule is offered only if that run no longer reaches the target from that public
address. Among the rules that close a finding, the one closest to the target is offered (it touches the
fewest other paths); ties go to the rule that closes fewer other findings.
"""
import time
from types import SimpleNamespace as NS

from . import boxes as bx
from .engine import analyse

MAX_CANDIDATES = 300
TIME_BUDGET = 60.0  # seconds; a huge estate gets fixes for the rules checked so far, and says so


def _reach(regions):
    return {(r.entry, r.end) for r in regions if r.status == "reach"}


def _split(topo, step):
    """'filter:<fid>:<rule>' or 'device:<did>:<rule>' -> (kind, owner id, rule id) or None."""
    kind, _, rest = step.partition(":")
    pool = topo.filters if kind == "filter" else topo.devices if kind == "device" else None
    if pool is None:
        return None
    for oid in pool:
        if rest.startswith(oid + ":"):
            rid = rest[len(oid) + 1:]
            if rid and rid != "default":
                return kind, oid, rid
    return None


def _rule(topo, c):
    kind, oid, rid = c
    holder = topo.filters[oid] if kind == "filter" else topo.devices[oid]
    return holder, next((r for r in holder.rules if r.id == rid), None)


def _without(topo, c):
    holder, rule = _rule(topo, c)
    saved = holder.rules
    holder.rules = [r for r in saved if r is not rule]
    try:
        return _reach(analyse(topo))
    finally:
        holder.rules = saved


def _src_text(intervals):
    from .engine import INTERNET
    if not intervals or any(bx.covers(bx.merge(intervals), bx.merge(INTERNET[f])) for f in (4, 6)):
        return "anyone"
    cidrs = bx.to_cidrs(intervals)
    if bx.merge(intervals) == bx.merge(bx.cidrs(["0.0.0.0/0"])):
        return "any IPv4 address"
    return ", ".join(cidrs[:3]) + (f" (+{len(cidrs) - 3} more)" if len(cidrs) > 3 else "")


def _holder_name(topo, kind, oid):
    return (topo.filters[oid] if kind == "filter" else topo.devices[oid]).name


def describe(topo, c):
    from .findings import port_text
    kind, oid, rid = c
    holder, r = _rule(topo, c)
    if kind == "filter":
        src = _src_text(r.src)
        what = f"rule {rid} in {holder.name} (it lets {src} in on {port_text(r.dport)})"
        change = "Remove it, or narrow its source to the addresses that really need it." \
            if src in ("anyone", "any IPv4 address") else "Remove it, or narrow it to fewer addresses or ports."
        return what, change
    m = r.match
    what = f"forwarding rule {rid} on {holder.name} (it sends {_src_text(m.src)} on {port_text(m.dport)} inside)"
    return what, "Remove this forwarding rule, or limit its source addresses."


def compute(topo, regions, budget=TIME_BUDGET):
    """-> {(entry, end): NS(...)} plus a note when the budget ran out."""
    base = _reach(regions)
    order, where = [], {}
    for r in regions:
        if r.status != "reach":
            continue
        for i, step in enumerate(r.path):
            c = _split(topo, step)
            if c is None or _rule(topo, c)[1] is None or getattr(_rule(topo, c)[1], "builtin", False):
                continue
            if c not in where:
                order.append(c)
            d = where.setdefault(c, {})
            d[(r.entry, r.end)] = max(d.get((r.entry, r.end), -1), i)
    closed, start, skipped = {}, time.monotonic(), 0
    for c in order:
        if len(closed) >= MAX_CANDIDATES or time.monotonic() - start > budget:
            skipped += 1
            continue
        closed[c] = base - _without(topo, c)
    out = {}
    for key in base:
        opts = [c for c, shut in closed.items() if key in shut]
        if not opts:
            parts = sorted({c for c in closed if key in where[c]}, key=lambda c: (-where[c][key], str(c)))
            if parts:
                names = "; ".join(f"{rid} in {_holder_name(topo, k, o)}" for k, o, rid in parts[:6])
                out[key] = NS(kind="several", owner=None, rule=None, also=0,
                              what=f"no single rule closes it; these rules each open part of it: {names}",
                              change="Change each of them (or put one deny rule in front of the server).")
            continue
        best = max(opts, key=lambda c: (where[c].get(key, -1), -len(closed[c]), c[0] == "filter"))
        what, change = describe(topo, best)
        out[key] = NS(kind=best[0], owner=best[1], rule=best[2], what=what, change=change,
                      also=len(closed[best]) - 1)
    note = (f"{skipped} rules were not checked for 'the one rule to change' (time limit); "
            "findings without a suggestion may still have one") if skipped else None
    return out, note


def get(topo, regions):
    """Computed once per analysis and kept on the topology."""
    if getattr(topo, "_fixes", None) is None:
        topo._fixes = compute(topo, regions)
    return topo._fixes
