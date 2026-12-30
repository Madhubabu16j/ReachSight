"""Engine regions → findings a person can read: one per (public IP, target), worst first."""
from types import SimpleNamespace as NS

from . import ai
from . import boxes as bx
from .boxes import EMPTY
from .engine import INTERNET


def port_text(intervals):
    parts = [f"{a}" if a == b else f"{a}-{b}" for a, b in intervals]
    if parts == ["1-65535"]:
        return "all ports"
    return ", ".join(parts[:8]) + (f" (+{len(parts) - 8} more)" if len(parts) > 8 else "")


def src_text(intervals, fam):
    if intervals == bx.merge(INTERNET[fam]):
        return "anyone on the internet"
    cidrs = bx.to_cidrs(intervals)
    return ", ".join(cidrs[:4]) + (f" (+{len(cidrs) - 4} more)" if len(cidrs) > 4 else "")


def describe(step):
    """One path step -> plain words. Unknown shapes are shown as they are."""
    kind, _, rest = step.partition(":")
    if kind == "public":
        return f"arrives at public address {rest}"
    if kind == "endpoint":
        return f"reaches the server's network card {rest}"
    if kind == "device":
        dev, sep, rule = rest.rpartition(":") if rest.count(":") >= 2 else (rest, "", "")
        return f"forwarded by rule {rule} on {dev}" if sep else f"enters {rest} (firewall, load balancer or gateway)"
    if kind == "filter":
        flt, _, rule = rest.rpartition(":")
        what = "no rule matched: the default lets it through" if rule == "default" else f"rule {rule} allows it"
        return f"{what}  [{flt}]"
    if kind == "route":
        table, _, route = rest.partition(":")
        return f"routed by {route}  [{table}]"
    if kind == "link":
        return f"crosses the network link {rest}"
    if kind == "return":
        table, _, route = rest.partition(":")
        return f"the reply goes back out by {route}  [{table}], so the connection works"
    return step


def build(topo, regions):
    by_target = {}
    for r in regions:
        key = (r.entry, r.end if r.status == "reach" else None)
        by_target.setdefault(key, []).append(r)
    out = []
    for (entry, end), rs in sorted(by_target.items(), key=lambda kv: (kv[0][0], str(kv[0][1]))):
        fam = bx.family(entry)
        p = topo.public[entry]
        if end is None:
            gates = {}
            for r in rs:
                gates[(r.status, r.gate)] = gates.get((r.status, r.gate), 0) + 1
            out.append(NS(entry=bx.addr_text(entry), entry_name=p.name, target=None, status="blocked",
                          unknown=[g for s, g in gates if s == "unknown"],
                          blocked=[g for s, g in gates if s == "blocked"]))
            continue
        traffic = EMPTY
        for r in rs:
            traffic = traffic | r.traffic
        srcs = traffic.axis(1)
        status = "reachable" if srcs == bx.merge(INTERNET[fam]) else "restricted"
        e = topo.endpoints[end]
        protos = [bx.PROTO_NAMES[i] for lo, hi in traffic.axis(0) for i in range(lo, hi + 1)]
        dports = traffic.axis(3)
        open_known = [q for q in ai.PORTS if any(lo <= q <= hi for lo, hi in dports)]
        kind, why, strength = ai.classify(e.name, topo.assets.get(e.asset), open_known)
        out.append(NS(entry=bx.addr_text(entry), entry_name=p.name, target=end, target_name=e.name, asset=e.asset,
                      status=status, ports=port_text(dports), protocols=protos,
                      sources=src_text(srcs, fam), path=list(rs[0].path), paths=len({r.path for r in rs}),
                      ai=kind, ai_reasons=why, ai_strength=strength))
    rank = {"reachable": 0, "restricted": 1, "blocked": 2}
    airank = {"strong": 0, "weak": 1, None: 2}
    out.sort(key=lambda f: (rank[f.status], airank[getattr(f, "ai_strength", None)], f.entry))
    return out


def text(topo, regions, warnings=()):
    fs = build(topo, regions)
    reach = [f for f in fs if f.status != "blocked"]
    lines = [f"{len(topo.public)} public addresses checked, {len({f.target for f in reach})} targets reachable "
             f"from the internet, {len({f.entry for f in fs} - {f.entry for f in reach})} public addresses lead nowhere.", ""]
    for f in reach:
        who = f"{f.target_name}" + (f" ({f.asset})" if f.asset else "")
        tag = f" [AI: {ai.KINDS[f.ai]}]" if f.ai else ""
        lines.append(f"[{f.status.upper()}]{tag} {f.entry} ({f.entry_name}) -> {who}")
        lines.append(f"    ports: {f.ports} ({'/'.join(f.protocols)})   from: {f.sources}")
        if f.ai:
            lines.append(f"    why AI ({f.ai_strength} signal): " + "; ".join(f.ai_reasons))
        lines.append("    path: " + "  >  ".join(f.path))
    managed = getattr(topo, "managed", [])
    if managed:
        order = {"open": 0, "restricted": 1, "private": 2}
        lines += ["", f"Managed AI services ({sum(m.get('public') == 'open' for m in managed)} open to the internet):"]
        for m in sorted(managed, key=lambda m: (order.get(m.get("public"), 3), m["name"])):
            lines.append(f"[{str(m.get('public')).upper()}] {m['name']} ({m.get('service')}) - reachable from: {m.get('from')}")
            if m.get("reasons"):
                lines.append("    " + "; ".join(m["reasons"]))
    if warnings:
        lines += ["", "Warnings (what could not be modelled exactly):"] + [f"  - {w}" for w in warnings]
    return "\n".join(lines)
