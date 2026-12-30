"""Engine regions → findings a person can read: one per (public IP, target), worst first."""
from types import SimpleNamespace as NS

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
        out.append(NS(entry=bx.addr_text(entry), entry_name=p.name, target=end, target_name=e.name, asset=e.asset,
                      status=status, ports=port_text(traffic.axis(3)), protocols=protos,
                      sources=src_text(srcs, fam), path=list(rs[0].path), paths=len({r.path for r in rs})))
    rank = {"reachable": 0, "restricted": 1, "blocked": 2}
    out.sort(key=lambda f: (rank[f.status], f.entry))
    return out


def text(topo, regions, warnings=()):
    fs = build(topo, regions)
    reach = [f for f in fs if f.status != "blocked"]
    lines = [f"{len(topo.public)} public addresses checked, {len({f.target for f in reach})} targets reachable "
             f"from the internet, {len({f.entry for f in fs} - {f.entry for f in reach})} public addresses lead nowhere.", ""]
    for f in reach:
        who = f"{f.target_name}" + (f" ({f.asset})" if f.asset else "")
        lines.append(f"[{f.status.upper()}] {f.entry} ({f.entry_name}) -> {who}")
        lines.append(f"    ports: {f.ports} ({'/'.join(f.protocols)})   from: {f.sources}")
        lines.append("    path: " + "  >  ".join(f.path))
    if warnings:
        lines += ["", "Warnings (what could not be modelled exactly):"] + [f"  - {w}" for w in warnings]
    return "\n".join(lines)
