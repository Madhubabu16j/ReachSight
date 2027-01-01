"""Engine regions → findings a person can read: one per (public IP, target), worst first."""
from types import SimpleNamespace as NS

from . import ai
from . import boxes as bx
from .boxes import EMPTY, Boxes
from .engine import ALL_PORTS, INTERNET

INTERNET_MERGED = {fam: bx.merge(v) for fam, v in INTERNET.items()}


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


def open_to_anyone(traffic, fam):
    """Destination ports on which EVERY internet address can connect (checked per protocol)."""
    out = []
    for lo, hi in traffic.axis(0):
        for p in range(lo, hi + 1):
            tp = traffic & Boxes.product([(p, p)], list(bx.ALL_ADDR), ALL_PORTS, ALL_PORTS)
            dp = tp.axis(3)
            missing = Boxes.product([(p, p)], INTERNET[fam], tp.axis(2), dp) - tp
            out += bx.subtract(dp, missing.axis(3))
    return bx.merge(out) if out else []


def sources(traffic, fam):
    """-> (status, plain text). Ports open to anyone are named apart from ports open to some addresses only."""
    dports = traffic.axis(3)
    anyone = open_to_anyone(traffic, fam)
    rest = bx.subtract(dports, anyone) if anyone else dports
    parts = []
    if anyone:
        parts.append("anyone on the internet" + (f" ({port_text(anyone)})" if rest else ""))
    if rest:
        some = traffic & Boxes.product([(0, 1)], list(bx.ALL_ADDR), ALL_PORTS, rest)
        parts.append(src_text(some.axis(1), fam) + (f" ({port_text(rest)})" if anyone else ""))
    return ("reachable" if anyone else "restricted"), "; ".join(parts)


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


def _opens_to_anyone(r):
    if r.action != "allow" or getattr(r, "builtin", False):
        return False
    return any(bx.covers(r.src, INTERNET_MERGED[fam]) for fam in (4, 6))   # rule sources are merged when loaded


def naive(topo):
    """What a tool that reads one rule at a time would flag: allow rules open to the whole internet in front of a
    server, and the servers behind them. -> (set of (filter, rule), set of endpoint ids)."""
    rules, servers = set(), set()
    for e in topo.endpoints.values():
        for fid in list(topo.subnets[e.subnet].fin) + list(e.fin):
            f = topo.filters[fid]
            for st in ([topo.filters[x] for x in f.stages] if f.mode == "chain" else [f]):
                for r in st.rules:
                    if _opens_to_anyone(r):
                        rules.add((st.name, r.id))  # one warning per rule, however many servers it covers
                        servers.add(e.id)
    return rules, servers


def summary(topo, regions, fs=None):
    fs = fs if fs is not None else build(topo, regions)
    reach = {f.target for f in fs if f.status != "blocked"}
    rules, servers = naive(topo)
    return NS(servers=len(topo.endpoints), public=len(topo.public), reachable=len(reach),
              looks_open_blocked=len(servers - reach), naive_warnings=len(rules),
              ai_reachable=len({f.target for f in fs if f.status != "blocked" and f.ai}),
              managed_open=sum(1 for m in ai_managed(topo) if m.get("public") == "open"),
              paas_open=sum(1 for m in paas(topo) if m.get("public") == "open"))


def ai_managed(topo):
    """Managed AI services (the managed list also holds platform services, marked ai False)."""
    return [m for m in getattr(topo, "managed", []) if m.get("ai", True)]


def paas(topo):
    """Platform services: storage, apps, databases, Key Vault, messaging, registries."""
    return [m for m in getattr(topo, "managed", []) if not m.get("ai", True)]


def summary_text(sm):
    return (f"{sm.servers} servers and {sm.public} public addresses checked -> {sm.reachable} servers truly reachable "
            f"from the internet -> {sm.looks_open_blocked} more "
            f"{'looks' if sm.looks_open_blocked == 1 else 'look'} open (a rule allows anyone) but "
            f"{'is' if sm.looks_open_blocked == 1 else 'are'} blocked on the way. "
            f"A tool that reads one rule at a time would raise {sm.naive_warnings} 'open to the internet' warnings.")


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
        status, who = sources(traffic, fam)
        e = topo.endpoints[end]
        protos = [bx.PROTO_NAMES[i] for lo, hi in traffic.axis(0) for i in range(lo, hi + 1)]
        dports = traffic.axis(3)
        open_known = [q for q in ai.PORTS if any(lo <= q <= hi for lo, hi in dports)]
        kind, why, strength = ai.classify(e.name, topo.assets.get(e.asset), open_known)
        asset_name = (topo.assets.get(e.asset) or {}).get("name") if e.asset else None
        out.append(NS(entry=bx.addr_text(entry), entry_name=p.name, target=end, target_name=e.name, asset=e.asset,
                      asset_name=asset_name if asset_name and asset_name != e.name else None,
                      status=status, ports=port_text(dports), protocols=protos,
                      sources=who, path=list(rs[0].path), paths=len({r.path for r in rs}),
                      ai=kind, ai_reasons=why, ai_strength=strength))
    from . import fixes
    fx, _note = fixes.get(topo, regions)
    for f in out:
        if f.status != "blocked":
            f.fix = fx.get((bx.addr(f.entry), f.target))
    rank = {"reachable": 0, "restricted": 1, "blocked": 2}
    airank = {"strong": 0, "weak": 1, None: 2}
    out.sort(key=lambda f: (rank[f.status], airank[getattr(f, "ai_strength", None)], f.entry))
    return out


def fix_text(fix):
    if fix is None:
        return None
    if fix.kind == "several":
        return f"{fix.what[0].upper()}{fix.what[1:]}. {fix.change}"
    also = f" It also closes {fix.also} other path(s)." if fix.also else ""
    return f"Change {fix.what}. {fix.change}{also}"


def text(topo, regions, warnings=()):
    from . import egress
    fs = build(topo, regions)
    reach = [f for f in fs if f.status != "blocked"]
    lines = [summary_text(summary(topo, regions, fs)), ""]
    for f in reach:
        who = f"{f.target_name}" + (f" ({f.asset_name or f.asset})" if f.asset else "")
        tag = f" [AI: {ai.KINDS[f.ai]}]" if f.ai else ""
        lines.append(f"[{f.status.upper()}]{tag} {f.entry} ({f.entry_name}) -> {who}")
        lines.append(f"    ports: {f.ports} ({'/'.join(f.protocols)})   from: {f.sources}")
        if f.ai:
            lines.append(f"    why AI ({f.ai_strength} signal): " + "; ".join(f.ai_reasons))
        lines.append("    path: " + "  >  ".join(f.path))
        if getattr(f, "fix", None):
            lines.append("    fix: " + fix_text(f.fix))
    order = {"open": 0, "unknown": 1, "restricted": 2, "private": 3}
    for title, managed in (("Managed AI services", ai_managed(topo)),
                           ("Cloud services: storage, apps, databases, Key Vault", paas(topo))):
        if not managed:
            continue
        lines += ["", f"{title} ({sum(m.get('public') == 'open' for m in managed)} open to the internet):"]
        for m in sorted(managed, key=lambda m: (order.get(m.get("public"), 4), m["name"])):
            lines.append(f"[{str(m.get('public')).upper()}] {m['name']} ({m.get('service')}) - reachable from: {m.get('from')}")
            if m.get("reasons"):
                lines.append("    " + "; ".join(m["reasons"]))
    eg = egress.get(topo, regions)
    ai_out = [x for x in eg if x.ai]
    if ai_out:
        lines += ["", "Outbound: where AI workloads can send data (the agent escape routes)"]
        for x in ai_out:
            how = f" via {', '.join(x.how)}" if x.how else ""
            lines.append(f"[{x.word.upper()}] {x.name} ({x.ip}): {x.text}{how}")
            if x.word == "anywhere":
                lines.append("    " + egress.sentence(x))
            for n in x.named:
                lines.append(f"    firewall {n['firewall']} also lets it reach these names on {n['ports']}: "
                             + ", ".join(n["names"][:8]))
    others = sorted({x.name for x in eg if not x.ai and x.word == "anywhere"})
    if others:
        lines += ["", f"{len(others)} other servers can reach any website: " + ", ".join(others[:12])
                  + (" ..." if len(others) > 12 else "")]
    skipped = sorted({x.name for x in eg if x.word == "skipped"})
    if skipped:
        lines += ["", f"{len(skipped)} other servers: outbound not checked (stopped after {egress.LIMIT}s; AI workloads "
                  "were all checked). Run again with --full-outbound to check every server."]
    if warnings:
        lines += ["", "Warnings (what could not be modelled exactly):"] + [f"  - {w}" for w in warnings]
    return "\n".join(lines)


LIMITS = """What ReachSight can tell you
  - Which public addresses lead to which servers, on which ports, from which sources.
  - Every gate on the way: firewall rule, route, peering link, load balancer, port forwarding.
  - Which reachable servers look like AI, and why. Which managed AI services accept internet traffic.

What it cannot tell you
  - Whether a program is listening on an open port (use Prove, on your own addresses only).
  - Who can sign in: identity, keys and passwords are not checked.
  - Anything outside the export: on-premises firewalls, CDN or DNS rules, other accounts.
  - Inside third-party firewalls, VPNs and appliances: those paths are marked UNKNOWN, never safe.

Privacy
  - Works offline from export files. Sends nothing anywhere.
  - Prove makes real connections, only when you tick the box.
  - Ask uses a model on this computer (Ollama), only when you ask. No paid service, no key.
"""


def path_boxes(path):
    """The path as boxes: [(title, name, badge, style)], internet first, server last, then the reply.
    Every gate on a reachable path was passed, so each one is marked open."""
    out, server, back = [], [], []
    for step in path:
        kind, _, rest = step.partition(":")
        if kind == "public":
            out += [("starts on", "THE INTERNET", "anyone", "net"), ("public address", rest, "OPEN ✓", "gate")]
        elif kind == "device":
            bits = rest.split(":")
            if len(bits) > 2:
                out.append(("forwarding rule", bits[2], "OPEN ✓", "gate"))
            else:
                out.append(("load balancer" if bits[0] == "lb" else "gateway", bits[-1].split("/")[-1], "OPEN ✓", "gate"))
        elif kind == "filter":
            r = rest.rsplit(":", 1)[-1]
            fw = rest.split("#")[0].split("/")[-1].split(":")[-1]
            out.append(("firewall rule", f"{fw} #{r}" if r.isdigit() else r.split("/")[0], "OPEN ✓", "gate"))
        elif kind == "route":
            out.append(("route", rest.split(":")[0].split("/")[-1].split("@")[-1], "OK ✓", "gate"))
        elif kind == "endpoint":
            server.append(("server", rest.split("/")[-1].split(":")[-1], "REACHED", "srv"))
        elif kind == "return":
            back.append(("the reply", "gets back out", "WORKS ✓", "gate"))
    return out + server + back
