"""The cloud-neutral network model (format reachsight-ir/1). See docs/SEMANTICS.md.

load() checks every reference and raises IRError with a plain message; it never guesses.
"""
import json
from types import SimpleNamespace as NS

from . import boxes as bx

FORMAT = "reachsight-ir/1"
FILTER_MODES = ("first_match", "deny_first", "union", "chain")
ACTIONS = ("allow", "deny", "next")
DEVICE_KINDS = ("firewall", "proxy", "lb", "opaque")
SIMPLE_NEXT = ("local", "internet", "none", "gateway", "nat")
EGRESS = ("public_ip", "nat", "default", "unknown")


class IRError(ValueError):
    pass


def _need(cond, msg):
    if not cond:
        raise IRError(msg)


def _ids(items, kind):
    out = {}
    for it in items:
        _need(isinstance(it, dict) and isinstance(it.get("id"), str) and it["id"], f"{kind}: every item needs an id")
        _need(it["id"] not in out, f"{kind} {it['id']!r} is defined twice")
        out[it["id"]] = it
    return out


def _parse(fn, value, where):
    try:
        return fn(value)
    except (ValueError, TypeError, AttributeError, IndexError, KeyError) as e:
        raise IRError(f"{where}: bad value {value!r} ({e})") from None


def _rule(r, where):
    _need(isinstance(r, dict), f"{where}: rule must be an object")
    return NS(
        id=str(r.get("id", "")),
        priority=_parse(int, r.get("priority", 0), where),
        action=r.get("action", "allow"),
        proto=_parse(bx.protos, r.get("proto", "*"), where),
        src=_parse(bx.cidrs, r.get("src", "*"), where),
        sport=_parse(bx.ports, r.get("sport", "*"), where),
        dst=_parse(bx.cidrs, r.get("dst", "*"), where),
        dport=_parse(bx.ports, r.get("dport", "*"), where),
        builtin=bool(r.get("builtin")),
    )


def load(data):
    """dict (or JSON text) -> Topology namespace. Any malformed input raises IRError, never anything else."""
    try:
        return _load(data)
    except IRError:
        raise
    except (ValueError, TypeError, AttributeError, IndexError, KeyError) as e:
        raise IRError(f"malformed topology: {type(e).__name__}: {e}") from None


def _load(data):
    if isinstance(data, (str, bytes)):
        try:
            data = json.loads(data)
        except ValueError as e:
            raise IRError(f"not valid JSON: {e}") from None
    _need(isinstance(data, dict), "topology must be a JSON object")
    _need(data.get("format", FORMAT) == FORMAT, f"unsupported format {data.get('format')!r}")
    get = lambda k: data.get(k) or []  # noqa: E731
    for k in ("networks", "subnets", "endpoints", "devices", "public_ips", "filters", "route_tables",
              "links", "routers"):
        _need(isinstance(get(k), list), f"{k} must be a list")

    t = NS(networks={}, subnets={}, endpoints={}, devices={}, public={}, filters={}, tables={},
           links={}, link_order=[], routers={}, owners={}, raw=data,
           assets={a["id"]: a for a in get("assets") or [] if isinstance(a, dict) and isinstance(a.get("id"), str)},
           managed=[m for m in get("managed") or [] if isinstance(m, dict) and isinstance(m.get("name"), str)])

    for i, n in _ids(get("networks"), "network").items():
        raw = n.get("cidrs", [])
        _need(isinstance(raw, list) and "*" not in raw, f"network {i}: cidrs must be a list of CIDRs")
        t.networks[i] = NS(id=i, cidrs=_parse(bx.cidrs, raw, f"network {i}"),
                           prefixes=[_parse(bx.cidr, c, f"network {i}") for c in raw], name=n.get("name", i))

    for i, f in _ids(get("filters"), "filter").items():
        mode = f.get("mode", "first_match")
        _need(mode in FILTER_MODES, f"filter {i}: unknown mode {mode!r}")
        rules = [_rule(r, f"filter {i}") for r in f.get("rules", [])]
        seen = set()
        for k, r in enumerate(rules):
            if not r.id:
                r.id = f"#{k}"
            _need(r.id not in seen, f"filter {i}: rule id {r.id!r} used twice")
            seen.add(r.id)
            _need(r.action in ACTIONS, f"filter {i} rule {r.id}: unknown action {r.action!r}")
        t.filters[i] = NS(id=i, mode=mode, stateful=bool(f.get("stateful", True)), reply=f.get("reply"),
                          intra=bool(f.get("intra_subnet", True)), default=f.get("default", "deny"),
                          rules=rules, stages=list(f.get("stages", [])), name=f.get("name", i))
    for f in t.filters.values():
        _need(f.default in ACTIONS, f"filter {f.id}: unknown default {f.default!r}")
        if f.mode == "chain":
            _need(f.stages, f"filter {f.id}: chain needs stages")
            for s in f.stages:
                st = t.filters.get(s)
                _need(st is not None, f"filter {f.id}: unknown stage {s!r}")
                _need(st.mode == "first_match", f"filter {f.id}: stage {s} must be first_match")
        else:
            _need(f.default != "next" and all(r.action != "next" for r in f.rules) or f.id in
                  {s for g in t.filters.values() for s in g.stages},
                  f"filter {f.id}: 'next' is only valid inside a chain stage")
        if f.mode == "deny_first":
            _need(all(r.action in ("allow", "deny") for r in f.rules), f"filter {f.id}: deny_first allows allow/deny only")
        if f.mode == "union":
            _need(all(r.action == "allow" for r in f.rules) and f.default == "deny",
                  f"filter {f.id}: union needs allow rules and default deny")
        if not f.stateful:
            rf = t.filters.get(f.reply)
            _need(rf is not None, f"filter {f.id}: stateless filter needs a reply filter")
            _need(rf.mode != "chain", f"filter {f.id}: reply filter cannot be a chain")

    def flist(ids, where):
        ids = list(ids or [])
        for x in ids:
            _need(x in t.filters, f"{where}: unknown filter {x!r}")
        return ids

    for i, r in _ids(get("route_tables"), "route table").items():
        routes = []
        for k, ro in enumerate(r.get("routes", [])):
            rng, plen = _parse(bx.cidr, ro.get("prefix"), f"route table {i}")
            routes.append(NS(id=str(ro.get("id") or f"#{k}"), lo=rng[0], hi=rng[1], plen=plen,
                             fam=bx.family(rng[0]), priority=_parse(int, ro.get("priority", 0), f"route table {i}"),
                             next=str(ro.get("next", "")), prefix=ro.get("prefix")))
        t.tables[i] = NS(id=i, routes=routes)

    for i, s in _ids(get("subnets"), "subnet").items():
        _need(s.get("network") in t.networks, f"subnet {i}: unknown network {s.get('network')!r}")
        rt = s.get("route_table")
        _need(rt is None or rt in t.tables, f"subnet {i}: unknown route table {rt!r}")
        t.subnets[i] = NS(id=i, network=s["network"], cidrs=_parse(bx.cidrs, s.get("cidrs", []), f"subnet {i}"),
                          table=rt, fin=flist(s.get("in"), f"subnet {i}"), fout=flist(s.get("out"), f"subnet {i}"),
                          name=s.get("name", i), egress=s.get("egress") or "public_ip")
        _need(t.subnets[i].egress in EGRESS, f"subnet {i}: unknown egress mode {s.get('egress')!r}")

    def own(net, ip, who):
        key = (net, ip)
        _need(key not in t.owners, f"{who}: address {bx.addr_text(ip)} is already used in network {net}")
        t.owners[key] = who

    for i, e in _ids(get("endpoints"), "endpoint").items():
        sub = t.subnets.get(e.get("subnet"))
        _need(sub is not None, f"endpoint {i}: unknown subnet {e.get('subnet')!r}")
        ips = [_parse(bx.addr, x, f"endpoint {i}") for x in e.get("ips", [])]
        t.endpoints[i] = NS(id=i, subnet=sub.id, network=sub.network, ips=ips, fin=flist(e.get("in"), f"endpoint {i}"),
                            fout=flist(e.get("out"), f"endpoint {i}"), asset=e.get("asset"), name=e.get("name", i))
        for ip in ips:
            own(sub.network, ip, ("endpoint", i))

    for i, d in _ids(get("devices"), "device").items():
        kind = d.get("kind")
        _need(kind in DEVICE_KINDS, f"device {i}: unknown kind {kind!r}")
        sub = d.get("subnet")
        _need(sub is None or sub in t.subnets, f"device {i}: unknown subnet {sub!r}")
        pol = d.get("policy")
        _need(pol is None or pol in t.filters, f"device {i}: unknown policy {pol!r}")
        ips = [_parse(bx.addr, x, f"device {i}") for x in d.get("ips", [])]
        rules = []
        for k, r in enumerate(d.get("rules", [])):
            m = _rule(r.get("match", {}), f"device {i}")
            to = []
            for tg in r.get("to", []):
                port = tg.get("port")
                _need(port is None or (isinstance(port, int) and 1 <= port <= 65535), f"device {i}: bad port {port!r}")
                to.append(NS(ip=_parse(bx.addr, tg.get("ip"), f"device {i}"), port=port))
            rules.append(NS(id=str(r.get("id") or f"#{k}"), match=m, to=to, snat=bool(r.get("snat")),
                            skip_policy=bool(r.get("skip_policy"))))
        eph = d.get("ephemeral", [1024, 65535])
        t.devices[i] = NS(id=i, kind=kind, subnet=sub, network=t.subnets[sub].network if sub else None, ips=ips,
                          snat_ips=[_parse(bx.addr, x, f"device {i}") for x in d.get("snat_ips", [])] or ips,
                          eph=(int(eph[0]), int(eph[1])), stateful=bool(d.get("stateful", kind == "firewall")),
                          direct=bool(d.get("direct")), platform_reply=d.get("reply", "route") == "platform",
                          fin=flist(d.get("in"), f"device {i}"), fout=flist(d.get("out"), f"device {i}"),
                          policy=pol, rules=rules, name=d.get("name", i),
                          names=[n for n in d.get("names") or [] if isinstance(n, dict)])
        _need(not (d.get("direct") and not sub), f"device {i}: a direct device needs a subnet")
        _need(eph[0] <= eph[1] and 1 <= eph[0] and eph[1] <= 65535, f"device {i}: bad ephemeral range")
        if sub:
            for ip in ips:
                own(t.devices[i].network, ip, ("device", i))

    for p in get("public_ips"):
        ip = _parse(bx.addr, p.get("ip"), "public ip")
        _need(ip not in t.public, f"public ip {p.get('ip')} is defined twice")
        kind, _, ref = str(p.get("attached", "")).partition(":")
        if kind == "endpoint":
            _need(ref in t.endpoints, f"public ip {p.get('ip')}: unknown endpoint {ref!r}")
            priv = _parse(bx.addr, p.get("private_ip") or bx.addr_text(ip), f"public ip {p.get('ip')}")
            _need(priv in t.endpoints[ref].ips, f"public ip {p.get('ip')}: private ip is not on endpoint {ref}")
        else:
            _need(kind == "device" and ref in t.devices, f"public ip {p.get('ip')}: bad attachment {p.get('attached')!r}")
            priv = None
        t.public[ip] = NS(ip=ip, kind=kind, ref=ref, private=priv, name=p.get("name", p.get("ip")))

    for i, l in _ids(get("links"), "link").items():
        _need(l.get("a") in t.networks and l.get("b") in t.networks, f"link {i}: unknown network")
        _need(l["a"] != l["b"], f"link {i}: both sides are the same network")
        side = lambda s: NS(accept=bool((s or {}).get("accept", True)), forwarded=bool((s or {}).get("forwarded", False)))  # noqa: E731
        t.links[i] = NS(id=i, a=l["a"], b=l["b"], ab=side(l.get("a_to_b")), ba=side(l.get("b_to_a")))
        t.link_order.append(i)

    for i, r in _ids(get("routers"), "router").items():
        _need(r.get("route_table") in t.tables, f"router {i}: unknown route table {r.get('route_table')!r}")
        nets = list(r.get("networks", []))
        for n in nets:
            _need(n in t.networks, f"router {i}: unknown network {n!r}")
        t.routers[i] = NS(id=i, table=r["route_table"], networks=nets)

    for tb in t.tables.values():
        for ro in tb.routes:
            kind, _, ref = ro.next.partition(":")
            ok = (ro.next in SIMPLE_NEXT or (kind == "device" and ref in t.devices) or (kind == "link" and ref in t.links)
                  or (kind == "router" and ref in t.routers) or (kind == "network" and ref in t.networks))
            _need(ok, f"route table {tb.id} route {ro.id}: bad next hop {ro.next!r}")
    return t
