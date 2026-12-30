"""Reference evaluator: a deliberately simple, slow, one-packet-at-a-time reading of docs/SEMANTICS.md.

It shares no code with the reachsight package. It reads the same IR JSON (already checked by reachsight.ir.load)
and follows a single concrete packet hop by hop with plain loops. The fuzzer compares it with the engine.
"""
import ipaddress

MAX_HOPS = 64
LOCAL_PRIORITY = 1_000_000


def ip(text):
    return ipaddress.ip_address(text)


def in_cidrs(a, spec):
    if spec == "*":
        return True
    if isinstance(spec, str):
        spec = [spec]
    for c in spec:
        if c == "*":
            return True
        net = ipaddress.ip_network(c, strict=False)
        if net.version == a.version and a in net:
            return True
    return False


def port_list(spec):
    if spec in ("*", None):
        return [(1, 65535)]
    return [(p, p) if isinstance(p, int) else (p[0], p[1]) for p in spec]


def port_cond(value, spec):
    """value is a port, or a (lo, hi) range the device picks from. -> True, False or 'partial'."""
    rngs = port_list(spec)
    if isinstance(value, int):
        return any(lo <= value <= hi for lo, hi in rngs)
    lo, hi = value
    # count the ports of lo..hi that some range covers, walking the ranges in order
    covered, pos = 0, lo
    for a, b in sorted(rngs):
        a, b = max(a, pos), min(b, hi)
        if a <= b:
            covered += b - a + 1
            pos = b + 1
    if covered == hi - lo + 1:
        return True
    if covered == 0:
        return False
    return "partial"


def proto_ok(proto, spec):
    if spec in ("*", None):
        return True
    names = [spec] if isinstance(spec, str) else spec
    return "*" in names or proto in names


class Ref:
    def __init__(self, raw):
        self.raw = raw
        g = lambda k: {x["id"]: x for x in raw.get(k) or []}  # noqa: E731
        self.networks, self.subnets, self.endpoints = g("networks"), g("subnets"), g("endpoints")
        self.devices, self.filters, self.tables = g("devices"), g("filters"), g("route_tables")
        self.routers = g("routers")
        self.links = list(raw.get("links") or [])
        self.public = {ip(p["ip"]): p for p in raw.get("public_ips") or []}

    # ---- matching -----------------------------------------------------------------------------
    def match(self, rule, pkt, reply):
        if reply:
            s, sp, d, dp = pkt["dst"], pkt["dport"], pkt["src"], pkt["sport"]
        else:
            s, sp, d, dp = pkt["src"], pkt["sport"], pkt["dst"], pkt["dport"]
        conds = [proto_ok(pkt["proto"], rule.get("proto", "*")),
                 in_cidrs(s, rule.get("src", "*")),
                 in_cidrs(d, rule.get("dst", "*")),
                 port_cond(sp, rule.get("sport", "*")),
                 port_cond(dp, rule.get("dport", "*"))]
        if False in conds:
            return False
        if "partial" in conds:
            return "partial"
        return True

    def rule_id(self, rule, k):
        return str(rule.get("id") or f"#{k}")

    def one_filter(self, f, pkt, reply):
        """-> (action, gate) with action allow / deny / next / unknown."""
        pfx = "reply" if reply else "filter"
        rules = f.get("rules", [])
        results = [self.match(r, pkt, reply) for r in rules]
        if "partial" in results:
            return "unknown", f"{pfx}:{f['id']}:device-port"
        hits = [(k, r) for k, r in enumerate(rules) if results[k] is True]
        mode = f.get("mode", "first_match")
        if not hits:
            return f.get("default", "deny"), f"{pfx}:{f['id']}:default"
        if mode == "first_match":
            best = None
            for k, r in hits:
                if best is None or int(r.get("priority", 0)) < int(best[1].get("priority", 0)):
                    best = (k, r)
            k, r = best
        elif mode == "deny_first":
            low = min(int(r.get("priority", 0)) for _, r in hits)
            top = [(k, r) for k, r in hits if int(r.get("priority", 0)) == low]
            denies = [(k, r) for k, r in top if r.get("action") == "deny"]
            k, r = denies[0] if denies else top[0]
        else:  # union
            k, r = hits[0]
        return r.get("action", "allow"), f"{pfx}:{f['id']}:{self.rule_id(r, k)}"

    def filter(self, fid, pkt, reply=False):
        f = self.filters[fid]
        if f.get("mode") != "chain":
            return self.one_filter(f, pkt, reply)
        stages = f["stages"]
        for k, sid in enumerate(stages):
            action, gate = self.one_filter(self.filters[sid], pkt, reply)
            if action == "next":
                if k == len(stages) - 1:
                    return "deny", gate
                continue
            return action, gate
        raise AssertionError("unreachable")

    def guard(self, fid, pkt):
        """Forward check plus stateless reply check. -> None if passed, else (status, gate)."""
        action, gate = self.filter(fid, pkt)
        if action == "unknown":
            return ("unknown", gate)
        if action != "allow":
            return ("blocked", gate)
        f = self.filters[fid]
        if not f.get("stateful", True):
            action, gate = self.filter(f["reply"], pkt, reply=True)
            if action == "unknown":
                return ("unknown", gate)
            if action != "allow":
                return ("blocked", gate)
        return None

    def guards(self, fids, pkt, sender=None, receiver=None, subnet_level=False):
        for fid in fids or []:
            f = self.filters[fid]
            if subnet_level and not f.get("intra_subnet", True) and sender is not None and sender == receiver:
                continue
            bad = self.guard(fid, pkt)
            if bad:
                return bad
        return None

    # ---- routing ------------------------------------------------------------------------------
    def routes_for_subnet(self, sid):
        s = self.subnets[sid]
        routes = []
        if s.get("route_table"):
            for k, r in enumerate(self.tables[s["route_table"]].get("routes", [])):
                routes.append((str(r.get("id") or f"#{k}"), r["prefix"], int(r.get("priority", 0)), r["next"]))
        for c in self.networks[s["network"]]["cidrs"]:
            routes.append(("local", c, LOCAL_PRIORITY, "local"))
        return routes

    def routes_for_table(self, tid):
        return [(str(r.get("id") or f"#{k}"), r["prefix"], int(r.get("priority", 0)), r["next"])
                for k, r in enumerate(self.tables[tid].get("routes", []))]

    def best_route(self, routes, addr):
        """-> None, 'ecmp' or (id, next)."""
        best = []
        best_key = None
        for rid, prefix, prio, nxt in routes:
            net = ipaddress.ip_network(prefix, strict=False)
            if net.version != addr.version or addr not in net:
                continue
            key = (-net.prefixlen, prio)
            if best_key is None or key < best_key:
                best, best_key = [(rid, nxt)], key
            elif key == best_key:
                best.append((rid, nxt))
        if not best:
            return None
        if len({n for _, n in best}) > 1:
            return "ecmp"
        return best[0]

    def owner_in(self, net, addr):
        if not in_cidrs(addr, self.networks[net]["cidrs"]):
            return None
        for eid, e in self.endpoints.items():
            if self.subnets[e["subnet"]]["network"] == net and any(ip(x) == addr for x in e.get("ips", [])):
                return ("endpoint", eid)
        for did, d in self.devices.items():
            if d.get("subnet") and self.subnets[d["subnet"]]["network"] == net and any(ip(x) == addr for x in d.get("ips", [])):
                return ("device", did)
        return None

    def net_of_device(self, did):
        sub = self.devices[did].get("subnet")
        return self.subnets[sub]["network"] if sub else None

    # ---- the walk -----------------------------------------------------------------------------
    def evaluate(self, entry, proto, src, sport, dport):
        """All outcomes for one concrete packet sent by the attacker to public IP `entry`."""
        pkt = {"proto": proto, "src": src, "sport": sport, "dst": entry, "dport": dport}
        st = {"key": (), "anchor": "internet", "seen": [], "hops": 0}
        out = []
        self.at_public(entry, pkt, st, out)
        return out

    def step(self, loc, pkt, st, out):
        state = (loc, pkt["dst"], pkt["dport"] if pkt.get("dport_fixed") else None,
                 pkt["src"] if pkt.get("src_fixed") else None)
        if state in st["seen"] or st["hops"] >= MAX_HOPS:
            out.append((st["key"], None, "unknown", "loop"))
            return None
        st = dict(st)
        st["seen"] = st["seen"] + [state]
        st["hops"] += 1
        return st

    def at_public(self, addr, pkt, st, out):
        st = self.step("public:" + str(addr), pkt, st, out)
        if st is None:
            return
        p = self.public[addr]
        kind, _, ref = p["attached"].partition(":")
        if kind == "endpoint":
            pkt = dict(pkt, dst=ip(p.get("private_ip") or p["ip"]))
            self.at_endpoint(ref, pkt, st, None, out)
        else:
            self.at_device(ref, pkt, st, None, True, out)

    def at_endpoint(self, eid, pkt, st, sender, out):
        st = self.step("endpoint:" + eid, pkt, st, out)
        if st is None:
            return
        e = self.endpoints[eid]
        bad = (self.guards(self.subnets[e["subnet"]].get("in"), pkt, sender, e["subnet"], True)
               or self.guards(e.get("in"), pkt))
        if bad:
            out.append((st["key"], None) + bad)
            return
        out.append(self.reply_leg(e, pkt, st))

    def reply_leg(self, e, pkt, st):
        tid = self.subnets[e["subnet"]].get("route_table") or "-"
        r = self.best_route(self.routes_for_subnet(e["subnet"]), pkt["src"])
        if r is None:
            return (st["key"], None, "blocked", f"return:{tid}:no-route")
        if r == "ecmp":
            return (st["key"], None, "unknown", f"return:{tid}:ecmp")
        rid, nxt = r
        net = self.subnets[e["subnet"]]["network"]
        anchor = st["anchor"]
        ok = False
        if anchor == "internet":
            ok = nxt == "internet"
        elif anchor == "platform":
            ok = True
        else:
            mode, did = anchor.split(":", 1)
            dnet = self.net_of_device(did)
            if dnet is None:
                ok = nxt == "internet"
            elif mode == "via":
                ok = nxt == "device:" + did
            elif nxt == "local":
                ok = dnet == net
            elif nxt == "device:" + did:
                ok = True
            elif nxt.startswith("link:"):
                link = next(l for l in self.links if l["id"] == nxt[5:])
                if (link["a"], link["b"]) == (net, dnet):
                    ok = (link.get("a_to_b") or {}).get("accept", True)
                elif (link["b"], link["a"]) == (net, dnet):
                    ok = (link.get("b_to_a") or {}).get("accept", True)
            elif nxt.startswith("router:"):
                rt = self.routers[nxt[7:]]
                if net in rt.get("networks", []) and dnet in rt.get("networks", []):
                    r2 = self.best_route(self.routes_for_table(rt["route_table"]), pkt["src"])
                    ok = r2 not in (None, "ecmp") and r2[1] == "network:" + dnet
        if ok:
            return (st["key"], e["id"], "reach", "reach")
        return (st["key"], None, "blocked", f"return:{tid}:{rid}")

    def at_device(self, did, pkt, st, sender, owner, out):
        st = self.step("device:" + did, pkt, st, out)
        if st is None:
            return
        d = self.devices[did]
        if d["kind"] == "opaque":
            out.append((st["key"], None, "unknown", f"device:{did}:opaque"))
            return
        bad = None
        if d.get("subnet") and not d.get("direct"):
            bad = self.guards(self.subnets[d["subnet"]].get("in"), pkt, sender, d["subnet"], True)
        bad = bad or self.guards(d.get("in"), pkt)
        if bad:
            out.append((st["key"], None) + bad)
            return
        if not owner:
            if d["kind"] != "firewall":
                out.append((st["key"], None, "unknown", f"device:{did}:not-a-router"))
                return
            if not d.get("policy"):
                out.append((st["key"], None, "blocked", f"device:{did}:no-policy"))
                return
            if d.get("stateful", d["kind"] == "firewall"):
                st = dict(st, anchor="via:" + did)
            bad = self.guards([d["policy"]], pkt)
            if bad:
                out.append((st["key"], None) + bad)
                return
            self.send(did, pkt, st, out)
            return
        rules = d.get("rules", [])
        results = [self.match(r.get("match", {}), pkt, False) for r in rules]
        if "partial" in results:
            out.append((st["key"], None, "unknown", f"device:{did}:device-port"))
            return
        chosen = next((k for k, m in enumerate(results) if m is True), None)
        if chosen is None:
            out.append((st["key"], None, "blocked", f"device:{did}:no-rule"))
            return
        rule = rules[chosen]
        rid = str(rule.get("id") or f"#{chosen}")
        for i, tg in enumerate(rule.get("to", [])):
            s2 = dict(st, key=st["key"] + ((did, rid, i),))
            target = ip(tg["ip"])
            if target.version != pkt["dst"].version:
                out.append((s2["key"], None, "blocked", f"device:{did}:family"))
                continue
            p2 = dict(pkt, dst=target)
            if tg.get("port") is not None:
                p2.update(dport=tg["port"], dport_fixed=True)
            if rule.get("snat"):
                pool = [ip(x) for x in (d.get("snat_ips") or d.get("ips", []))]
                s = next((a for a in pool if a.version == target.version), None)
                if s is None:
                    out.append((s2["key"], None, "blocked", f"device:{did}:family"))
                    continue
                eph = d.get("ephemeral", [1024, 65535])
                p2.update(src=s, src_fixed=True, sport=(int(eph[0]), int(eph[1])))
                s2["anchor"] = "snat:" + did
            elif d.get("stateful", d["kind"] == "firewall"):
                s2["anchor"] = "via:" + did
            if d.get("reply") == "platform":
                s2["anchor"] = "platform"
            if not rule.get("skip_policy") and d.get("policy"):
                bad = self.guards([d["policy"]], p2)
                if bad:
                    out.append((s2["key"], None) + bad)
                    continue
            self.send(did, p2, s2, out)

    def send(self, did, pkt, st, out):
        d = self.devices[did]
        bad = self.guards(d.get("out"), pkt)
        if bad:
            out.append((st["key"], None) + bad)
            return
        if not d.get("subnet"):
            if pkt["dst"] in self.public:
                self.at_public(pkt["dst"], pkt, st, out)
            else:
                out.append((st["key"], None, "unknown", "exit:internet"))
            return
        if d.get("direct"):
            net = self.subnets[d["subnet"]]["network"]
            own = self.owner_in(net, pkt["dst"])
            if own is None:
                out.append((st["key"], None, "blocked", f"owner:{net}"))
            elif own[0] == "endpoint":
                self.at_endpoint(own[1], pkt, st, None, out)
            else:
                self.at_device(own[1], pkt, st, None, True, out)
            return
        self.route(d["subnet"], pkt, st, out)

    def route(self, sid, pkt, st, out):
        s = self.subnets[sid]
        net, tid = s["network"], s.get("route_table") or "-"
        fail = lambda status, gate: out.append((st["key"], None, status, gate))  # noqa: E731
        r = self.best_route(self.routes_for_subnet(sid), pkt["dst"])
        if r is None:
            return fail("blocked", f"route:{tid}:no-route")
        if r == "ecmp":
            return fail("unknown", f"route:{tid}:ecmp")
        rid, nxt = r
        gate = f"route:{tid}:{rid}"
        kind, _, ref = nxt.partition(":")
        if nxt in ("none", "nat"):
            return fail("blocked", gate)
        if nxt in ("gateway", "internet") or kind == "network":
            return fail("unknown", gate)
        link_id, by_router = None, False
        if nxt == "local":
            target, own = net, self.owner_in(net, pkt["dst"])
            if own is None:
                return fail("blocked", f"owner:{net}")
        elif kind == "device":
            target = self.net_of_device(ref)
            if target is None:
                return fail("blocked", f"device:{ref}:edge")
            own = ("device", ref)
        elif kind == "link":
            link = next(l for l in self.links if l["id"] == ref)
            if net not in (link["a"], link["b"]):
                return fail("blocked", f"link:{ref}:missing")
            target = link["b"] if link["a"] == net else link["a"]
            link_id = ref
            own = self.owner_in(target, pkt["dst"])
        else:
            rt = self.routers[ref]
            if net not in rt.get("networks", []):
                return fail("blocked", f"router:{ref}:not-attached")
            r2 = self.best_route(self.routes_for_table(rt["route_table"]), pkt["dst"])
            if r2 is None:
                return fail("blocked", f"route:{rt['route_table']}:no-route")
            if r2 == "ecmp":
                return fail("unknown", f"route:{rt['route_table']}:ecmp")
            g2 = f"route:{rt['route_table']}:{r2[0]}"
            if r2[1] in ("none", "nat"):
                return fail("blocked", g2)
            if not r2[1].startswith("network:"):
                return fail("unknown", g2)
            target = r2[1][8:]
            if target not in rt.get("networks", []):
                return fail("blocked", f"router:{ref}:not-attached")
            own, by_router = self.owner_in(target, pkt["dst"]), True

        recv = None
        if own:
            recv = (self.endpoints if own[0] == "endpoint" else self.devices)[own[1]]["subnet"]
        bad = self.guards(s.get("out"), pkt, sid, recv, True)
        if bad:
            out.append((st["key"], None) + bad)
            return
        if target != net and not by_router:
            if link_id is None:
                link = next((l for l in self.links if {l["a"], l["b"]} == {net, target}), None)
                if link is None:
                    return fail("blocked", "link:-:missing")
                link_id = link["id"]
            link = next(l for l in self.links if l["id"] == link_id)
            side = (link.get("a_to_b") if link["a"] == net else link.get("b_to_a")) or {}
            if not side.get("accept", True):
                return fail("blocked", f"link:{link_id}:accept")
            if not side.get("forwarded", False) and not in_cidrs(pkt["src"], self.networks[net]["cidrs"]):
                return fail("blocked", f"link:{link_id}:forwarded")
        if own is None:
            return fail("blocked", f"owner:{target}")
        if own[0] == "endpoint":
            self.at_endpoint(own[1], pkt, st, sid, out)
        else:
            is_owner = any(ip(x) == pkt["dst"] for x in self.devices[own[1]].get("ips", []))
            self.at_device(own[1], pkt, st, sid, is_owner, out)
