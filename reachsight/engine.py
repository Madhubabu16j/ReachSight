"""The reachability engine: walks every gate from every public IP, carrying exact sets of traffic.

Implements docs/SEMANTICS.md. Results are regions in entry coordinates (the packet as the attacker sent it).
"""
from types import SimpleNamespace as NS

from . import boxes as bx
from .boxes import EMPTY, Boxes

MAX_HOPS = 64
ALL_SRC = list(bx.ALL_ADDR)
ALL_PORTS = [bx.PORTS]
LOCAL_PRIORITY = 1_000_000

INTERNET = {
    4: bx.subtract([(0, bx.V4_MAX)], bx.cidrs(["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
                                               "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
                                               "224.0.0.0/4", "240.0.0.0/4"])),
    6: bx.cidrs(["2000::/3"]),
}

# Planted-bug switches, used only by the fuzzer's mutation test to prove it catches real mistakes.
MUTANTS = set()


class Branch:
    __slots__ = ("key", "dst", "src", "sport", "dport", "anchor", "seen", "hops", "path")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw[k])

    def but(self, **kw):
        d = {k: getattr(self, k) for k in self.__slots__}
        d.update(kw)
        return Branch(**d)

    def via(self, step):
        return self.but(path=self.path + (step,))


def _sport_cond(ranges, eph):
    """Rule port ranges against a device-chosen range: 'all', 'none' or 'partial'."""
    lo, hi = eph
    if any(a <= lo and hi <= b for a, b in ranges):
        return "all"
    if not any(a <= hi and lo <= b for a, b in ranges):
        return "none"
    return "partial"


def lookup(routes, intervals):
    """Longest prefix, then lowest priority. -> ([(intervals, [routes])], leftover intervals)."""
    order = sorted(routes, key=lambda r: (-r.plen, r.priority))
    if "lpm_shortest" in MUTANTS:
        order = sorted(routes, key=lambda r: (r.plen, r.priority))
    rem, out, i = list(intervals), [], 0
    while i < len(order) and rem:
        j = i
        while j < len(order) and (order[j].plen, order[j].priority) == (order[i].plen, order[i].priority):
            j += 1
        tier, cut = order[i:j], []
        groups = {}
        for r in tier:
            groups.setdefault((r.lo, r.hi), []).append(r)
        for (lo, hi), rs in groups.items():
            part = bx.subtract(rem, bx.subtract(rem, [(lo, hi)]))
            if part:
                out.append((part, rs))
            cut.append((lo, hi))
        rem = bx.subtract(rem, bx.merge(cut))
        i = j
    return out, rem


class Engine:
    def __init__(self, topo):
        self.t = topo
        self.regions = []
        self.entry = None
        self._routes = {}

    # ---- results -------------------------------------------------------------------------------
    def emit(self, br, status, gate, traffic, end=None):
        if traffic:
            self.regions.append(NS(entry=self.entry, branch=br.key, end=end, status=status, gate=gate,
                                   traffic=traffic, path=br.path))

    def run(self):
        for ip in sorted(self.t.public):
            fam = bx.family(ip)
            self.entry = ip
            traffic = Boxes.product([(0, 1)], INTERNET[fam], ALL_PORTS, ALL_PORTS)
            br = Branch(key=(), dst=ip, src=None, sport=None, dport=None, anchor="internet",
                        seen=frozenset(), hops=0, path=())
            self.arrive_public(ip, traffic, br)
        return self.regions

    # ---- rules and filters ---------------------------------------------------------------------
    def rule_box(self, r, br, reply):
        """A rule as a set in entry coordinates. -> (Boxes, partial)."""
        if reply:  # reply of (s, sp, d, dp) is (d, dp, s, sp)
            if not bx.within(br.dst, r.src):
                return EMPTY, False
            src_rng, sport_rng, dport_rng = r.dst, r.dport, r.sport
        else:
            if not bx.within(br.dst, r.dst):
                return EMPTY, False
            src_rng, sport_rng, dport_rng = r.src, r.sport, r.dport
        if br.src is None:
            src = src_rng
        elif bx.within(br.src, src_rng):
            src = ALL_SRC
        else:
            return EMPTY, False
        if br.dport is None:
            dport = dport_rng
        elif bx.within(br.dport, dport_rng):
            dport = ALL_PORTS
        else:
            return EMPTY, False
        partial = False
        if br.sport is None:
            sport = sport_rng
        else:
            cond = _sport_cond(sport_rng, br.sport)
            if cond == "none":
                return EMPTY, False
            sport, partial = ALL_PORTS, cond == "partial"
        return Boxes.product(r.proto, src, sport, dport), partial

    def eval_simple(self, f, traffic, br, reply, prefix):
        """One non-chain filter. -> {action: [(gate, Boxes)]}, unknown Boxes."""
        built = [(r, *self.rule_box(r, br, reply)) for r in f.rules]
        unknown = EMPTY
        for _r, b, partial in built:
            if partial:
                unknown = unknown | (traffic & b)
        rem = traffic - unknown
        if f.mode == "deny_first":
            key = (lambda x: (x[1][0].priority, x[1][0].action != "allow", x[0])) if "allow_wins_tie" in MUTANTS \
                else (lambda x: (x[1][0].priority, x[1][0].action != "deny", x[0]))
            built = [x for _, x in sorted(enumerate(built), key=key)]
        elif f.mode == "first_match" and "ignore_priority" not in MUTANTS:
            built = [x for _, x in sorted(enumerate(built), key=lambda x: (x[1][0].priority, x[0]))]
        out = {"allow": [], "deny": [], "next": []}
        for r, b, partial in built:
            if not rem:
                break
            if partial or not b:
                continue
            m = rem & b
            if m:
                out[r.action].append((f"{prefix}:{f.id}:{r.id}", m))
                rem = rem - b
        if rem:
            default = "allow" if "default_allow" in MUTANTS else f.default
            out[default].append((f"{prefix}:{f.id}:default", rem))
        return out, unknown

    def eval_filter(self, fid, traffic, br, reply=False):
        """-> allows [(gate, Boxes)], denies [(gate, Boxes)], unknowns [(gate, Boxes)]."""
        f = self.t.filters[fid]
        prefix = "reply" if reply else "filter"
        stages = [self.t.filters[s] for s in f.stages] if f.mode == "chain" else [f]
        allows, denies, unknowns, rem = [], [], [], traffic
        for k, st in enumerate(stages):
            if not rem:
                break
            res, unk = self.eval_simple(st, rem, br, reply, prefix)
            if unk:
                unknowns.append((f"{prefix}:{st.id}:device-port", unk))
            allows += res["allow"]
            denies += res["deny"]
            if k == len(stages) - 1:
                denies += res["next"]
            else:
                rem = EMPTY
                for _g, b in res["next"]:
                    rem = rem | b
        return allows, denies, unknowns

    def pass_filter(self, fid, traffic, br):
        """Forward check plus the reply check for stateless filters. -> [(Boxes, Branch)] allowed."""
        allows, denies, unknowns = self.eval_filter(fid, traffic, br)
        for g, b in denies:
            self.emit(br, "blocked", g, b)
        for g, b in unknowns:
            self.emit(br, "unknown", g, b)
        f = self.t.filters[fid]
        out = []
        for g, b in allows:
            if not f.stateful and "no_reply_check" not in MUTANTS:
                ra, rd, ru = self.eval_filter(f.reply, b, br, reply=True)
                for g2, b2 in rd:
                    self.emit(br, "blocked", g2, b2)
                for g2, b2 in ru:
                    self.emit(br, "unknown", g2, b2)
                b = EMPTY
                for _g, b2 in ra:
                    b = b | b2
            if b:
                out.append((b, br.via(g)))
        return out

    def filters(self, fids, pieces, sender=None, receiver=None, subnet_level=False):
        for fid in fids:
            f = self.t.filters[fid]
            if subnet_level and not f.intra and sender is not None and sender == receiver \
                    and "intra_ignored" not in MUTANTS:
                continue
            nxt = []
            for traffic, br in pieces:
                nxt += self.pass_filter(fid, traffic, br)
            pieces = nxt
        return pieces

    # ---- walking -------------------------------------------------------------------------------
    def visit(self, br, loc, traffic):
        state = (loc, br.dst, br.dport, br.src)
        if state in br.seen or br.hops + 1 > MAX_HOPS:
            self.emit(br, "unknown", "loop", traffic)
            return None
        return br.but(seen=br.seen | {state}, hops=br.hops + 1, path=br.path + (loc,))

    def arrive_public(self, ip, traffic, br):
        br = self.visit(br, "public:" + bx.addr_text(ip), traffic)
        if br is None:
            return
        p = self.t.public[ip]
        if p.kind == "endpoint":
            self.arrive_endpoint(p.ref, traffic, br.but(dst=p.private), None)
        else:
            self.arrive_device(p.ref, traffic, br, None, True)

    def arrive_endpoint(self, eid, traffic, br, sender):
        br = self.visit(br, "endpoint:" + eid, traffic)
        if br is None:
            return
        e = self.t.endpoints[eid]
        pieces = self.filters(self.t.subnets[e.subnet].fin, [(traffic, br)], sender, e.subnet, True)
        if "skip_nic" not in MUTANTS:
            pieces = self.filters(e.fin, pieces)
        for t, b in pieces:
            self.return_check(e, t, b)

    def arrive_device(self, did, traffic, br, sender, owner):
        br = self.visit(br, "device:" + did, traffic)
        if br is None:
            return
        d = self.t.devices[did]
        if d.kind == "opaque":
            self.emit(br, "unknown", f"device:{did}:opaque", traffic)
            return
        pieces = [(traffic, br)]
        if d.subnet and not d.direct:
            pieces = self.filters(self.t.subnets[d.subnet].fin, pieces, sender, d.subnet, True)
        pieces = self.filters(d.fin, pieces)
        for t, b in pieces:
            if owner:
                self.translate(d, t, b)
                continue
            if d.kind != "firewall":
                self.emit(b, "unknown", f"device:{did}:not-a-router", t)
                continue
            if not d.policy:
                self.emit(b, "blocked", f"device:{did}:no-policy", t)
                continue
            if d.stateful:
                b = b.but(anchor="via:" + did)
            for t2, b2 in self.filters([d.policy], [(t, b)]):
                self.send(d, t2, b2)

    def translate(self, d, traffic, br):
        built = [(r, *self.rule_box(r.match, br, False)) for r in d.rules]
        unknown = EMPTY
        for _r, b, partial in built:
            if partial:
                unknown = unknown | (traffic & b)
        self.emit(br, "unknown", f"device:{d.id}:device-port", unknown)
        rem = traffic - unknown
        for rule, b, partial in built:
            if partial or not b or not rem:
                continue
            m = rem & b
            rem = rem - b
            if not m:
                continue
            for i, tg in enumerate(rule.to):
                nb = br.but(key=br.key + ((d.id, rule.id, i),)).via(f"device:{d.id}:{rule.id}")
                if bx.family(tg.ip) != bx.family(br.dst):
                    self.emit(nb, "blocked", f"device:{d.id}:family", m)
                    continue
                nb = nb.but(dst=tg.ip)
                if tg.port is not None and "ignore_port_map" not in MUTANTS:
                    nb = nb.but(dport=tg.port)
                if rule.snat and "no_snat" not in MUTANTS:
                    s = next((a for a in d.snat_ips if bx.family(a) == bx.family(tg.ip)), None)
                    if s is None:
                        self.emit(nb, "blocked", f"device:{d.id}:family", m)
                        continue
                    nb = nb.but(src=s, sport=d.eph, anchor="snat:" + d.id)
                elif d.stateful:
                    nb = nb.but(anchor="via:" + d.id)
                if d.platform_reply:
                    nb = nb.but(anchor="platform")
                pieces = [(m, nb)]
                if not rule.skip_policy and d.policy:
                    pieces = self.filters([d.policy], pieces)
                for t, b2 in pieces:
                    self.send(d, t, b2)
        self.emit(br, "blocked", f"device:{d.id}:no-rule", rem)

    def send(self, d, traffic, br):
        for t, b in self.filters(d.fout, [(traffic, br)]):
            if d.subnet is None:
                if b.dst in self.t.public:
                    self.arrive_public(b.dst, t, b)
                else:
                    self.emit(b, "unknown", "exit:internet", t)
            elif d.direct:
                own = self.owner(d.network, b.dst)
                if own is None:
                    self.emit(b, "blocked", f"owner:{d.network}", t)
                elif own[0] == "endpoint":
                    self.arrive_endpoint(own[1], t, b, None)
                else:
                    self.arrive_device(own[1], t, b, None, True)
            else:
                self.route(d.subnet, t, b)

    def subnet_routes(self, sid):
        if sid not in self._routes:
            s = self.t.subnets[sid]
            routes = list(self.t.tables[s.table].routes) if s.table else []
            for (lo, hi), plen in self.t.networks[s.network].prefixes:
                routes.append(NS(id="local", lo=lo, hi=hi, plen=plen, fam=bx.family(lo), priority=LOCAL_PRIORITY,
                                 next="local", prefix=None))
            self._routes[sid] = routes
        return self._routes[sid]

    def pick(self, routes, value):
        """-> None (no route), 'ecmp', or the route."""
        found, _ = lookup(routes, [(value, value)])
        if not found:
            return None
        rs = found[0][1]
        if len({r.next for r in rs}) > 1:
            return "ecmp"
        return rs[0]

    def owner(self, net, ip):
        if "owner_any_net" in MUTANTS:
            return next((v for (n, a), v in self.t.owners.items() if a == ip), None)
        if not bx.within(ip, self.t.networks[net].cidrs):
            return None
        return self.t.owners.get((net, ip))

    def route(self, sid, traffic, br):
        s = self.t.subnets[sid]
        net, tl = s.network, s.table or "-"
        r = self.pick(self.subnet_routes(sid), br.dst)
        if r is None:
            return self.emit(br, "blocked", f"route:{tl}:no-route", traffic)
        if r == "ecmp":
            return self.emit(br, "unknown", f"route:{tl}:ecmp", traffic)
        gate = f"route:{tl}:{r.id}"
        br = br.via(gate)
        kind, _, ref = r.next.partition(":")
        if r.next in ("none", "nat"):  # a NAT gateway only lets connections out, never in
            return self.emit(br, "blocked", gate, traffic)
        if r.next in ("gateway", "internet") or kind == "network":
            return self.emit(br, "unknown", gate, traffic)
        side = link = None
        via_router = False
        if r.next == "local":
            target, own = net, self.owner(net, br.dst)
            if own is None:
                return self.emit(br, "blocked", f"owner:{net}", traffic)
        elif kind == "device":
            x = self.t.devices[ref]
            if x.subnet is None:
                return self.emit(br, "blocked", f"device:{ref}:edge", traffic)
            target, own = x.network, ("device", ref)
        elif kind == "link":
            link = self.t.links[ref]
            if link.a == net:
                target, side = link.b, link.ab
            elif link.b == net:
                target, side = link.a, link.ba
            else:
                return self.emit(br, "blocked", f"link:{ref}:missing", traffic)
            own = self.owner(target, br.dst)
        else:  # router
            rt = self.t.routers[ref]
            if net not in rt.networks:
                return self.emit(br, "blocked", f"router:{ref}:not-attached", traffic)
            r2 = self.pick(self.t.tables[rt.table].routes, br.dst)
            if r2 is None:
                return self.emit(br, "blocked", f"route:{rt.table}:no-route", traffic)
            if r2 == "ecmp":
                return self.emit(br, "unknown", f"route:{rt.table}:ecmp", traffic)
            g2 = f"route:{rt.table}:{r2.id}"
            br = br.via(g2)
            k2, _, m = r2.next.partition(":")
            if r2.next in ("none", "nat"):
                return self.emit(br, "blocked", g2, traffic)
            if k2 != "network":
                return self.emit(br, "unknown", g2, traffic)
            if m not in rt.networks:
                return self.emit(br, "blocked", f"router:{ref}:not-attached", traffic)
            target, own, via_router = m, self.owner(m, br.dst), True

        recv = None
        if own is not None:
            o = self.t.endpoints[own[1]] if own[0] == "endpoint" else self.t.devices[own[1]]
            recv = o.subnet
        pieces = self.filters(s.fout, [(traffic, br)], sid, recv, True)

        if target != net and not via_router:
            if link is None:
                link = next((self.t.links[i] for i in self.t.link_order
                             if {self.t.links[i].a, self.t.links[i].b} == {net, target}), None)
                if link is None:
                    for t, b in pieces:
                        self.emit(b, "blocked", "link:-:missing", t)
                    return
                side = link.ab if link.a == net else link.ba
            nxt = []
            for t, b in pieces:
                if not side.accept:
                    self.emit(b, "blocked", f"link:{link.id}:accept", t)
                    continue
                b = b.via("link:" + link.id)
                if side.forwarded or "ignore_forwarded" in MUTANTS:
                    nxt.append((t, b))
                    continue
                inside = self.t.networks[net].cidrs
                if b.src is None:
                    cyl = Boxes.product([(0, 1)], inside, ALL_PORTS, ALL_PORTS)
                    ok, bad = t & cyl, t - cyl
                elif bx.within(b.src, inside):
                    ok, bad = t, EMPTY
                else:
                    ok, bad = EMPTY, t
                self.emit(b, "blocked", f"link:{link.id}:forwarded", bad)
                if ok:
                    nxt.append((ok, b))
            pieces = nxt

        if own is None:
            for t, b in pieces:
                self.emit(b, "blocked", f"owner:{target}", t)
            return
        for t, b in pieces:
            if own[0] == "endpoint":
                self.arrive_endpoint(own[1], t, b, sid)
            else:
                self.arrive_device(own[1], t, b, sid, b.dst in self.t.devices[own[1]].ips)

    # ---- the reply's first leg -----------------------------------------------------------------
    def return_check(self, e, traffic, br):
        tl = self.t.subnets[e.subnet].table or "-"
        if "no_return" in MUTANTS:
            return self.emit(br, "reach", "reach", traffic, e.id)
        routes = self.subnet_routes(e.subnet)
        if br.src is None:
            src_axis = traffic.axis(1)
            found, left = lookup(routes, src_axis)
            parts = [(traffic & Boxes.product([(0, 1)], ints, ALL_PORTS, ALL_PORTS), rs) for ints, rs in found]
            if left:
                self.emit(br, "blocked", f"return:{tl}:no-route",
                          traffic & Boxes.product([(0, 1)], left, ALL_PORTS, ALL_PORTS))
        else:
            found, _ = lookup(routes, [(br.src, br.src)])
            if not found:
                return self.emit(br, "blocked", f"return:{tl}:no-route", traffic)
            parts = [(traffic, found[0][1])]
        for part, rs in parts:
            if not part:
                continue
            if len({r.next for r in rs}) > 1:
                self.emit(br, "unknown", f"return:{tl}:ecmp", part)
            elif self.reply_ok(e, br, rs[0]):
                self.emit(br.via(f"return:{tl}:{rs[0].id}"), "reach", "reach", part, e.id)
            else:
                self.emit(br, "blocked", f"return:{tl}:{rs[0].id}", part)

    def reply_ok(self, e, br, r):
        kind, _, ref = r.next.partition(":")
        if br.anchor == "internet":
            return r.next == "internet"
        if br.anchor == "platform":
            return True
        mode, _, did = br.anchor.partition(":")
        d = self.t.devices[did]
        if d.subnet is None:
            return r.next == "internet"
        if mode == "via":
            return r.next == "device:" + did
        net, dnet = e.network, d.network
        if r.next == "local":
            return dnet == net
        if kind == "device":
            return ref == did
        if kind == "link":
            link = self.t.links[ref]
            if (link.a, link.b) == (net, dnet):
                return link.ab.accept
            if (link.b, link.a) == (net, dnet):
                return link.ba.accept
            return False
        if kind == "router":
            rt = self.t.routers[ref]
            if net not in rt.networks or dnet not in rt.networks:
                return False
            r2 = self.pick(self.t.tables[rt.table].routes, br.src)
            return r2 not in (None, "ecmp") and r2.next == "network:" + dnet
        return False


def analyse(topo):
    return Engine(topo).run()
