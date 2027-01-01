"""The egress view: where can each server send data out to the internet?

The same gates as the inbound walk, turned around. For every server address it follows the outbound filters
(network card, then subnet), the route table, any firewall the traffic is routed through, and finally how the
traffic leaves: the server's own public address, a NAT gateway, or the cloud's default outbound access.

Coordinates: rules are evaluated in the engine's "reply" orientation with the server as the fixed address, so a
set's axes are (protocol, remote address, remote port, server port). The server's own source port is fixed at
LOCAL_PORT, inside the default ephemeral range of both Linux (32768-60999) and Windows (49152-65535).
"""
import sys
import time
from types import SimpleNamespace as NS

from . import ai
from . import boxes as bx
from .boxes import EMPTY, Boxes
from .engine import ALL_PORTS, INTERNET, Branch, Engine, lookup

LOCAL_PORT = 50000
LIMIT = 120          # seconds for servers that are not AI; AI workloads are always checked. None: no limit
EACH = 30            # seconds for any one server (AI too); past it that server is marked not checked. None: no limit
SKIPPED = "not checked"
MAX_DEPTH = 8
WEB_PORTS = (80, 443)


def _gate(g):
    """Outbound rules come back from the reply-oriented evaluation as 'reply:...'; name them as filters."""
    return "filter:" + g.split(":", 1)[1] if g.startswith("reply:") else g


def _remote(intervals):
    return Boxes.product([(0, 1)], intervals, ALL_PORTS, ALL_PORTS)


class TooLong(Exception):
    """One server's outbound check went past EACH seconds."""


class Walk:
    def __init__(self, topo):
        self.t = topo
        self.eng = Engine(topo)
        self.pub = {}
        for ip, p in topo.public.items():
            self.pub.setdefault((p.kind, p.ref), []).append(p)
        self.memo, self.bitmemo, self.rulememo, self.routemap = {}, {}, {}, {}
        self.start = {fam: _remote(INTERNET[fam]) for fam in (4, 6)}   # one object per family, so results can be reused

    # ---- one address -----------------------------------------------------------------------------
    def address(self, e, ip):
        fam = bx.family(ip)
        self.res = NS(out=EMPTY, how={}, paths=[], blocked=[], unknown=[], named=[], parts=[])
        self.until = None if EACH is None else time.monotonic() + EACH
        br = Branch(key=(), dst=ip, src=None, sport=None, dport=LOCAL_PORT, anchor="egress",
                    seen=frozenset(), hops=0, path=())
        pieces = self.through(e.fout, [(self.start[fam], ())], br)
        pieces = self.through(self.t.subnets[e.subnet].fout, pieces, br)
        own = [p for p in self.pub.get(("endpoint", e.id), []) if p.private == ip]
        self.leave(e.subnet, pieces, br, own, 0, frozenset())
        r = self.res      # every piece that gets out was cut from the others, so they never overlap: join once
        r.out = Boxes.join(b for _h, b in r.parts)
        for h in {h for h, _b in r.parts}:
            r.how[h] = Boxes.join(b for h2, b in r.parts if h2 == h)
        return r

    def _clock(self):
        if self.until is not None and time.monotonic() > self.until:
            raise TooLong

    def _rules(self, fid):
        """Every rule one filter step can read: its own, its chain stages' and its paired answer filter's."""
        if fid not in self.rulememo:
            f, rules, todo, seen = self.t.filters[fid], [], [fid], set()
            while todo:
                x = todo.pop()
                if x in seen or x not in self.t.filters:
                    continue
                seen.add(x)
                g = self.t.filters[x]
                rules += g.rules
                todo += list(g.stages or []) if g.mode == "chain" else []
                if getattr(g, "reply", None):
                    todo.append(g.reply)
            self.rulememo[fid] = rules
        return self.rulememo[fid]

    def _bits(self, fid, ip):
        """How this filter's rules see the server's address: the only thing about the server its result depends on."""
        k = (fid, ip)
        if k not in self.bitmemo:
            self.bitmemo[k] = tuple((bool(bx.clip(r.src, ip, ip)), bool(bx.clip(r.dst, ip, ip))) for r in self._rules(fid))
        return self.bitmemo[k]

    def through(self, fids, pieces, br):
        """Each filter step is worked out once per (incoming traffic, how its rules see the address) and reused:
        on a real estate, rules that name single servers made every server different, and each one took seconds."""
        for fid in fids:
            key = (fid, tuple((id(t), path) for t, path in pieces), self._bits(fid, br.dst))
            hit = self.memo.get(key)
            if hit is None:
                hit = self._step(fid, pieces, br) + (pieces,)   # keeps the incoming objects alive, so ids stay unique
                self.memo[key] = hit
            nxt, blocked, unknown, _keep = hit
            self.res.blocked += blocked
            self.res.unknown += unknown
            pieces = nxt
        return pieces

    def _step(self, fid, pieces, br):
        f = self.t.filters[fid]
        nxt, blocked, unknown = [], [], []
        for traffic, path in pieces:
            self._clock()
            allows, denies, unknowns = self.eng.eval_filter(fid, traffic, br, reply=True)
            blocked += [(_gate(g), b) for g, b in denies]
            unknown += [(_gate(g), b) for g, b in unknowns]
            for g, b in allows:
                if not f.stateful:  # the answer must get back in through the paired inbound filter
                    ra, rd, ru = self.eng.eval_filter(f.reply, b, br, reply=False)
                    blocked += [("answer:" + g2, b2) for g2, b2 in rd]
                    unknown += [("answer:" + g2, b2) for g2, b2 in ru]
                    b = EMPTY
                    for _g, b2 in ra:
                        b = b | b2
                if b:
                    nxt.append((b, path + (_gate(g),)))
        return nxt, blocked, unknown

    def out(self, traffic, path, how):
        self._clock()
        self.res.parts.append((how, traffic))
        if len(self.res.paths) < 20:
            self.res.paths.append(path + ("exit:" + how,))

    def leave(self, sid, pieces, br, own, depth, seen):
        s = self.t.subnets[sid]
        tl = s.table or "-"
        if sid not in self.routemap:   # which route takes each address: the same for every piece, so worked out once
            found, left = lookup(self.eng.subnet_routes(sid), list(bx.ALL_ADDR))
            self.routemap[sid] = ([(_remote(ints), rs) for ints, rs in found], _remote(left) if left else None)
        found, left = self.routemap[sid]
        for traffic, path in pieces:
            if left is not None:
                gone = traffic & left
                if gone:
                    self.res.blocked.append((f"route:{tl}:no-route", gone))
            for box, rs in found:
                self._clock()
                part = traffic & box
                if not part:
                    continue
                if len({r.next for r in rs}) > 1:
                    self.res.unknown.append((f"route:{tl}:ecmp", part))
                    continue
                r = rs[0]
                gate = f"route:{tl}:{r.id}"
                p2 = path + (gate,)
                kind, _, ref = r.next.partition(":")
                if r.next == "internet":
                    if own:
                        self.out(part, p2, "its own public address " + ", ".join(bx.addr_text(p.ip) for p in own))
                    elif s.egress == "nat":
                        self.out(part, p2, "the subnet's NAT gateway")
                    elif s.egress == "default":
                        self.out(part, p2, "the cloud's default outbound access (no NAT, no public IP)")
                    elif s.egress == "unknown":
                        self.res.unknown.append((f"egress:{sid}:nat-not-exported", part))
                    else:
                        self.res.blocked.append((f"egress:{sid}:no-public-address", part))
                elif r.next == "nat":
                    self.out(part, p2, "a NAT gateway")
                elif r.next == "none":
                    self.res.blocked.append((gate, part))
                elif kind == "device":
                    self.device(ref, part, p2, br, depth, seen)
                else:  # VPN / on-premises gateway, peering, transit router: not followed out to the internet
                    self.res.unknown.append((gate, part))

    def device(self, did, traffic, path, br, depth, seen):
        x = self.t.devices[did]
        if depth >= MAX_DEPTH or did in seen:
            self.res.unknown.append((f"device:{did}:loop", traffic))
            return
        if x.kind != "firewall" or x.subnet is None:
            self.res.unknown.append((f"device:{did}:not-followed", traffic))
            return
        if x.fin or x.fout or (not x.direct and self.t.subnets[x.subnet].fin):
            self.res.unknown.append((f"device:{did}:interface-filters", traffic))
            return
        if not x.policy:
            self.res.blocked.append((f"device:{did}:no-policy", traffic))
            return
        before = len(self.res.blocked)
        pieces = self.through([x.policy], [(traffic, path + ("device:" + did,))], br)
        if x.names:
            self.named(x, br, before)
        own = self.pub.get(("device", did), [])
        self.leave(x.subnet, pieces, br, own, depth + 1, seen | {did})

    def named(self, x, br, before):
        """Web traffic the address rules block may still be let out by name (Azure Firewall application rules)."""
        for n in x.names:
            if n.get("action") != "allow":
                continue
            src = n.get("src", "*")
            try:
                ok = src == "*" or bx.within(br.dst, bx.cidrs(src))
            except (ValueError, TypeError):
                ok = False
            ports = [p for p in n.get("ports") or [] if isinstance(p, int)]
            if not ok:
                continue
            web = Boxes.product([(0, 0)], bx.merge(INTERNET[bx.family(br.dst)]), [(p, p) for p in sorted(ports)], ALL_PORTS)
            hit = any(b & web for _g, b in self.res.blocked[before:])
            if hit:
                self.res.named.append({"firewall": x.name, "rule": n.get("rule"), "ports": ports,
                                       "names": list(n.get("names") or [])})


def _skipped(eid, e, ip, kind, why, strength, reason):
    return NS(endpoint=eid, name=e.name, asset=e.asset, ip=bx.addr_text(ip), fam=bx.family(ip), ai=kind or None,
              ai_reasons=why, ai_strength=strength, word="skipped", text=f"{SKIPPED}: {reason}",
              how=[], path=[], blocked=[], unknown=[], named=[])


def verdict(r, fam):
    """-> (word, text). word: anywhere (any website: every address on HTTPS) / limited / named / unknown / none."""
    if r.out:
        addrs = r.out.axis(1)
        ports = r.out.axis(2)
        where = "anywhere on the internet" if addrs == bx.merge(INTERNET[fam]) \
            else "only " + ", ".join(bx.to_cidrs(addrs)[:6]) + (" (+more)" if len(bx.to_cidrs(addrs)) > 6 else "")
        from .findings import port_text
        web = r.out & Boxes.product([(0, 0)], list(bx.ALL_ADDR), [(443, 443)], ALL_PORTS)
        word = "anywhere" if web and web.axis(1) == bx.merge(INTERNET[fam]) else "limited"
        return word, f"{where}, on {port_text(ports)}"
    if r.named:
        names = sorted({x for n in r.named for x in n["names"]})
        return "named", "only websites named in firewall rules: " + ", ".join(names[:6]) + (" (+more)" if len(names) > 6 else "")
    if r.unknown:
        return "unknown", "cannot tell (" + "; ".join(sorted({g for g, _b in r.unknown})[:3]) + ")"
    return "none", "cannot reach the internet"


def _relevant(topo, e):
    """The filters an egress walk from this server can evaluate: its own, its subnet's, every firewall policy,
    their paired answer filters, and chain stages."""
    fids = list(e.fout) + list(topo.subnets[e.subnet].fout) + [d.policy for d in topo.devices.values() if d.policy]
    seen, out = set(), []
    while fids:
        fid = fids.pop()
        if fid in seen or fid not in topo.filters:
            continue
        seen.add(fid)
        out.append(fid)
        f = topo.filters[fid]
        fids += list(f.stages or []) if f.mode == "chain" else []
        if getattr(f, "reply", None):
            fids.append(f.reply)
    return sorted(out)


def _signature(topo, e, ip, own):
    """Everything the egress walk reads about the server's own address. Two addresses with the same signature get
    the same result, so a subnet of a thousand identical servers is worked out once, not a thousand times."""
    def has(intervals):
        return bool(bx.clip(intervals, ip, ip))
    bits = []
    for fid in _relevant(topo, e):
        for r in topo.filters[fid].rules:
            bits.append((has(r.src), has(r.dst)))
    names = []
    for d in topo.devices.values():
        for n in d.names or []:
            src = n.get("src", "*")
            try:
                names.append(src == "*" or bx.within(ip, bx.cidrs(src)))
            except (ValueError, TypeError):
                names.append(False)
    return (tuple(e.fout), e.subnet, bx.family(ip), tuple(sorted(p.ip for p in own)), tuple(bits), tuple(names))


def analyse(topo, reach_ports=None):
    """Every server address -> one egress result, AI workloads first. reach_ports: {endpoint id: [open AI ports]}."""
    w = Walk(topo)
    done = {}
    out = []
    began = shown = time.monotonic()
    todo = []
    for eid in sorted(topo.endpoints):
        e = topo.endpoints[eid]
        kind, why, strength = ai.classify(e.name, topo.assets.get(e.asset), (reach_ports or {}).get(eid, []))
        todo.append((not kind, eid, e, kind, why, strength))
    todo.sort(key=lambda x: (x[0], x[1]))    # AI workloads first: they are always checked
    for n, (_, eid, e, kind, why, strength) in enumerate(todo, 1):
        now = time.monotonic()
        if now - shown > 15 and len(todo) > 50:
            shown = now
            print(f"  outbound: {n - 1} of {len(todo)} servers checked ({now - began:.0f}s)", file=sys.stderr, flush=True)
        if not kind and LIMIT is not None and now - began >= LIMIT:
            for ip in e.ips:
                out.append(_skipped(eid, e, ip, None, why, strength,
                                    f"the outbound check stopped after {LIMIT}s (run with --full-outbound)"))
            continue
        for ip in e.ips:
            if bx.family(ip) == 6 and not any(lo <= ip <= hi for lo, hi in INTERNET[6]):
                continue  # link-local or private IPv6 cannot leave anyway
            fam = bx.family(ip)
            own = [p for p in w.pub.get(("endpoint", e.id), []) if p.private == ip]
            key = _signature(topo, e, ip, own)
            if key not in done:
                try:
                    r = w.address(e, ip)
                except TooLong:
                    out.append(_skipped(eid, e, ip, kind, why, strength,
                                        f"this server took over {EACH}s to work out (run with --full-outbound)"))
                    print(f"  outbound: {e.name} took over {EACH}s, marked not checked", file=sys.stderr, flush=True)
                    continue
                done[key] = (r, verdict(r, fam))
            r, (word, text) = done[key]
            an = (topo.assets.get(e.asset) or {}).get("name") if e.asset else None
            out.append(NS(endpoint=eid, name=an if an and an != e.name else e.name, asset=e.asset,
                          ip=bx.addr_text(ip), fam=fam, ai=kind,
                          ai_reasons=why, ai_strength=strength, word=word, text=text,
                          how=sorted(r.how), path=list(r.paths[0]) if r.paths else [],
                          blocked=sorted({g for g, _b in r.blocked}), unknown=sorted({g for g, _b in r.unknown}),
                          named=r.named))
    rank = {"anywhere": 0, "named": 1, "limited": 2, "unknown": 3, "none": 4, "skipped": 5}
    airank = {"strong": 0, "weak": 1, None: 2}
    out.sort(key=lambda x: (airank[x.ai_strength], rank[x.word], x.name, x.ip))
    return out


def get(topo, regions):
    """Computed once per analysis and kept on the topology; AI ports seen reachable feed the AI labels."""
    if getattr(topo, "_egress", None) is None:
        from . import findings
        seen = {}
        for f in findings.build(topo, regions):
            if f.status != "blocked":
                ports = [p for p in ai.PORTS if any(p == q for q in _ports(f.ports))]
                seen.setdefault(f.target, []).extend(ports)
        topo._egress = analyse(topo, seen)
    return topo._egress


def _ports(text):
    out = []
    for part in str(text).replace("all ports", "1-65535").split(","):
        lo, _, hi = part.strip().split(" ")[0].partition("-")
        if lo.isdigit():
            out += range(int(lo), int(hi or lo) + 1) if int(hi or lo) - int(lo) < 70000 else []
    return out


def sentence(x):
    """The plain-words warning for an AI workload that can send data anywhere."""
    if x.word == "anywhere" and x.ai:
        return (f"{x.name} can reach any website. If it is tricked (for example by prompt injection), "
                "it can send data anywhere.")
    return f"{x.name}: {x.text}"
