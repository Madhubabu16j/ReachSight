"""Differential fuzzer: engine vs reference evaluator on random network topologies.

    python tests/fuzz.py --count 10000                 # quick run
    python tests/fuzz.py --count 1000000 --workers 8   # release run
    python tests/fuzz.py --mutants                     # prove planted bugs get caught

Each topology comes from its seed, so any failure can be re-made. Disagreements are shrunk and saved to
tests/fuzz_regressions/.
"""
import argparse
import collections
import copy
import ipaddress
import json
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from reachsight import engine, ir  # noqa: E402
from reachsight import boxes as bx  # noqa: E402
from reference_eval import Ref  # noqa: E402

REGRESSIONS = os.path.join(HERE, "fuzz_regressions")
NET_V4 = ["10.0.0.0/16", "10.1.0.0/16", "10.2.0.0/16", "198.51.100.0/24"]
ADDR_POOL = ["*", "0.0.0.0/0", "::/0", "203.0.113.0/24", "203.0.113.128/25", "203.0.113.7/32", "20.0.0.0/8",
             "198.51.100.0/24", "198.51.100.128/25", "10.0.0.0/8", "10.1.0.0/16", "2001:db8::/32",
             "2001:db8:ee::/48", "fd00::/8", "8.0.0.0/7", "128.0.0.0/1"]
PORT_POOL = [[22, 22], [80, 80], [443, 443], [1, 1024], [1024, 65535], [8000, 9000], [11434, 11434],
             [65535, 65535], [1, 1], [40000, 40005], [8265, 8265]]
EPH_POOL = [[1024, 65535], [1024, 65535], [40000, 40010], [80, 80], [1, 65535]]
MUTANTS = ["skip_nic", "allow_wins_tie", "no_reply_check", "owner_any_net", "no_snat", "ignore_forwarded",
           "no_return", "lpm_shortest", "default_allow", "ignore_priority", "intra_ignored", "ignore_port_map"]


# ---- topology generator ------------------------------------------------------------------------
def generate(seed):
    rnd = random.Random(seed)
    ch = rnd.choice
    t = {"format": "reachsight-ir/1", "networks": [], "subnets": [], "endpoints": [], "devices": [],
         "public_ips": [], "filters": [], "route_tables": [], "links": [], "routers": []}
    addrs = {4: [], 6: []}      # private addresses in use, for targets and rules
    subnets_by_net = collections.defaultdict(list)

    for k in range(rnd.randint(1, 3)):
        v4 = ipaddress.ip_network(NET_V4[k] if rnd.random() < 0.8 else NET_V4[3 - k])
        nid = f"n{k}"
        cidrs = [str(v4)]
        v6 = None
        if rnd.random() < 0.5:
            v6 = ipaddress.ip_network(ch([f"fd00:{k}::/48", f"2001:db8:{k}::/48"]))
            cidrs.append(str(v6))
        if any(str(v4) in n["cidrs"] for n in t["networks"]):
            continue
        t["networks"].append({"id": nid, "cidrs": cidrs})
        subs4 = list(v4.subnets(new_prefix=v4.prefixlen + 1))
        for j in range(rnd.randint(1, 2)):
            sid = f"{nid}s{j}"
            sc = [str(subs4[j])]
            if v6 is not None:
                sc.append(str(ipaddress.ip_network(f"{v6.network_address + (j << 64)}/64")))
            t["subnets"].append({"id": sid, "network": nid, "cidrs": sc, "route_table": None, "in": [], "out": []})
            subnets_by_net[nid].append((sid, subs4[j], ipaddress.ip_network(sc[1]) if len(sc) > 1 else None))

    host = collections.Counter()

    def new_ip(sid, fam):
        for s, n4, n6 in (x for v in subnets_by_net.values() for x in v):
            if s == sid:
                net = n4 if fam == 4 else n6
                if net is None:
                    return None
                host[(sid, fam)] += 1
                a = str(net.network_address + 3 + host[(sid, fam)])
                addrs[fam].append(a)
                return a
        return None

    all_subnets = [s["id"] for s in t["subnets"]]
    for k in range(rnd.randint(1, 3)):
        sid = ch(all_subnets)
        ips = [x for x in (new_ip(sid, 4), new_ip(sid, 6) if rnd.random() < 0.5 else None) if x]
        t["endpoints"].append({"id": f"e{k}", "subnet": sid, "ips": ips, "in": [], "out": []})

    def rule_fields(allow_next=False, actions=("allow", "deny")):
        acts = list(actions) + (["next"] if allow_next else [])
        r = {"priority": ch([100, 100, 200, 300, 65000]), "action": ch(acts), "proto": ch(["*", "*", "tcp", "udp"])}
        if rnd.random() < 0.8:
            r["src"] = rnd.sample(ADDR_POOL + addrs[4][:2] + addrs[6][:1], rnd.randint(1, 2))
        if rnd.random() < 0.3:
            r["dst"] = rnd.sample(ADDR_POOL + [a + ("/32" if ":" not in a else "/128") for a in addrs[4] + addrs[6]],
                                  rnd.randint(1, 2))
        if rnd.random() < 0.8:
            r["dport"] = rnd.sample(PORT_POOL, rnd.randint(1, 2))
        if rnd.random() < 0.2:
            r["sport"] = rnd.sample(PORT_POOL, rnd.randint(1, 2))
        return r

    normal, stage_ids = [], []
    for k in range(rnd.randint(0, 6)):
        mode = ch(["first_match", "first_match", "deny_first", "union", "chain"])
        fid = f"f{k}"
        f = {"id": fid, "mode": mode, "stateful": rnd.random() < 0.75, "intra_subnet": rnd.random() < 0.6}
        if mode == "chain":
            stages = []
            for j in range(rnd.randint(1, 3)):
                sid_ = f"{fid}st{j}"
                rules = [dict(rule_fields(True), id=f"r{i}") for i in range(rnd.randint(0, 3))]
                t["filters"].append({"id": sid_, "mode": "first_match", "rules": rules,
                                     "default": ch(["next", "next", "allow", "deny"])})
                stages.append(sid_)
                stage_ids.append(sid_)
            f["stages"] = stages
        elif mode == "union":
            f["rules"] = [dict(rule_fields(actions=("allow",)), id=f"r{i}") for i in range(rnd.randint(0, 4))]
            f["default"] = "deny"
        else:
            f["rules"] = [dict(rule_fields(), id=f"r{i}") for i in range(rnd.randint(0, 5))]
            f["default"] = ch(["deny", "deny", "allow"])
        t["filters"].append(f)
        normal.append(f)
    simple = [f["id"] for f in normal if f["mode"] != "chain"]
    for f in normal:
        if not f["stateful"]:
            if simple:
                f["reply"] = ch(simple)
            else:
                f["stateful"] = True
    fids = [f["id"] for f in normal]

    def some_filters():
        return rnd.sample(fids, rnd.randint(0, min(2, len(fids)))) if fids and rnd.random() < 0.7 else []

    for s in t["subnets"]:
        s["in"], s["out"] = some_filters(), some_filters()
    for e in t["endpoints"]:
        e["in"], e["out"] = some_filters(), some_filters()

    for k in range(rnd.randint(0, 3)):
        kind = rnd.choices(["firewall", "proxy", "lb", "opaque"], [4, 2.5, 2.5, 1])[0]
        did = f"d{k}"
        edge = rnd.random() < 0.15
        if edge:
            ips = ["203.0.113.%d" % (50 + k)] + (["2001:db8:ff::%d" % (k + 1)] if rnd.random() < 0.5 else [])
            sid = None
        else:
            sid = ch(all_subnets)
            ips = [x for x in (new_ip(sid, 4), new_ip(sid, 6) if rnd.random() < 0.4 else None) if x]
        d = {"id": did, "kind": kind, "subnet": sid, "ips": ips, "stateful": rnd.random() < 0.6,
             "in": some_filters(), "out": some_filters(), "policy": ch(fids) if fids and rnd.random() < 0.7 else None,
             "ephemeral": ch(EPH_POOL), "rules": [], "direct": bool(sid) and kind == "lb" and rnd.random() < 0.6,
             "reply": "platform" if rnd.random() < 0.2 else "route"}
        t["devices"].append(d)
    # device rules are added after public IPs exist, so targets can point at them
    pubs = []
    for k in range(rnd.randint(1, 4)):
        fam = 4 if rnd.random() < 0.65 else 6
        pip = f"20.0.0.{k + 1}" if fam == 4 else f"2001:db8:ee::{k + 1}"
        owners = [("endpoint", e["id"], a) for e in t["endpoints"] for a in e["ips"]
                  if ipaddress.ip_address(a).version == fam]
        owners += [("device", d["id"], None) for d in t["devices"]]
        if not owners:
            continue
        kind, ref, priv = ch(owners)
        p = {"ip": pip, "attached": f"{kind}:{ref}"}
        if priv:
            p["private_ip"] = priv
        t["public_ips"].append(p)
        pubs.append(pip)
    for d in t["devices"]:
        for i in range(rnd.randint(0 if rnd.random() < 0.1 else 1, 3)):
            m = rule_fields()
            m.pop("action"), m.pop("priority")
            if rnd.random() < 0.5:
                m = {k: v for k, v in m.items() if k == "dport"}
            if rnd.random() < 0.5:
                m["dst"] = rnd.sample(pubs + d["ips"], 1) if pubs + d["ips"] else "*"
            fam = 4 if rnd.random() < 0.7 else 6
            same = [a for a in addrs[fam] + pubs if ipaddress.ip_address(a).version == fam]
            eps = [a for e in t["endpoints"] for a in e["ips"] if ipaddress.ip_address(a).version == fam]
            targets = (same + eps * 3 or ["10.1.0.200"]) if rnd.random() < 0.9 else addrs[4] + addrs[6] + ["10.1.0.200", "fd00:1::99"]
            to = [{"ip": ch(targets), "port": ch([None, None, 22, 80, 443, 8443, 11434])}
                  for _ in range(rnd.randint(1, 2))]
            d["rules"].append({"id": f"x{i}", "match": m, "to": to, "snat": rnd.random() < 0.5,
                               "skip_policy": rnd.random() < 0.5})

    nets = [n["id"] for n in t["networks"]]
    for k in range(rnd.randint(0, 3)):
        if len(nets) < 2:
            break
        a, b = rnd.sample(nets, 2)
        side = lambda: {"accept": rnd.random() < 0.85, "forwarded": rnd.random() < 0.5}  # noqa: E731
        t["links"].append({"id": f"l{k}", "a": a, "b": b, "a_to_b": side(), "b_to_a": side()})

    prefixes = ["0.0.0.0/0", "0.0.0.0/0", "::/0", "10.0.0.0/8", "20.0.0.0/8", "203.0.113.0/24", "2001:db8::/32",
                "128.0.0.0/1", "198.51.100.0/24"] + [c for n in t["networks"] for c in n["cidrs"]] \
        + [s["cidrs"][0] for s in t["subnets"]] + [a + "/32" for a in addrs[4][:3]]
    nexts = ["internet"] * 4 + ["local", "none", "gateway", "nat"] + [f"device:{d['id']}" for d in t["devices"]] * 2 \
        + [f"link:{l['id']}" for l in t["links"]] * 2

    if len(nets) >= 2 and rnd.random() < 0.3:
        rt_routes = [{"id": f"g{i}", "prefix": ch(prefixes), "priority": ch([0, 0, 1]),
                      "next": ch([f"network:{n}" for n in nets] + ["none", "gateway"])} for i in range(rnd.randint(1, 4))]
        t["route_tables"].append({"id": "tgwrt", "routes": rt_routes})
        t["routers"].append({"id": "tgw", "route_table": "tgwrt", "networks": rnd.sample(nets, rnd.randint(1, len(nets)))})
        nexts += ["router:tgw"] * 2

    hubs = [d for d in t["devices"] if d["subnet"]]
    if hubs and t["links"] and rnd.random() < 0.5:  # hub-and-spoke: the hub device can reach peered networks
        hub = ch(hubs)
        hnet = next(x["network"] for x in t["subnets"] if x["id"] == hub["subnet"])
        routes = [{"id": "d4", "prefix": "0.0.0.0/0", "next": "internet"}]
        for l in t["links"]:
            if hnet in (l["a"], l["b"]):
                other = l["b"] if l["a"] == hnet else l["a"]
                for c in next(n for n in t["networks"] if n["id"] == other)["cidrs"]:
                    routes.append({"id": f"to-{other}-{len(routes)}", "prefix": c, "next": f"link:{l['id']}"})
        t["route_tables"].append({"id": "rthub", "routes": routes})
        for l in t["links"]:  # spokes: default route to the hub firewall (or internet), and a route back to the hub
            if hnet in (l["a"], l["b"]):
                spoke = l["b"] if l["a"] == hnet else l["a"]
                hub_cidrs = next(n for n in t["networks"] if n["id"] == hnet)["cidrs"]
                sr = [{"id": "def4", "prefix": "0.0.0.0/0", "next": ch([f"device:{hub['id']}", "internet"])},
                      {"id": "def6", "prefix": "::/0", "next": ch([f"device:{hub['id']}", "internet"])}]
                sr += [{"id": f"hub{i}", "prefix": c, "next": f"link:{l['id']}"} for i, c in enumerate(hub_cidrs)]
                tid = f"rtspoke-{spoke}"
                if not any(x["id"] == tid for x in t["route_tables"]):
                    t["route_tables"].append({"id": tid, "routes": sr})
                    for x in t["subnets"]:
                        if x["network"] == spoke and rnd.random() < 0.8:
                            x["route_table"] = tid
        next(x for x in t["subnets"] if x["id"] == hub["subnet"])["route_table"] = "rthub"
        hub["kind"] = "firewall"
        spoke_eps = [a for e in t["endpoints"] if e["subnet"].split("s")[0] != hnet for a in e["ips"]]
        if spoke_eps:  # a DNAT door on the hub's own public IP, as in Azure hub-and-spoke
            pip = "20.0.0.99"
            if hub["ips"] and ipaddress.ip_address(hub["ips"][0]).version == 4:
                t["public_ips"].append({"ip": pip, "attached": f"device:{hub['id']}"})
            for i in range(rnd.randint(1, 2)):
                tg = ch([a for a in spoke_eps if ":" not in a] or spoke_eps)
                hub["rules"].insert(0, {"id": f"dnat{i}", "match": {"dst": [pip + "/32"], "proto": "tcp",
                                                                   "dport": [ch(PORT_POOL)]},
                                        "to": [{"ip": tg, "port": ch([None, 22, 443])}], "snat": rnd.random() < 0.5,
                                        "skip_policy": rnd.random() < 0.7})
    if rnd.random() < 0.7:  # the usual cloud default: a route to the internet
        t["route_tables"].append({"id": "rtdef", "routes": [{"id": "d4", "prefix": "0.0.0.0/0", "next": "internet"},
                                                            {"id": "d6", "prefix": "::/0", "next": "internet"}]})
        for s in t["subnets"]:
            if rnd.random() < 0.8 and s["route_table"] is None:
                s["route_table"] = "rtdef"
    for k in range(rnd.randint(0, 4)):
        routes = [{"id": f"r{i}", "prefix": ch(prefixes), "priority": ch([0, 0, 1, 2]), "next": ch(nexts)}
                  for i in range(rnd.randint(0, 4))]
        for l in t["links"]:  # peering routes, as clouds add them
            if rnd.random() < 0.5:
                side_id = ch([l["a"], l["b"]])
                other = next(n for n in t["networks"] if n["id"] == side_id)
                routes.append({"id": f"p{l['id']}", "prefix": ch(other["cidrs"]), "priority": ch([0, 2]),
                               "next": f"link:{l['id']}"})
        if rnd.random() < 0.6:
            routes.append({"id": "def", "prefix": ch(["0.0.0.0/0", "::/0"]), "priority": 0,
                           "next": ch(["internet", "internet"] + [f"device:{d['id']}" for d in t["devices"]])})
        t["route_tables"].append({"id": f"rt{k}", "routes": routes})
        for s in t["subnets"]:
            if rnd.random() < 0.35 and not str(s["route_table"]).startswith(("rthub", "rtspoke")):
                s["route_table"] = f"rt{k}"
    return t


# ---- packets and comparison --------------------------------------------------------------------
INTERNET = engine.INTERNET


def candidates(raw, fam, rnd):
    """Edge values for addresses and ports seen anywhere in the topology."""
    texts = []

    def walk(x):
        if isinstance(x, dict):
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
        elif isinstance(x, str) and ("." in x or ":" in x) and "/" in x:
            texts.append(x)
    walk(raw)
    vals = set()
    for c in texts:
        try:
            (lo, hi), _ = bx.cidr(c)
        except ValueError:
            continue
        vals.update((lo - 1, lo, hi, hi + 1))
    for lo, hi in INTERNET[fam]:
        vals.update((lo, hi, rnd.randint(lo, hi)))
    out = sorted(v for v in vals if bx.within(v, INTERNET[fam]))
    return out


def port_candidates(raw):
    vals = {1, 2, 1023, 1024, 1025, 65534, 65535}
    for spec in PORT_POOL + EPH_POOL:
        vals.update((spec[0] - 1, spec[0], spec[1], spec[1] + 1))
    for p in (22, 80, 443, 8443, 11434):
        vals.add(p)
    return sorted(v for v in vals if 1 <= v <= 65535)


def engine_outcomes(regions, entry, pkt):
    proto, src, sport, dport = pkt
    return sorted((r.branch, r.end, r.status, r.gate) for r in regions
                  if r.entry == entry and r.traffic.contains(proto, src, sport, dport))


def ref_outcomes(ref, entry, pkt):
    proto, src, sport, dport = pkt
    src_ip = ipaddress.ip_address(bx.addr_text(src))
    res = ref.evaluate(ipaddress.ip_address(bx.addr_text(entry)), bx.PROTO_NAMES[proto], src_ip, sport, dport)
    return sorted(res)


def packets(raw, topo, rnd, per_entry):
    ports = port_candidates(raw)
    out = []
    for entry in sorted(topo.public):
        fam = bx.family(entry)
        srcs = candidates(raw, fam, rnd)
        for _ in range(per_entry):
            out.append((entry, (rnd.randint(0, 1), ch_(rnd, srcs), ch_(rnd, ports), ch_(rnd, ports))))
    return out


def ch_(rnd, seq):
    return seq[rnd.randrange(len(seq))]


def check(raw, per_entry=24, seed=0, stats=None):
    """-> first disagreement (entry, packet, engine, reference) or None."""
    topo = ir.load(raw)
    regions = engine.Engine(topo).run()
    ref = Ref(raw)
    rnd = random.Random(seed ^ 0x5EED)
    for entry, pkt in packets(raw, topo, rnd, per_entry):
        a, b = engine_outcomes(regions, entry, pkt), ref_outcomes(ref, entry, pkt)
        if stats is not None:
            stats["packets"] += 1
            for o in b:
                stats["status:" + o[2]] += 1
                stats["gate:" + o[3].split(":")[0]] += 1
                if o[3].startswith(("link:", "router:", "loop", "device:")):
                    stats["gate:" + ":".join(o[3].split(":")[::2])] += 1
        if a != b:
            return entry, pkt, a, b
    return None


def disagrees(raw, entry, pkt):
    try:
        topo = ir.load(raw)
    except ir.IRError:
        return False
    if entry not in topo.public:
        return False
    regions = engine.Engine(topo).run()
    return engine_outcomes(regions, entry, pkt) != ref_outcomes(Ref(raw), entry, pkt)


def shrink(raw, entry, pkt):
    """Delete list items one at a time while the disagreement stays."""
    cur = copy.deepcopy(raw)
    changed = True
    while changed:
        changed = False
        for path in list(_list_items(cur)):
            trial = copy.deepcopy(cur)
            parent = trial
            for k in path[:-1]:
                parent = parent[k]
            try:
                del parent[path[-1]]
            except (IndexError, KeyError):
                continue
            if disagrees(trial, entry, pkt):
                cur, changed = trial, True
                break
    return cur


def _list_items(x, path=()):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from _list_items(v, path + (k,))
    elif isinstance(x, list):
        for i in reversed(range(len(x))):
            yield path + (i,)
            yield from _list_items(x[i], path + (i,))


def run_chunk(args):
    """Never raises: a crash is reported as a failure (a StopIteration would end Pool.imap silently)."""
    try:
        return _run_chunk(args)
    except Exception as e:  # noqa: BLE001
        import traceback
        return collections.Counter(crashes=1), [{"seed": args[0], "error": "crash: " + traceback.format_exc()}]


def _run_chunk(args):
    start, count, per_entry, mutants = args
    engine.MUTANTS.clear()
    engine.MUTANTS.update(mutants)
    stats = collections.Counter()
    fails = []
    t0 = time.time()
    for seed in range(start, start + count):
        raw = generate(seed)
        try:
            ir.load(raw)
        except ir.IRError as e:
            stats["generator_invalid"] += 1
            fails.append({"seed": seed, "error": f"generator made an invalid topology: {e}"})
            continue
        stats["topologies"] += 1
        stats["regions"] += 0
        try:
            bad = check(raw, per_entry, seed, stats)
        except Exception:  # noqa: BLE001
            import traceback
            stats["crashes"] += 1
            fails.append({"seed": seed, "error": "crash: " + traceback.format_exc()})
            continue
        if bad:
            fails.append({"seed": seed, "entry": bad[0], "packet": bad[1]})
            if mutants:
                break
    stats["seconds"] = round(time.time() - t0, 1)
    return stats, fails


def save_failure(seed, entry, pkt):
    raw = generate(seed)
    small = shrink(raw, entry, pkt)
    topo = ir.load(small)
    regions = engine.Engine(topo).run()
    rec = {"seed": seed, "entry": bx.addr_text(entry),
           "packet": {"proto": bx.PROTO_NAMES[pkt[0]], "src": bx.addr_text(pkt[1]), "sport": pkt[2], "dport": pkt[3]},
           "engine": engine_outcomes(regions, entry, pkt), "reference": ref_outcomes(Ref(small), entry, pkt),
           "topology": small}
    os.makedirs(REGRESSIONS, exist_ok=True)
    path = os.path.join(REGRESSIONS, f"seed-{seed}.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(rec, fh, indent=1, default=list)
    return path


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=2000)
    ap.add_argument("--start", type=int, default=0)
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--packets", type=int, default=24, help="packets per public IP")
    ap.add_argument("--mutants", action="store_true", help="planted-bug test")
    ap.add_argument("--chunk", type=int, default=500)
    a = ap.parse_args(argv)

    if a.mutants:
        print("planted bug            caught after (topologies)")
        missed = 0
        for m in MUTANTS:
            stats, fails = run_chunk((a.start, a.count, a.packets, [m]))
            hit = [f for f in fails if "entry" in f]
            n = hit[0]["seed"] - a.start + 1 if hit else None
            missed += n is None
            print(f"{m:22} {n if n else 'NOT CAUGHT in %d' % a.count}")
        return 1 if missed else 0

    jobs = [(s, min(a.chunk, a.start + a.count - s), a.packets, []) for s in range(a.start, a.start + a.count, a.chunk)]
    total, fails = collections.Counter(), []
    t0 = time.time()
    if a.workers > 1:
        import multiprocessing as mp
        with mp.Pool(a.workers) as pool:
            for k, (st, fl) in enumerate(pool.imap_unordered(run_chunk, jobs)):
                total.update(st)
                fails += fl
                if (k + 1) % 20 == 0:
                    print(f"  {total['topologies']:,} topologies, {total['packets']:,} packets, "
                          f"{len(fails)} disagreements, {time.time() - t0:.0f}s", flush=True)
    else:
        for job in jobs:
            st, fl = run_chunk(job)
            total.update(st)
            fails += fl
    total.pop("seconds", None)
    if total["topologies"] + total["generator_invalid"] + total["crashes"] < a.count and not fails:
        fails.append({"seed": None, "error": "fewer topologies ran than asked"})
    print(f"topologies {total['topologies']:,}  packets {total['packets']:,}  disagreements {len(fails)}  "
          f"time {time.time() - t0:.0f}s")
    for k in sorted(total):
        if k.startswith(("status:", "gate:")):
            print(f"  {k:24} {total[k]:>12,}  ({100 * total[k] / max(1, total['packets']):.1f}%)")
    for f in fails[:5]:
        if "entry" in f:
            print("  disagreement saved:", save_failure(f["seed"], f["entry"], f["packet"]))
        else:
            print("  ", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
