"""python -m unittest discover -s tests   (standard library only)

Hand-built networks, one per real-world gate behaviour. Each one is written the way a collector will
describe that cloud, so the expected answers double as the spec for the collectors.
"""
import glob
import ipaddress
import json
import os
import random
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from reachsight import boxes as bx  # noqa: E402
from reachsight import engine, ir  # noqa: E402
import fuzz  # noqa: E402
from reference_eval import Ref  # noqa: E402

ATTACKER = "203.0.113.9"
OFFICE = "198.51.100.7"


def net(nid, *cidrs):
    return {"id": nid, "cidrs": list(cidrs)}


def sub(sid, network, cidr, table=None, fin=(), fout=()):
    return {"id": sid, "network": network, "cidrs": [cidr] if isinstance(cidr, str) else cidr,
            "route_table": table, "in": list(fin), "out": list(fout)}


def nsg(fid, *rules, default="deny"):
    """Azure NSG: priority order, first match, then the platform defaults."""
    rules = list(rules) + [
        {"id": "AllowVnetInBound", "priority": 65000, "action": "allow", "src": ["10.0.0.0/8"], "dst": ["10.0.0.0/8"]},
        {"id": "DenyAllInBound", "priority": 65500, "action": "deny"}]
    return {"id": fid, "mode": "first_match", "rules": rules, "default": default}


def allow(rid, prio, port, src="*", proto="tcp"):
    return {"id": rid, "priority": prio, "action": "allow", "proto": proto, "src": src, "dport": [[port, port]]}


def table(tid, *routes):
    return {"id": tid, "routes": [{"id": r[0], "prefix": r[1], "next": r[2]} for r in routes]}


def base(**kw):
    t = {"format": "reachsight-ir/1", "networks": [], "subnets": [], "endpoints": [], "devices": [],
         "public_ips": [], "filters": [], "route_tables": [], "links": [], "routers": []}
    t.update(kw)
    return t


def ask(t, entry, src=ATTACKER, dport=22, sport=50000, proto=0):
    """All outcomes for one attacker packet, and check the reference evaluator agrees."""
    topo = ir.load(t)
    regions = engine.Engine(topo).run()
    pkt = (proto, bx.addr(src), sport, dport)
    got = fuzz.engine_outcomes(regions, bx.addr(entry), pkt)
    ref = fuzz.ref_outcomes(Ref(t), bx.addr(entry), pkt)
    assert got == ref, f"engine {got} != reference {ref}"
    return [(o[2], o[3]) for o in got]


INET_RT = table("rt-inet", ("default", "0.0.0.0/0", "internet"), ("default6", "::/0", "internet"))


def hub_spoke(snat=True, spoke_default="internet", forwarded=True, spoke_nsg=None):
    """Azure: internet -> hub firewall public IP -> DNAT -> peering -> spoke SQL VM on 1433."""
    spoke_nsg = spoke_nsg or nsg("nsg-sql", allow("AllowAppTier", 100, 1433, src=["10.20.1.0/24"]))
    return base(
        networks=[net("hub", "10.0.0.0/16"), net("spoke", "10.20.0.0/16")],
        subnets=[sub("AzureFirewallSubnet", "hub", "10.0.1.0/26", "rt-hub"),
                 sub("data", "spoke", "10.20.2.0/24", "rt-spoke", fin=["nsg-sql"])],
        endpoints=[{"id": "sql-vm", "subnet": "data", "ips": ["10.20.2.4"]}],
        devices=[{"id": "azfw", "kind": "firewall", "subnet": "AzureFirewallSubnet", "ips": ["10.0.1.4"],
                  "stateful": True, "policy": "fw-policy",
                  "rules": [{"id": "dnat-sql", "match": {"dst": ["52.1.1.1/32"], "proto": "tcp", "dport": [[1433, 1433]]},
                             "to": [{"ip": "10.20.2.4", "port": 1433}], "snat": snat, "skip_policy": True}]}],
        public_ips=[{"ip": "52.1.1.1", "attached": "device:azfw"}],
        filters=[spoke_nsg, {"id": "fw-policy", "mode": "first_match", "rules": [], "default": "deny"}],
        route_tables=[table("rt-hub", ("default", "0.0.0.0/0", "internet"), ("to-spoke", "10.20.0.0/16", "link:peer")),
                      table("rt-spoke", ("default", "0.0.0.0/0", spoke_default), ("to-hub", "10.0.0.0/16", "link:peer"))],
        links=[{"id": "peer", "a": "hub", "b": "spoke", "a_to_b": {"accept": True, "forwarded": forwarded},
                "b_to_a": {"accept": True, "forwarded": forwarded}}])


class AzureHubSpoke(unittest.TestCase):
    def test_hidden_dnat_door(self):
        """SNAT makes internet traffic look internal; the default AllowVnetInBound lets it in."""
        self.assertEqual(ask(hub_spoke(), "52.1.1.1", dport=1433), [("reach", "reach")])

    def test_other_ports_have_no_dnat_rule(self):
        self.assertEqual(ask(hub_spoke(), "52.1.1.1", dport=3389), [("blocked", "device:azfw:no-rule")])

    def test_nsg_deny_internal_closes_it(self):
        spoke = nsg("nsg-sql", {"id": "DenyVnet", "priority": 200, "action": "deny", "src": ["10.0.0.0/8"]})
        self.assertEqual(ask(hub_spoke(spoke_nsg=spoke), "52.1.1.1", dport=1433),
                         [("blocked", "filter:nsg-sql:DenyVnet")])

    def test_no_snat_needs_forwarded_traffic(self):
        t = hub_spoke(snat=False, forwarded=False, spoke_default="device:azfw")
        self.assertEqual(ask(t, "52.1.1.1", dport=1433), [("blocked", "link:peer:forwarded")])

    def test_no_snat_reply_through_firewall(self):
        t = hub_spoke(snat=False, spoke_default="device:azfw",
                      spoke_nsg=nsg("nsg-sql", allow("AllowAny", 100, 1433)))
        self.assertEqual(ask(t, "52.1.1.1", dport=1433), [("reach", "reach")])

    def test_no_snat_asymmetric_reply_is_blocked(self):
        t = hub_spoke(snat=False, spoke_default="internet", spoke_nsg=nsg("nsg-sql", allow("AllowAny", 100, 1433)))
        self.assertEqual(ask(t, "52.1.1.1", dport=1433), [("blocked", "return:rt-spoke:default")])


class AzureVm(unittest.TestCase):
    def vm(self, default="internet", rules=()):
        return base(networks=[net("vnet", "10.1.0.0/16")],
                    subnets=[sub("web", "vnet", "10.1.0.0/24", "rt", fin=["nsg-web"])],
                    endpoints=[{"id": "vm", "subnet": "web", "ips": ["10.1.0.4"]}],
                    public_ips=[{"ip": "52.2.2.2", "attached": "endpoint:vm", "private_ip": "10.1.0.4"}],
                    filters=[nsg("nsg-web", *rules)],
                    route_tables=[table("rt", ("default", "0.0.0.0/0", default))])

    def test_ssh_open_to_internet(self):
        self.assertEqual(ask(self.vm(rules=[allow("ssh", 100, 22)]), "52.2.2.2"), [("reach", "reach")])

    def test_default_deny(self):
        self.assertEqual(ask(self.vm(), "52.2.2.2"), [("blocked", "filter:nsg-web:DenyAllInBound")])

    def test_restricted_to_office(self):
        t = self.vm(rules=[allow("ssh", 100, 22, src=[OFFICE + "/32"])])
        self.assertEqual(ask(t, "52.2.2.2", src=OFFICE), [("reach", "reach")])
        self.assertEqual(ask(t, "52.2.2.2"), [("blocked", "filter:nsg-web:DenyAllInBound")])
        reach = [r for r in engine.analyse(ir.load(t)) if r.status == "reach"]
        self.assertEqual(reach[0].traffic.axis(1), [(bx.addr(OFFICE), bx.addr(OFFICE))])

    def test_udr_to_firewall_breaks_public_ip(self):
        """A VM's own public IP stops working when its replies are sent to a firewall."""
        t = self.vm(default="device:fw", rules=[allow("ssh", 100, 22)])
        t["devices"] = [{"id": "fw", "kind": "opaque", "subnet": "web", "ips": ["10.1.0.10"]}]
        self.assertEqual(ask(t, "52.2.2.2"), [("blocked", "return:rt:default")])

    def test_lower_priority_number_wins(self):
        t = self.vm(rules=[allow("ssh", 200, 22), {"id": "deny-ssh", "priority": 100, "action": "deny",
                                                    "dport": [[22, 22]]}])
        self.assertEqual(ask(t, "52.2.2.2"), [("blocked", "filter:nsg-web:deny-ssh")])

    def test_ipv6_side_by_side(self):
        t = self.vm(rules=[allow("ssh", 100, 22)])
        t["networks"][0]["cidrs"].append("2001:db8:1::/48")
        t["subnets"][0]["cidrs"].append("2001:db8:1::/64")
        t["endpoints"][0]["ips"].append("2001:db8:1::4")
        t["public_ips"].append({"ip": "2001:db8:1::4", "attached": "endpoint:vm"})
        t["route_tables"][0]["routes"].append({"id": "default6", "prefix": "::/0", "next": "internet"})
        self.assertEqual(ask(t, "2001:db8:1::4", src="2001:db8:ffff::1"), [("reach", "reach")])
        self.assertEqual(ask(t, "52.2.2.2"), [("reach", "reach")])

    def test_app_gateway_proxy(self):
        """A proxy replaces the caller's address, so a backend that only trusts the VNet is still exposed."""
        t = base(networks=[net("vnet", "10.1.0.0/16")],
                 subnets=[sub("appgw", "vnet", "10.1.1.0/24", "rt"), sub("app", "vnet", "10.1.2.0/24", "rt", fin=["nsg-app"])],
                 endpoints=[{"id": "api", "subnet": "app", "ips": ["10.1.2.5"]}],
                 devices=[{"id": "agw", "kind": "proxy", "subnet": "appgw", "ips": ["10.1.1.4"],
                           "rules": [{"id": "https", "match": {"proto": "tcp", "dport": [[443, 443]]},
                                      "to": [{"ip": "10.1.2.5", "port": 8080}], "snat": True}]}],
                 public_ips=[{"ip": "52.3.3.3", "attached": "device:agw"}],
                 filters=[nsg("nsg-app", allow("vnet-only", 100, 8080, src=["10.1.0.0/16"]))],
                 route_tables=[table("rt", ("default", "0.0.0.0/0", "internet"))])
        self.assertEqual(ask(t, "52.3.3.3", dport=443), [("reach", "reach")])


class Aws(unittest.TestCase):
    def ec2(self, default="igw", nacl_out=None, sg=None):
        nexts = {"igw": "internet", "nat": "gateway"}
        nacl_out = nacl_out or [{"id": "100", "priority": 100, "action": "allow", "dport": [[1024, 65535]]}]
        sg = sg or [allow("sg-web/ssh", 0, 22)]
        return base(networks=[net("vpc", "10.5.0.0/16")],
                    subnets=[sub("pub", "vpc", "10.5.1.0/24", "rtb", fin=["nacl-in"], fout=["nacl-out"])],
                    endpoints=[{"id": "i-1", "subnet": "pub", "ips": ["10.5.1.10"], "in": ["sg"]}],
                    public_ips=[{"ip": "54.1.1.1", "attached": "endpoint:i-1", "private_ip": "10.5.1.10"}],
                    filters=[{"id": "nacl-in", "mode": "first_match", "stateful": False, "reply": "nacl-out",
                              "intra_subnet": False, "default": "deny",
                              "rules": [{"id": "100", "priority": 100, "action": "allow"}]},
                             {"id": "nacl-out", "mode": "first_match", "stateful": False, "reply": "nacl-in",
                              "intra_subnet": False, "default": "deny", "rules": nacl_out},
                             {"id": "sg", "mode": "union", "default": "deny", "rules": sg}],
                    route_tables=[table("rtb", ("default", "0.0.0.0/0", nexts[default]))])

    def test_public_subnet(self):
        self.assertEqual(ask(self.ec2(), "54.1.1.1"), [("reach", "reach")])

    def test_public_ip_in_private_subnet(self):
        self.assertEqual(ask(self.ec2(default="nat"), "54.1.1.1"), [("blocked", "return:rtb:default")])

    def test_nacl_is_stateless(self):
        """Replies need their own outbound NACL rule; here only 443 out is allowed."""
        t = self.ec2(nacl_out=[{"id": "100", "priority": 100, "action": "allow", "dport": [[443, 443]]}])
        self.assertEqual(ask(t, "54.1.1.1", sport=50000), [("blocked", "reply:nacl-out:default")])
        self.assertEqual(ask(t, "54.1.1.1", sport=443), [("reach", "reach")])  # attacker picks source port 443

    def test_security_groups_are_a_union(self):
        t = self.ec2(sg=[allow("sg-a/https", 0, 443), allow("sg-b/ssh", 0, 22, src=[OFFICE + "/32"])])
        self.assertEqual(ask(t, "54.1.1.1", dport=443), [("reach", "reach")])
        self.assertEqual(ask(t, "54.1.1.1", dport=22), [("blocked", "filter:sg:default")])
        self.assertEqual(ask(t, "54.1.1.1", dport=22, src=OFFICE), [("reach", "reach")])


class Gcp(unittest.TestCase):
    def vm(self, rules, policy_rules=None):
        fin = ["hier"] if policy_rules is not None else ["vpc-fw"]
        filters = [{"id": "vpc-fw", "mode": "deny_first", "default": "deny", "rules": rules}]
        if policy_rules is not None:
            filters += [{"id": "org", "mode": "first_match", "default": "next", "rules": policy_rules},
                        {"id": "vpc-stage", "mode": "first_match", "default": "deny",
                         "rules": [dict(r, action=r["action"]) for r in rules]},
                        {"id": "hier", "mode": "chain", "stages": ["org", "vpc-stage"]}]
        return base(networks=[net("vpc", "10.128.0.0/20")],
                    subnets=[sub("default", "vpc", "10.128.0.0/20", "routes", fin=fin)],
                    endpoints=[{"id": "vm", "subnet": "default", "ips": ["10.128.0.2"]}],
                    public_ips=[{"ip": "34.1.1.1", "attached": "endpoint:vm", "private_ip": "10.128.0.2"}],
                    filters=filters,
                    route_tables=[table("routes", ("default-internet", "0.0.0.0/0", "internet"))])

    def test_default_allow_ssh(self):
        t = self.vm([allow("default-allow-ssh", 65534, 22, src=["0.0.0.0/0"])])
        self.assertEqual(ask(t, "34.1.1.1"), [("reach", "reach")])

    def test_deny_wins_at_equal_priority(self):
        t = self.vm([allow("allow-ssh", 1000, 22), {"id": "deny-ssh", "priority": 1000, "action": "deny",
                                                     "dport": [[22, 22]]}])
        self.assertEqual(ask(t, "34.1.1.1"), [("blocked", "filter:vpc-fw:deny-ssh")])

    def test_hierarchical_policy_goes_first(self):
        t = self.vm([allow("allow-ssh", 1000, 22)],
                    policy_rules=[{"id": "org-deny-ssh", "priority": 10, "action": "deny", "dport": [[22, 22]]},
                                  {"id": "org-pass", "priority": 20, "action": "next"}])
        self.assertEqual(ask(t, "34.1.1.1"), [("blocked", "filter:org:org-deny-ssh")])
        self.assertEqual(ask(t, "34.1.1.1", dport=443), [("blocked", "filter:vpc-stage:default")])


class Routing(unittest.TestCase):
    def three(self):
        """A <-> B <-> C peered; A sends C's range to B. Peering is not transitive."""
        return base(networks=[net("A", "10.1.0.0/16"), net("B", "10.2.0.0/16"), net("C", "10.3.0.0/16")],
                    subnets=[sub("a", "A", "10.1.0.0/24", "rta"), sub("c", "C", "10.3.0.0/24", "rtc")],
                    endpoints=[{"id": "target", "subnet": "c", "ips": ["10.3.0.4"]}],
                    devices=[{"id": "lb", "kind": "lb", "subnet": "a", "ips": ["10.1.0.4"],
                              "rules": [{"id": "r", "match": {}, "to": [{"ip": "10.3.0.4"}], "snat": True}]}],
                    public_ips=[{"ip": "52.9.9.9", "attached": "device:lb"}],
                    route_tables=[table("rta", ("c", "10.3.0.0/16", "link:ab")), table("rtc")],
                    links=[{"id": "ab", "a": "A", "b": "B"}, {"id": "bc", "a": "B", "b": "C"}])

    def test_peering_is_not_transitive(self):
        self.assertEqual(ask(self.three(), "52.9.9.9"), [("blocked", "owner:B")])

    def test_vpn_route_is_unknown(self):
        t = self.three()
        t["route_tables"][0]["routes"][0]["next"] = "gateway"
        self.assertEqual(ask(t, "52.9.9.9"), [("unknown", "route:rta:c")])

    def test_third_party_firewall_is_unknown(self):
        t = self.three()
        t["devices"][0]["kind"] = "opaque"
        self.assertEqual(ask(t, "52.9.9.9"), [("unknown", "device:lb:opaque")])

    def test_routing_loop_is_unknown(self):
        t = base(networks=[net("A", "10.1.0.0/16")],
                 subnets=[sub("a", "A", "10.1.0.0/24", "rt")],
                 devices=[{"id": "fw1", "kind": "firewall", "subnet": "a", "ips": ["10.1.0.4"], "policy": "any",
                           "rules": [{"id": "r", "match": {}, "to": [{"ip": "10.9.0.1"}], "skip_policy": True}]},
                          {"id": "fw2", "kind": "firewall", "subnet": "a", "ips": ["10.1.0.5"], "policy": "any"}],
                 public_ips=[{"ip": "52.8.8.8", "attached": "device:fw1"}],
                 filters=[{"id": "any", "mode": "first_match", "default": "allow", "rules": []}],
                 route_tables=[table("rt", ("x", "10.9.0.0/16", "device:fw2"))])
        t["subnets"].append(sub("b", "A", "10.1.1.0/24"))
        # fw2 sends 10.9/16 back to fw1, which forwards it to fw2 again
        t["route_tables"][0]["routes"] = [{"id": "x", "prefix": "10.9.0.0/16", "next": "device:fw2"}]
        t["devices"][1]["subnet"] = "b"
        t["devices"][1]["ips"] = ["10.1.1.5"]
        t["subnets"][1]["route_table"] = "rt2"
        t["route_tables"].append(table("rt2", ("x", "10.9.0.0/16", "device:fw1")))
        self.assertEqual(ask(t, "52.8.8.8"), [("unknown", "loop")])

    def test_transit_router(self):
        t = self.three()
        t["routers"] = [{"id": "tgw", "route_table": "tgw-rt", "networks": ["A", "C"]}]
        t["route_tables"].append(table("tgw-rt", ("c", "10.3.0.0/16", "network:C"), ("a", "10.1.0.0/16", "network:A")))
        t["route_tables"][0]["routes"][0]["next"] = "router:tgw"
        t["route_tables"][1]["routes"] = [{"id": "a", "prefix": "10.1.0.0/16", "next": "router:tgw"}]
        self.assertEqual(ask(t, "52.9.9.9"), [("reach", "reach")])


class DevicePorts(unittest.TestCase):
    def test_source_port_chosen_by_device_is_unknown(self):
        """A rule that only allows some source ports cannot be judged after a proxy picks the port."""
        t = AzureVm().vm(rules=[{"id": "odd", "priority": 100, "action": "allow", "sport": [[1024, 2000]],
                                 "dport": [[8080, 8080]]}])
        t["subnets"].append(sub("gw", "vnet", "10.1.1.0/24", "rt"))
        t["devices"] = [{"id": "agw", "kind": "proxy", "subnet": "gw", "ips": ["10.1.1.4"],
                         "rules": [{"id": "r", "match": {}, "to": [{"ip": "10.1.0.4", "port": 8080}], "snat": True}]}]
        t["public_ips"].append({"ip": "52.4.4.4", "attached": "device:agw"})
        self.assertEqual(ask(t, "52.4.4.4", dport=443), [("unknown", "filter:nsg-web:device-port")])


class Model(unittest.TestCase):
    def test_bad_references_are_plain_errors(self):
        bad = base(subnets=[sub("s", "missing", "10.0.0.0/24")])
        with self.assertRaisesRegex(ir.IRError, "unknown network 'missing'"):
            ir.load(bad)
        with self.assertRaisesRegex(ir.IRError, "not valid JSON"):
            ir.load("{nope")

    def test_garbage_never_crashes(self):
        rnd = random.Random(7)
        for seed in range(300):
            raw = fuzz.generate(seed)
            text = json.dumps(raw)
            for _ in range(20):
                i = rnd.randrange(len(text))
                mutated = text[:i] + rnd.choice(['"', "]", "1", "x", "{", ""]) + text[i + 1:]
                try:
                    engine.analyse(ir.load(mutated))
                except ir.IRError:
                    pass


    def test_wrong_types_never_crash(self):
        """Structure-aware damage: any value swapped for junk gives IRError or a result, never a crash."""
        rnd = random.Random(11)
        junk = [None, 0, -1, 99999, "", "x", "*", [], {}, [1, 2], {"id": 1}, "10.0.0.0/33", "::1/129", True]
        for seed in range(300):
            raw = fuzz.generate(seed)
            for _ in range(10):
                trial = json.loads(json.dumps(raw))
                paths = []

                def walk(x, path=()):
                    if isinstance(x, dict):
                        for k, v in x.items():
                            paths.append(path + (k,))
                            walk(v, path + (k,))
                    elif isinstance(x, list):
                        for i, v in enumerate(x):
                            paths.append(path + (i,))
                            walk(v, path + (i,))
                walk(trial)
                path = rnd.choice(paths)
                parent = trial
                for k in path[:-1]:
                    parent = parent[k]
                parent[path[-1]] = rnd.choice(junk)
                try:
                    engine.analyse(ir.load(trial))
                except ir.IRError:
                    pass


class BoxAlgebra(unittest.TestCase):
    def test_against_brute_force(self):
        rnd = random.Random(1)
        dims = [(0, 1), (0, 5), (0, 3), (0, 3)]
        pts = [(a, b, c, d) for a in range(2) for b in range(6) for c in range(4) for d in range(4)]

        def rand_box():
            out = []
            for lo, hi in dims:
                a, b = sorted((rnd.randint(lo, hi), rnd.randint(lo, hi)))
                out += (a, b)
            return bx.Boxes([tuple(out)])

        for _ in range(300):
            x = rand_box() | rand_box()
            y = rand_box() | rand_box()
            for op, f in (("&", lambda p, q: p and q), ("-", lambda p, q: p and not q), ("|", lambda p, q: p or q)):
                z = x & y if op == "&" else x - y if op == "-" else x | y
                for p in pts:
                    self.assertEqual(z.contains(*p), f(x.contains(*p), y.contains(*p)))
                self.assertEqual(z.size(), sum(z.contains(*p) for p in pts))  # boxes never overlap


class Fuzz(unittest.TestCase):
    def test_engine_matches_reference(self):
        for seed in range(400):
            self.assertIsNone(fuzz.check(fuzz.generate(seed), 16, seed), f"seed {seed}")

    def test_saved_regressions(self):
        for path in glob.glob(os.path.join(HERE, "fuzz_regressions", "*.json")):
            rec = json.load(open(path, encoding="utf-8"))
            self.assertIsNone(fuzz.check(rec["topology"], 64, 0), path)

    def test_entry_traffic_is_fully_accounted_for(self):
        """Every attacker packet ends somewhere, in each branch exactly once."""
        for seed in range(150):
            raw = fuzz.generate(seed)
            topo = ir.load(raw)
            regions = engine.Engine(topo).run()
            for entry in topo.public:
                fam = bx.family(entry)
                full = bx.Boxes.product([(0, 1)], engine.INTERNET[fam], [bx.PORTS], [bx.PORTS])
                mine = [r for r in regions if r.entry == entry and r.branch == ()]
                covered = bx.EMPTY
                for r in mine:
                    self.assertFalse(covered & r.traffic, f"seed {seed}: overlap")
                    covered = covered | r.traffic
                if not any(r.branch for r in regions if r.entry == entry):
                    self.assertFalse(full - covered, f"seed {seed}: traffic lost")


if __name__ == "__main__":
    unittest.main()
