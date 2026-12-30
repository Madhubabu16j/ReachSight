"""Terraform input, the egress view, the proven one-rule fixes, port/source splitting and the scan diff."""
import contextlib
import copy
import io
import json
import os
import random
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from reachsight import egress, engine, findings, fixes, ir, load  # noqa: E402
from reachsight.__main__ import analyse  # noqa: E402
from reachsight.collect import CollectError, terraform  # noqa: E402
import fuzz  # noqa: E402

TF = os.path.join(HERE, "fixtures", "terraform")


def by_name(fs, name):
    return next(f for f in fs if f.target_name == name)


class Terraform(unittest.TestCase):
    def test_detect(self):
        self.assertEqual(load.detect(os.path.join(TF, "plan.json")), "terraform")
        self.assertEqual(load.detect(os.path.join(TF, "state.json")), "terraform")

    def test_plan_unknowns_followed_through_references_and_modules(self):
        topo, regions, warnings, _ = analyse([os.path.join(TF, "plan.json")])
        fs = [f for f in findings.build(topo, regions) if f.status != "blocked"]
        gpu = by_name(fs, "llm-gpu")  # subnet comes in through the module's var.subnet_id
        self.assertEqual((gpu.status, gpu.ports, gpu.ai, gpu.ai_strength), ("reachable", "11434", "model", "strong"))
        web = by_name(fs, "web-01")
        self.assertEqual(web.sources, "anyone on the internet (443); 203.0.113.0/24 (22)")
        self.assertNotIn("support-bot", {f.target_name for f in fs})  # private subnet, no public address
        self.assertTrue(any("placeholders" in w for w in warnings))
        out = {x.name: x for x in egress.analyse(topo)}
        self.assertEqual((out["support-bot"].word, out["support-bot"].how), ("anywhere", ["a NAT gateway"]))
        self.assertEqual(out["llm-gpu"].word, "none")  # Terraform drops AWS's default egress rule when none is given

    def test_state_azure_and_google(self):
        topo, regions, warnings, _ = analyse([os.path.join(TF, "state.json")])
        fs = {f.target_name: f for f in findings.build(topo, regions) if f.status != "blocked"}
        self.assertEqual(fs["nic-vllm"].ports, "8000")
        self.assertEqual(fs["research-notebook/nic0"].ports, "8888")
        self.assertEqual([m["name"] for m in topo.managed if m["public"] == "open"], ["oai-chat"])
        self.assertTrue(any("not part of this Terraform file" in w for w in warnings))

    def test_not_terraform_and_empty(self):
        with self.assertRaises(CollectError):
            terraform.convert({"format_version": "1.0", "values": {"root_module": {}}})

    def test_damaged_files_never_crash(self):
        with open(os.path.join(TF, "plan.json"), encoding="utf-8") as fh:
            base = json.load(fh)
        rnd = random.Random(7)
        junk = [None, 0, -1, "", "x", [], {}, [None], {"a": None}, True, 1e9, "0.0.0.0/0", ["::/0"]]
        for _ in range(400):
            doc = copy.deepcopy(base)
            spots = list(_spots(doc))
            for _k in range(rnd.randint(1, 4)):
                parent, key = rnd.choice(spots)
                try:
                    parent[key] = rnd.choice(junk)
                except (TypeError, IndexError, KeyError):
                    pass
            try:
                raw, _w = terraform.convert(doc)
                ir.load(raw)
            except (CollectError, ir.IRError):
                pass


def _spots(x):
    if isinstance(x, dict):
        for k, v in x.items():
            yield x, k
            yield from _spots(v)
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield x, i
            yield from _spots(v)


def model(**kw):
    base = {"networks": [{"id": "n", "cidrs": ["10.0.0.0/16"]}],
            "subnets": [{"id": "s", "network": "n", "cidrs": ["10.0.1.0/24"], "route_table": "rt",
                         "egress": kw.get("egress", "public_ip"), "out": kw.get("sub_out", [])},
                        {"id": "fws", "network": "n", "cidrs": ["10.0.9.0/24"], "route_table": "rt-fw", "egress": "public_ip"}],
            "route_tables": [{"id": "rt", "routes": kw.get("routes", [{"id": "def", "prefix": "0.0.0.0/0", "next": "internet"}])},
                             {"id": "rt-fw", "routes": [{"id": "out", "prefix": "0.0.0.0/0", "next": "internet"}]}],
            "endpoints": [{"id": "e", "subnet": "s", "ips": ["10.0.1.5"], "in": ["in"], "out": kw.get("out", ["open-out"])}],
            "filters": [{"id": "in", "rules": kw.get("in_rules", [])},
                        {"id": "open-out", "rules": [{"id": "all", "action": "allow"}]}] + kw.get("filters", []),
            "public_ips": kw.get("public", []), "devices": kw.get("devices", [])}
    return ir.load(base)


class Egress(unittest.TestCase):
    def word(self, **kw):
        return egress.analyse(model(**kw))[0]

    def test_outbound_modes(self):
        self.assertEqual(self.word().word, "none")  # AWS-like: internet route but no public address
        self.assertEqual(self.word(egress="nat").how, ["the subnet's NAT gateway"])
        self.assertEqual(self.word(egress="default").word, "anywhere")
        self.assertEqual(self.word(egress="unknown").word, "unknown")
        pub = self.word(public=[{"ip": "52.0.0.9", "attached": "endpoint:e", "private_ip": "10.0.1.5"}])
        self.assertEqual((pub.word, pub.how), ("anywhere", ["its own public address 52.0.0.9"]))
        self.assertEqual(self.word(routes=[{"id": "n", "prefix": "0.0.0.0/0", "next": "nat"}]).word, "anywhere")
        self.assertEqual(self.word(routes=[{"id": "v", "prefix": "0.0.0.0/0", "next": "gateway"}]).word, "unknown")

    def test_outbound_filter_limits_destinations_and_ports(self):
        x = self.word(egress="nat", out=["lim"], filters=[{"id": "lim", "rules": [
            {"id": "api", "action": "allow", "proto": "tcp", "dst": ["198.51.100.0/24"], "dport": [[443, 443]]}]}])
        self.assertEqual((x.word, x.text), ("limited", "only 198.51.100.0/24, on 443"))

    def test_stateless_answer_must_get_back_in(self):
        flt = [{"id": "acl-out", "mode": "first_match", "stateful": False, "reply": "acl-in",
                "rules": [{"id": "1", "action": "allow", "proto": "tcp", "dport": [[443, 443]]}]},
               {"id": "acl-in", "mode": "first_match", "stateful": False, "reply": "acl-out",
                "rules": [{"id": "1", "action": "allow", "proto": "tcp", "dport": [[1024, 49151]]}]}]
        x = self.word(egress="nat", sub_out=["acl-out"], filters=flt)
        self.assertEqual(x.word, "none")  # answers come back to port 50000, which the inbound ACL refuses
        flt[1]["rules"][0]["dport"] = [[1024, 65535]]
        self.assertEqual(self.word(egress="nat", sub_out=["acl-out"], filters=flt).word, "anywhere")

    def test_firewall_hop_and_named_websites(self):
        dev = [{"id": "fw", "kind": "firewall", "subnet": "fws", "ips": ["10.0.9.4"], "policy": "pol",
                "names": [{"rule": "web/oai", "action": "allow", "src": "*", "ports": [443], "names": ["*.openai.azure.com"]}]}]
        pol = [{"id": "pol", "rules": [{"id": "dns", "action": "allow", "proto": "udp", "dport": [[53, 53]]}]}]
        pubs = [{"ip": "52.0.0.4", "attached": "device:fw"}]
        x = self.word(egress="nat", devices=dev, filters=pol, public=pubs, routes=[
            {"id": "via-fw", "prefix": "0.0.0.0/0", "next": "device:fw"}])
        self.assertEqual(x.word, "limited")  # DNS by address rule
        self.assertIn("53", x.text)
        self.assertEqual(x.named[0]["names"], ["*.openai.azure.com"])
        pol[0]["rules"] = []
        y = self.word(egress="nat", devices=dev, filters=pol, public=pubs, routes=[{"id": "via-fw", "prefix": "0.0.0.0/0", "next": "device:fw"}])
        self.assertEqual(y.word, "named")

    def test_demo(self):
        topo, regions, _w, _k = analyse(load.demo_paths())
        out = {x.name: x for x in egress.analyse(topo)}
        self.assertEqual((out["support-bot"].word, out["support-bot"].how), ("anywhere", ["a NAT gateway"]))
        self.assertEqual(out["nic-sql"].word, "none")
        self.assertEqual((out["gpu"].word, out["gpu"].how), ("anywhere", ["the subnet's NAT gateway"]))
        managed = {m["name"]: m["public"] for m in topo.managed}
        self.assertEqual((managed["fraud-model-nb"], managed["studio-research"]), ("open", "private"))
        self.assertEqual((managed["churn-predictor"], managed["claims-llm-private"]), ("open", "private"))
        self.assertIn("prompt injection", egress.sentence(out["support-bot"]))


class Fixes(unittest.TestCase):
    def check(self, topo, regions):
        fx, note = fixes.compute(topo, regions)
        self.assertIsNone(note)
        for key, f in fx.items():
            if f.kind == "several":
                continue
            holder = topo.filters[f.owner] if f.kind == "filter" else topo.devices[f.owner]
            rule = next(r for r in holder.rules if r.id == f.rule)
            self.assertFalse(getattr(rule, "builtin", False))
            saved = holder.rules
            holder.rules = [r for r in saved if r is not rule]
            try:
                after = {(r.entry, r.end) for r in engine.analyse(topo) if r.status == "reach"}
            finally:
                holder.rules = saved
            self.assertNotIn(key, after, f"suggested fix {f.rule} does not close {key}")
        return fx

    def test_demo_every_finding_gets_a_proven_fix(self):
        topo, regions, _w, _k = analyse(load.demo_paths())
        fx = self.check(topo, regions)
        reach = {(r.entry, r.end) for r in regions if r.status == "reach"}
        self.assertEqual(set(fx), reach)
        jup = next(f for (e, end), f in fx.items() if end == "vm:p1/europe-west1-b/jupyter/nic0")
        self.assertEqual(jup.kind, "several")  # SSH and 8888 come in through two different rules
        self.assertIn("allow-jupyter", jup.what)
        self.assertIn("default-allow-ssh", jup.what)
        sql = next(f for (e, end), f in fx.items() if end == "nic:spoke/nic-sql")
        self.assertIn("forwarding rule", sql.what)  # AllowVnetInBound is Azure's own and cannot be removed

    def test_random_networks(self):
        for seed in range(150):
            raw = fuzz.generate(seed)
            topo = ir.load(raw)
            self.check(topo, engine.analyse(topo))


class Sources(unittest.TestCase):
    def finding(self, rules):
        t = model(in_rules=rules, public=[{"ip": "52.0.0.9", "attached": "endpoint:e", "private_ip": "10.0.1.5"}])
        return [f for f in findings.build(t, engine.analyse(t)) if f.status != "blocked"][0]

    def test_ports_open_to_anyone_named_apart(self):
        f = self.finding([{"id": "web", "action": "allow", "proto": "tcp", "dport": [[443, 443]]},
                          {"id": "ssh", "action": "allow", "proto": "tcp", "src": ["203.0.113.0/24"], "dport": [[22, 22]]}])
        self.assertEqual((f.status, f.sources), ("reachable", "anyone on the internet (443); 203.0.113.0/24 (22)"))

    def test_halves_of_the_internet_are_not_anyone(self):
        f = self.finding([{"id": "a", "action": "allow", "proto": "tcp", "src": ["0.0.0.0/1"], "dport": [[22, 22]]},
                          {"id": "b", "action": "allow", "proto": "tcp", "src": ["128.0.0.0/1"], "dport": [[443, 443]]}])
        self.assertEqual(f.status, "restricted")


class Diff(unittest.TestCase):
    def test_terraform_plan_to_state(self):
        import tempfile
        from reachsight import diff
        from reachsight.__main__ import main
        here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "terraform")
        with tempfile.TemporaryDirectory() as tmp:
            old = os.path.join(tmp, "old.json")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["scan", os.path.join(here, "plan.json"), "--out", old]), 0)
            d = diff.compare(diff.snapshot([old]), diff.snapshot([os.path.join(here, "state.json")]))
            self.assertEqual(d["counts"], {"new_reachable": 2, "closed": 2, "changed": 0, "egress_worse": 2,
                                           "managed_worse": 1})
            self.assertTrue(diff.worse(d))
            self.assertIn("vm-vllm", diff.text(d))
            self.assertIn("NEW SERVER, CAN REACH ANYWHERE", diff.text(d))
            self.assertIn("&lt;x&gt;", diff.html(dict(d, new_reachable=[dict(d["new_reachable"][0], path="<x>")])))
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["diff", old, old, "--fail-on", "new"]), 0)
                self.assertEqual(main(["diff", old, os.path.join(here, "state.json"), "--fail-on", "new"]), 1)
                self.assertEqual(main(["diff", old, os.path.join(tmp, "missing")]), 2)

    def test_changed_ports(self):
        from reachsight import diff
        f = {"status": "reachable", "entry": "1.1.1.1", "target": "t", "asset_name": "web", "ports": "443",
             "sources": "anyone on the internet"}
        d = diff.compare({"findings": [f]}, {"findings": [dict(f, ports="22, 443")]})
        self.assertEqual(d["changed"][0]["what"], ["ports: 443 -> 22, 443"])
        self.assertFalse(diff.worse(diff.compare({"findings": [f]}, {"findings": []})))
        self.assertTrue(diff.worse(diff.compare({"findings": [dict(f, status="restricted")]}, {"findings": [f]})))


class Live(unittest.TestCase):
    def test_exports_then_scans(self):
        import shutil
        from unittest import mock
        from reachsight import __main__ as cli
        from reachsight.export import gcp
        seen = {}
        src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "gcp")

        def fake(argv):
            seen["argv"] = list(argv)
            for name in os.listdir(src):
                shutil.copy(os.path.join(src, name), argv[-1])
            return 0
        out = io.StringIO()
        with mock.patch.object(gcp, "main", fake), contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["live", "gcp", "--project", "p1"]), 0)
        self.assertEqual(seen["argv"][:3], ["--project", "p1", "--out"])
        self.assertIn("servers truly reachable", out.getvalue())
        self.assertFalse(os.path.exists(seen["argv"][-1]), "the temporary export folder must be removed")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["live", "gcp", "--out", "x"]), 2)


if __name__ == "__main__":
    unittest.main()
