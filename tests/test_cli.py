"""Command line, HTML report, prove and ask modes, and the app window."""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from reachsight import ask, html, load, prove  # noqa: E402
from reachsight.__main__ import analyse, main  # noqa: E402
import test_gcp  # noqa: E402

FIX = os.path.join(HERE, "fixtures")


def quiet(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class ExportProblems(unittest.TestCase):
    """Read errors the exporter recorded must reach the report, and an export with nothing read is refused."""

    def test_partial_read_is_a_warning(self):
        import shutil
        with tempfile.TemporaryDirectory() as d:
            ex = os.path.join(d, "azure")
            shutil.copytree(load.demo_paths()[1], ex)
            with open(os.path.join(ex, "export-info.json"), "w", encoding="utf-8") as fh:
                json.dump({"cloud": "azure", "problems": ["sub1 Microsoft.Network/azureFirewalls: AuthorizationFailed"]}, fh)
            _, warnings, _ = load.load([ex])
            self.assertTrue(any("could not read sub1 Microsoft.Network/azureFirewalls" in w for w in warnings))
            code, _, _ = quiet(["scan", ex, "--out", os.path.join(d, "r.html")])
            self.assertEqual(code, 0)
            with open(os.path.join(d, "r.html"), encoding="utf-8") as fh:
                self.assertIn("could not read", fh.read())

    def test_nothing_read_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "export-info.json"), "w", encoding="utf-8") as fh:
                json.dump({"cloud": "azure", "problems": ["s Microsoft.Network/virtualNetworks: Certificate verification failed"]}, fh)
            code, _, err = quiet(["scan", d, "--out", os.path.join(d, "r.html")])
            self.assertEqual(code, 2)
            self.assertIn("nothing could be read", err)
            self.assertFalse(os.path.exists(os.path.join(d, "r.html")))


class AzureSubscriptionChoice(unittest.TestCase):
    """--subscription takes an id or a name; no match lists the names and reads nothing."""
    SUBS = [{"id": "1111", "name": "Prod-Payments", "state": "Enabled"},
            {"id": "2222", "name": "Dev Sandbox", "state": "Enabled"}]

    def fake_az(self, *args):
        if args[:2] == ("account", "list"):
            return self.SUBS
        if args[0] == "rest":
            self.read.append(args[4])
            return {"value": []}
        raise RuntimeError("not used")

    def run_export(self, *subs):
        from reachsight.export import azure as ex
        self.read = []
        with tempfile.TemporaryDirectory() as d, mock.patch.object(ex, "az", self.fake_az):
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = ex.main(["--out", d] + [x for s in subs for x in ("--subscription", s)])
        return code, err.getvalue()

    def test_by_name_any_case(self):
        code, _ = self.run_export("dev sandbox")
        self.assertFalse(code)
        self.assertTrue(self.read and all("/subscriptions/2222/" in u for u in self.read))

    def test_by_id(self):
        self.run_export("1111")
        self.assertTrue(self.read and all("/subscriptions/1111/" in u for u in self.read))

    def test_no_match_lists_names(self):
        code, err = self.run_export("nope")
        self.assertEqual(code, 2)
        self.assertIn("Dev Sandbox", err)
        self.assertEqual(self.read, [])


class Detect(unittest.TestCase):
    def test_folders_and_files(self):
        self.assertEqual(load.detect(os.path.join(FIX, "aws")), "aws")
        self.assertEqual(load.detect(os.path.join(FIX, "gcp")), "gcp")
        self.assertEqual(load.detect(os.path.join(FIX, "azure")), "azure")
        self.assertEqual(load.detect(os.path.join(FIX, "gcp", "gcp.json")), "gcp")
        with tempfile.TemporaryDirectory() as d:
            m = os.path.join(d, "model.json")
            quiet(["scan", os.path.join(FIX, "aws"), "--save-model", m, "--out", os.devnull])
            self.assertEqual(load.detect(m), "model")
            self.assertEqual(quiet(["scan", m])[0], 0)
            self.assertEqual(quiet(["scan", d + "/empty-missing"])[0], 2)

    def test_demo_covers_three_clouds(self):
        code, out, _ = quiet(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("11 public addresses checked -> 8 servers truly reachable", out)
        self.assertIn("would raise 8 'open to the internet' warnings", out)
        self.assertIn("fix: Change rule AllowOllama in nsg-ollama (it lets anyone in on 11434)", out)
        self.assertIn("support-bot can reach any website", out)
        for word in ("54.3.3.3", "52.5.5.5", "34.2.2.2", "[OPEN] aoai-chat-prod"):
            self.assertIn(word, out)

    def test_fail_on(self):
        self.assertEqual(quiet(["demo", "--fail-on", "reachable"])[0], 1)
        self.assertEqual(quiet(["demo", "--fail-on", "ai"])[0], 1)
        self.assertEqual(quiet(["demo", "--fail-on", "never"])[0], 0)

    def test_format_from_extension(self):
        with tempfile.TemporaryDirectory() as d:
            for ext, probe in (("html", "<!doctype html>"), ("json", '"format": "reachsight-report/1"'),
                               ("csv", "status,public_address"), ("sarif", '"version": "2.1.0"')):
                p = os.path.join(d, "r." + ext)
                self.assertEqual(quiet(["demo", "--out", p])[0], 0)
                with open(p, encoding="utf-8") as fh:
                    self.assertIn(probe, fh.read())

    def test_word_excel_pdf(self):
        import zipfile
        from xml.dom import minidom
        with tempfile.TemporaryDirectory() as d:
            for ext in ("docx", "xlsx", "pdf"):
                p = os.path.join(d, "r." + ext)
                self.assertEqual(quiet(["demo", "--out", p])[0], 0)
                if ext == "pdf":
                    with open(p, "rb") as fh:
                        b = fh.read()
                    self.assertTrue(b.startswith(b"%PDF-1.4") and b.rstrip().endswith(b"%%EOF"))
                    self.assertIn(b"THE INTERNET", b)
                    continue
                with zipfile.ZipFile(p) as z:
                    text = ""
                    for n in z.namelist():
                        if n.endswith(".xml") or n.endswith(".rels"):
                            minidom.parseString(z.read(n))  # every part is well-formed XML
                            text += z.read(n).decode("utf-8")
                self.assertIn("34.2.2.2", text)
                self.assertIn("THE INTERNET" if ext == "docx" else "aoai-chat-prod", text)
        self.assertEqual(quiet(["demo", "--format", "pdf"])[0], 2)  # binary needs --out


class Html(unittest.TestCase):
    def test_every_value_escaped(self):
        data = test_gcp.project()
        data["projects"]["p1"]["forwarding_rules"][0]["name"] = "<script>alert(1)</script>"
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "x"))
            with open(os.path.join(d, "x", "gcp.json"), "w", encoding="utf-8") as fh:
                json.dump(data, fh)
            topo, regions, warnings, _ = analyse([os.path.join(d, "x")])
        page = html.render(topo, regions, warnings)
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertIn("default-src 'none'", page)  # the page itself cannot load or run anything


class Prove(unittest.TestCase):
    def setUp(self):
        self.topo, self.regions, _, _ = analyse(load.demo_paths())

    def test_needs_consent(self):
        with self.assertRaises(PermissionError):
            prove.run(self.topo, self.regions, owned=False, out=lambda s: None)
        self.assertEqual(quiet(["prove", os.path.join(FIX, "aws")])[0], 2)

    def test_only_exported_addresses_and_rate_limited(self):
        calls, sleeps = [], []
        res = prove.run(self.topo, self.regions, True, out=lambda s: None,
                        connect=lambda ip, port: calls.append((ip, port)) or "refused", sleep=sleeps.append)
        public = {str(p) for p in ("34.1.1.1", "34.2.2.2", "34.3.3.3", "52.1.1.1", "52.5.5.5", "54.1.1.1", "54.2.2.2", "54.3.3.3")}
        self.assertTrue(calls and {ip for ip, _ in calls} <= public)
        self.assertIn(("52.5.5.5", 11434), calls)
        self.assertEqual(len(sleeps), len(calls) - 1)
        self.assertTrue(all(s >= 1 / prove.RATE for s in sleeps))
        self.assertLessEqual(len(res), prove.LIMIT)

    def test_refuses_demo(self):
        with mock.patch.object(prove, "run") as run:
            code, _, err = quiet(["prove", load.demo_paths()[0], "--i-own-these"])
        self.assertEqual(code, 2)
        self.assertIn("own export", err)
        run.assert_not_called()

    def test_port_text(self):
        self.assertEqual(prove.ports_from_text("22, 8888"), [22, 8888])
        self.assertEqual(prove.ports_from_text("1000-1100"), list(range(1000, 1010)))
        self.assertIn(11434, prove.ports_from_text("all ports"))


class Ask(unittest.TestCase):
    def test_local_only(self):
        topo, regions, w, _ = analyse(load.demo_paths())
        with self.assertRaises(ValueError):
            ask.ask("q", topo, regions, w, host="http://203.0.113.5:11434")
        with self.assertRaises(ValueError):
            ask.ask("q", topo, regions, w, host="https://api.example.com")

    def test_clear_message_without_ollama(self):
        topo, regions, w, _ = analyse(load.demo_paths())
        with self.assertRaises(RuntimeError) as cm:
            ask.ask("q", topo, regions, w, host="http://127.0.0.1:9")  # nothing listens on port 9
        self.assertIn("Ollama", str(cm.exception))


class Window(unittest.TestCase):
    def test_app_loads_demo(self):
        try:
            import tkinter as tk
            root = tk.Tk()
        except Exception as e:  # no display (CI on Linux without one), or Tk missing
            self.skipTest(f"no display: {e}")
        from reachsight import gui
        root.withdraw()
        app = gui.App(root)
        from reachsight.__main__ import analyse as an
        app.done(load.demo_paths(), "demo", an(load.demo_paths()), None)
        self.assertEqual(len(app.tree.get_children()), 8)
        self.assertEqual([v.get() for v in app.tile_vars], ["11", "8", "5", "3", "2", "0"])
        app.show()
        self.assertIn("The whole path, gate by gate", app.detail.get("1.0", "end"))
        self.assertIn("step by step", app.detail.get("1.0", "end"))
        boxes = gui.chain(app.rows[app.tree.selection()[0]].path)
        self.assertEqual((boxes[0][1], boxes[-2][3], boxes[-1][0]), ("THE INTERNET", "srv", "the reply"))
        root.destroy()


class AzureRealEstate(unittest.TestCase):
    """Found on a real hub-and-spoke estate: mixed-case ids, a hub in another subscription, '&' in paged links."""

    def demo(self, change):
        src = os.path.join(os.path.dirname(HERE), "reachsight", "demo", "azure")
        tmp = tempfile.mkdtemp()
        for f in os.listdir(src):
            with open(os.path.join(src, f), encoding="utf-8") as fh:
                data = json.load(fh)
            if f == "resources.json":
                change(data["value"])
            with open(os.path.join(tmp, f), "w", encoding="utf-8") as fh:
                json.dump(data, fh)
        return tmp

    def scan(self, folder):
        out = os.path.join(folder, "r.json")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = main(["scan", folder, "--out", out])
        self.assertEqual(code, 0)
        with open(out, encoding="utf-8") as fh:
            return fh.read()

    def test_resource_group_in_other_case(self):
        # Azure lists the hub as .../resourceGroups/HUB/... while the spoke's peering points at .../hub/...
        def upper(rs):
            for r in rs:
                if r["id"].endswith("/virtualNetworks/vnet-hub"):
                    r["id"] = r["id"].replace("/resourceGroups/hub/", "/resourceGroups/HUB/")
        _, raw, _ = load.load_one(self.demo(upper), "azure")
        self.assertEqual(len(raw["links"]), 1)
        self.assertEqual({raw["links"][0]["a"], raw["links"][0]["b"]}, {"HUB/vnet-hub", "spoke/vnet-spoke"})
        same = lambda s: s.replace("HUB/", "hub/")  # noqa: E731
        a, b = self.scan(self.demo(lambda rs: None)), same(self.scan(self.demo(upper)))
        strip = lambda s: {k: v for k, v in json.loads(s).items() if k not in ("generated", "source", "inputs")}  # noqa: E731
        self.assertEqual(strip(a), strip(b))

    def test_hub_in_another_subscription(self):
        # only the spoke subscription was read: its peering goes to a hub that is not in the export
        def no_hub(rs):
            rs[:] = [r for r in rs if not r["id"].endswith("/virtualNetworks/vnet-hub")]
        _, raw, warnings = load.load_one(self.demo(no_hub), "azure")
        self.assertEqual(raw["links"], [])
        self.assertTrue(any("connect to hub/vnet-hub" in w and "was not read" in w for w in warnings), warnings)
        self.scan(self.demo(no_hub))

    def test_spoke_using_hub_gateway_is_not_called_open(self):
        # the spoke sends internet traffic wherever the hub's gateway says (often the hub firewall); that is unknown,
        # never 'straight out through default outbound access'
        def no_hub_no_udr(rs, gateway):
            rs[:] = [r for r in rs if not r["id"].endswith("/virtualNetworks/vnet-hub")]
            for r in rs:
                for s in (r.get("properties") or {}).get("subnets") or []:
                    s.get("properties", {}).pop("routeTable", None)      # like the dev subnets: no firewall route
                for p in (r.get("properties") or {}).get("virtualNetworkPeerings") or []:
                    p["properties"]["useRemoteGateways"] = gateway
        control = json.loads(self.scan(self.demo(lambda rs: no_hub_no_udr(rs, False))))
        self.assertTrue(any("default outbound" in json.dumps(e) for e in control.get("egress", [])
                            if "spoke" in json.dumps(e)))                 # without the gateway: really straight out
        via_hub = lambda rs: no_hub_no_udr(rs, True)  # noqa: E731
        folder = self.demo(via_hub)
        _, raw, warnings = load.load_one(folder, "azure")
        spoke = [t for t in raw["route_tables"] if "vnet-spoke" in t["id"]]
        self.assertTrue(spoke)
        for t in spoke:
            default = [r for r in t["routes"] if r["prefix"] == "0.0.0.0/0" and r["id"].startswith("system:")]
            self.assertEqual([r["next"] for r in default], ["gateway"])
        self.assertTrue(any("use a VPN/ExpressRoute gateway" in w for w in warnings), warnings)
        report = json.loads(self.scan(folder))
        spoke_out = [e for e in report.get("egress", []) if "spoke" in json.dumps(e)]
        self.assertTrue(spoke_out)
        self.assertFalse(any("default outbound" in json.dumps(e) for e in spoke_out), spoke_out)

    def test_ampersand_in_paged_link_never_reaches_cmd(self):
        from reachsight.export import azure as ex
        url = "https://management.azure.com/x?api-version=1&$skiptoken=abc"
        wbin = os.path.join("C:\\", "CLI2", "wbin", "az.cmd")
        with mock.patch.object(ex.os, "name", "nt"), mock.patch.object(ex.shutil, "which", return_value=wbin):
            with mock.patch.object(ex.os.path, "isfile", return_value=True):
                cmd, env = ex.az_command(["rest", "--url", url])
            self.assertEqual(cmd[1:4], ["-IBm", "azure.cli", "rest"])     # the CLI's python, no cmd.exe
            self.assertIn(url, cmd)
            self.assertEqual(env["AZ_INSTALLER"], "MSI")
            with mock.patch.object(ex.os.path, "isfile", return_value=False):
                cmd, _ = ex.az_command(["rest", "--url", url])
            self.assertIn(f'"{url}"', cmd)                              # quoted, so cmd.exe reads '&' as text

    def test_fast_box_maths_matches_the_plain_way(self):
        # the index that made a 10,000-range service tag take seconds instead of hours must not change any answer
        import random
        from reachsight.boxes import Boxes, _inter, _minus
        rnd = random.Random(7)

        def box():
            out = []
            for _ in range(4):
                lo = rnd.randrange(0, 12)
                out += (lo, lo + rnd.choice([0, 1, 2, 3, 7]))
            return tuple(out)

        def points(bs):
            return {(p, s, sp, dp) for b in bs.items for p in range(b[0], b[1] + 1) for s in range(b[2], b[3] + 1)
                    for sp in range(b[4], b[5] + 1) for dp in range(b[6], b[7] + 1)}

        for _ in range(1500):
            a = Boxes([box() for _ in range(rnd.randrange(0, 4))]) - Boxes()
            b = [box() for _ in range(rnd.randrange(0, 6))]
            if b and rnd.random() < 0.6:   # like a service tag: many sources under one rule's protocol and ports
                b = [b[0][:2] + x[2:4] + b[0][4:] for x in b]
            b = Boxes(b)
            plain_and = Boxes([c for x in a.items for y in b.items if (c := _inter(x, y))])
            cur = list(a.items)
            for y in b.items:
                cur = [p for x in cur for p in _minus(x, y)]
            self.assertEqual(points(a & b), points(plain_and))
            self.assertEqual(points(a - b), points(Boxes(cur)))

    def test_hub_subscription_is_read_too(self):
        # only the spoke subscription is chosen; its network peers with a hub in another subscription this login can see
        from reachsight.export import azure as ex
        spoke_sub, hub_sub, other_sub = "1111", "2222", "3333"
        hub = f"/subscriptions/{hub_sub}/resourceGroups/HUB/providers/Microsoft.Network/virtualNetworks/vnet-hub"
        calls = []

        def fake(*args):
            if args[:2] == ("account", "list"):
                return [{"id": s, "name": n, "state": "Enabled"} for s, n in
                        ((spoke_sub, "Dev"), (hub_sub, "Connectivity"), (other_sub, "Prod"))]
            if args[:2] == ("network", "list-service-tags"):
                return {"values": []}
            url = args[args.index("--url") + 1]
            calls.append(url)
            if url.startswith(f"https://management.azure.com/subscriptions/{spoke_sub}/providers/Microsoft.Network/virtualNetworks?"):
                return {"value": [{"id": f"/subscriptions/{spoke_sub}/resourceGroups/s/providers/Microsoft.Network/"
                                         "virtualNetworks/vnet-spoke", "location": "eastus2",
                                   "properties": {"virtualNetworkPeerings": [
                                       {"properties": {"remoteVirtualNetwork": {"id": hub}}}]}}]}
            return {"value": []}

        out = tempfile.mkdtemp()
        with mock.patch.object(ex, "az", side_effect=fake), redirect_stdout(io.StringIO()) as said:
            ex.main(["--out", out, "--subscription", "Dev"])
        read = {u.split("/")[4] for u in calls}
        self.assertEqual(read, {spoke_sub, hub_sub})                         # the hub, not the unrelated prod one
        hub_types = {u.split("/providers/")[1].split("?")[0] for u in calls if u.split("/")[4] == hub_sub}
        self.assertTrue(hub_types and all(t.startswith("Microsoft.Network/") for t in hub_types))
        self.assertIn("also reading the networks of Connectivity", said.getvalue())
        calls.clear()
        with mock.patch.object(ex, "az", side_effect=fake), redirect_stdout(io.StringIO()):
            ex.main(["--out", tempfile.mkdtemp(), "--subscription", "Dev", "--no-follow"])
        self.assertEqual({u.split("/")[4] for u in calls}, {spoke_sub})

    def test_time_is_shown(self):
        from reachsight.export import azure as ex
        self.assertEqual((ex.took(4.4), ex.took(75)), ("4s", "1m 15s"))


class PaasServices(AzureRealEstate):
    """Storage, apps, databases, Key Vault, messaging and registries: each one's own network setting decides."""

    def test_each_service_gets_the_right_answer(self):
        sub = "/subscriptions/s1/resourceGroups/rg/providers/"

        def res(t, name, props=None, net=None, kind=None):
            r = {"id": f"{sub}{t}/{name}", "name": name, "type": t, "location": "eastus", "properties": props or {}}
            if net is not None:
                r["_network"] = net
            if kind:
                r["kind"] = kind
            return r

        def add(rs):
            rs += [
                res("Microsoft.Storage/storageAccounts", "st-open", {"allowBlobPublicAccess": True}),
                res("Microsoft.Storage/storageAccounts", "st-listed", {"networkAcls": {"defaultAction": "Deny",
                    "ipRules": [{"value": "203.0.113.0/24"}]}}),
                res("Microsoft.Storage/storageAccounts", "st-wide", {"networkAcls": {"defaultAction": "Deny",
                    "ipRules": [{"value": "0.0.0.0/0"}]}}),
                res("Microsoft.KeyVault/vaults", "kv-private", {"publicNetworkAccess": "Disabled"}),
                res("Microsoft.KeyVault/vaults", "kv-closed", {"networkAcls": {"defaultAction": "Deny"}}),
                res("Microsoft.Web/sites", "app-listed", {}, [{"ipSecurityRestrictions": [
                    {"ipAddress": "198.51.100.7/32", "action": "Allow"}]}]),
                res("Microsoft.Web/sites", "func-open", {}, [{"ipSecurityRestrictions": []}], kind="functionapp,linux"),
                res("Microsoft.Web/sites", "app-unread", {}),
                res("Microsoft.Sql/servers", "sql-azure", {}, [{"startIpAddress": "0.0.0.0", "endIpAddress": "0.0.0.0"},
                    {"startIpAddress": "203.0.113.1", "endIpAddress": "203.0.113.9"}]),
                res("Microsoft.Sql/servers", "sql-all", {}, [{"startIpAddress": "0.0.0.0", "endIpAddress": "255.255.255.255"}]),
                res("Microsoft.DBforPostgreSQL/flexibleServers", "pg-vnet", {"network": {"delegatedSubnetResourceId": "x/subnets/db"}}, []),
                res("Microsoft.DocumentDB/databaseAccounts", "cosmos-open", {}),
                res("Microsoft.DocumentDB/databaseAccounts", "cosmos-listed", {"ipRules": [{"ipAddressOrRange": "198.51.100.0/24"}]}),
                res("Microsoft.ServiceBus/namespaces", "sb-unread", {}),
                res("Microsoft.EventHub/namespaces", "eh-closed", {}, [{"defaultAction": "Deny", "ipRules": []}]),
                res("Microsoft.ContainerRegistry/registries", "acr-open", {"loginServer": "acr.azurecr.io"}),
            ]
        got = {m["name"]: m for m in json.loads(self.scan(self.demo(add)))["cloud_services"]}
        want = {"st-open": ("open", "Storage account"), "st-listed": ("restricted", "Storage account"),
                "st-wide": ("open", "Storage account"), "kv-private": ("private", "Key Vault"),
                "kv-closed": ("private", "Key Vault"), "app-listed": ("restricted", "Web app"),
                "func-open": ("open", "Function App"), "app-unread": ("unknown", "Web app"),
                "sql-azure": ("restricted", "SQL server"), "sql-all": ("open", "SQL server"),
                "pg-vnet": ("private", "PostgreSQL"), "cosmos-open": ("open", "Cosmos DB"),
                "cosmos-listed": ("restricted", "Cosmos DB"), "sb-unread": ("unknown", "Service Bus"),
                "eh-closed": ("private", "Event Hubs"), "acr-open": ("open", "Container registry")}
        self.assertEqual({k: (v["public"], v["service"]) for k, v in got.items() if k in want}, want)
        self.assertIn("anonymous public read", "; ".join(got["st-open"]["reasons"]))
        self.assertIn("other customers", "; ".join(got["sql-azure"]["reasons"]))
        self.assertEqual(got["app-listed"]["from"], "198.51.100.7/32")
        self.assertIn("any Azure resource", got["sql-azure"]["from"])
        # they are not counted as AI, and the HTML report shows them in their own section
        out = os.path.join(self.demo(add), "r.html")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            main(["scan", os.path.dirname(out), "--out", out])
        with open(out, encoding="utf-8") as fh:
            html = fh.read()
        self.assertIn("Cloud services: storage, apps, databases, Key Vault", html)
        self.assertIn("8</b>of 21 cloud services", html)


class OutboundTimeLimit(unittest.TestCase):
    def test_ai_always_checked_others_marked_not_checked(self):
        from reachsight import egress
        folder = os.path.join(os.path.dirname(HERE), "reachsight", "demo", "azure")
        old = egress.LIMIT
        try:
            egress.LIMIT = 0
            out = os.path.join(tempfile.mkdtemp(), "r.json")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                main(["scan", folder, "--out", out])
            with open(out, encoding="utf-8") as fh:
                eg = json.load(fh)["egress"]
            self.assertTrue(any(x["ai"] for x in eg))
            self.assertTrue(all(x["word"] != "skipped" for x in eg if x["ai"]))
            self.assertTrue(all(x["word"] == "skipped" for x in eg if not x["ai"]))
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                main(["scan", folder, "--out", out, "--full-outbound"])
            with open(out, encoding="utf-8") as fh:
                self.assertFalse(any(x["word"] == "skipped" for x in json.load(fh)["egress"]))
        finally:
            egress.LIMIT = old

    def test_one_slow_server_cannot_hang_the_run(self):
        from reachsight import egress
        folder = os.path.join(os.path.dirname(HERE), "reachsight", "demo", "azure")
        old = egress.EACH
        try:
            egress.EACH = -1   # every server is "too slow": each is marked, nothing hangs, the report is written
            out = os.path.join(tempfile.mkdtemp(), "r.json")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(main(["scan", folder, "--out", out]), 0)
            with open(out, encoding="utf-8") as fh:
                eg = json.load(fh)["egress"]
            self.assertTrue(eg and all(x["word"] == "skipped" for x in eg))
            self.assertTrue(any(x["ai"] for x in eg))
        finally:
            egress.EACH = old


class SameNameAsDefaultRule(AzureRealEstate):
    def test_own_rule_named_like_azure_default(self):
        # a real NSG had its own rule called 'DenyAllInBound', the same name as Azure's default rule: the whole
        # report stopped with "rule id used twice"
        def clash(rs):
            for r in rs:
                if r["type"] == "Microsoft.Network/networkSecurityGroups":
                    r["properties"].setdefault("securityRules", []).append({"name": "DenyAllInBound", "properties": {
                        "priority": 4000, "direction": "Inbound", "access": "Deny", "protocol": "*",
                        "sourceAddressPrefix": "*", "destinationAddressPrefix": "*",
                        "sourcePortRange": "*", "destinationPortRange": "*"}})
        self.assertIn('"findings"', self.scan(self.demo(clash)))


if __name__ == "__main__":
    unittest.main()


class ZipExport(unittest.TestCase):
    """A zip downloaded from a cloud's browser shell opens like the folder; odd zips are refused, never unpacked loose."""

    def test_zip_same_as_folder_and_bad_zips_refused(self):
        import tempfile
        import zipfile
        from reachsight import load
        from reachsight.collect import CollectError
        d = tempfile.mkdtemp()
        src = os.path.join(os.path.dirname(load.__file__), "demo", "azure")
        good = os.path.join(d, "mydata.zip")
        with zipfile.ZipFile(good, "w") as z:
            for f in os.listdir(src):
                z.write(os.path.join(src, f), "mydata/" + f)
        a, _, _ = load.load([good])
        b, _, _ = load.load([src])
        self.assertEqual(len(a["endpoints"]), len(b["endpoints"]))
        self.assertEqual(sorted(x["id"] for x in a["filters"]), sorted(x["id"] for x in b["filters"]))
        two = os.path.join(d, "two.zip")
        with zipfile.ZipFile(two, "w") as z:
            z.writestr("a/x.json", "{}")
            z.writestr("b/y.json", "{}")
        evil = os.path.join(d, "evil.zip")
        with zipfile.ZipFile(evil, "w") as z:
            z.writestr("../../evil.json", "{}")
        self.assertRaises(CollectError, load.load, [two])
        out = load.unzip(evil)
        self.assertEqual(os.listdir(out), ["evil.json"])
        self.assertFalse(os.path.exists(os.path.join(d, "..", "evil.json")))
