"""Azure translator tests: a realistic hub-and-spoke estate written as ARM JSON, as the export saves it."""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from reachsight import engine, ir  # noqa: E402
from reachsight.collect import azure  # noqa: E402
from test_engine import ask  # noqa: E402

SUB = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/{rg}/providers/Microsoft.Network"


def rid(rg, kind, name, *child):
    return SUB.format(rg=rg) + f"/{kind}/{name}" + "".join(f"/{c}" for c in child)


def ref(x):
    return {"id": x}


def vnet(rg, name, prefix, subnets, peerings=()):
    vid = rid(rg, "virtualNetworks", name)
    return {"id": vid, "name": name, "type": "Microsoft.Network/virtualNetworks", "location": "westeurope",
            "properties": {"addressSpace": {"addressPrefixes": [prefix]},
                           "subnets": [{"id": f"{vid}/subnets/{n}", "name": n,
                                        "properties": dict({"addressPrefix": p}, **extra)} for n, p, extra in subnets],
                           "virtualNetworkPeerings": [
                               {"name": f"to-{remote.split('/')[-1]}",
                                "properties": {"remoteVirtualNetwork": ref(remote), "peeringState": "Connected",
                                               "allowVirtualNetworkAccess": True, "allowForwardedTraffic": fwd}}
                               for remote, fwd in peerings]}}


def nsg(rg, name, rules):
    return {"id": rid(rg, "networkSecurityGroups", name), "name": name,
            "type": "Microsoft.Network/networkSecurityGroups",
            "properties": {"securityRules": [
                {"name": n, "properties": {"priority": p, "direction": "Inbound", "access": a, "protocol": "Tcp",
                                           "sourceAddressPrefix": src, "sourcePortRange": "*",
                                           "destinationAddressPrefix": "*", "destinationPortRange": port}}
                for n, p, a, src, port in rules]}}


def nic(rg, name, subnet_id, ip, nsg_id=None, pip=None, vm=None):
    nid = rid(rg, "networkInterfaces", name)
    conf = {"id": f"{nid}/ipConfigurations/ipconfig1", "name": "ipconfig1",
            "properties": {"privateIPAddress": ip, "subnet": ref(subnet_id)}}
    if pip:
        conf["properties"]["publicIPAddress"] = ref(pip)
    p = {"ipConfigurations": [conf]}
    if nsg_id:
        p["networkSecurityGroup"] = ref(nsg_id)
    if vm:
        p["virtualMachine"] = ref(vm)
    return {"id": nid, "name": name, "type": "Microsoft.Network/networkInterfaces", "properties": p}


def pip(rg, name, addr, conf_id, sku="Standard"):
    return {"id": rid(rg, "publicIPAddresses", name), "name": name, "type": "Microsoft.Network/publicIPAddresses",
            "sku": {"name": sku}, "properties": {"ipAddress": addr, "ipConfiguration": ref(conf_id)}}


def estate(spoke_fwd=True, rule_src="10.20.1.0/24"):
    hub_id, spoke_id, ai_id = rid("hub", "virtualNetworks", "vnet-hub"), rid("spoke", "virtualNetworks", "vnet-spoke"), \
        rid("ai", "virtualNetworks", "vnet-ai")
    fw_id = rid("hub", "azureFirewalls", "fw-hub")
    pol_id = rid("hub", "firewallPolicies", "fwpol")
    nsg_sql = nsg("spoke", "nsg-sql", [("AllowAppTier", 100, "Allow", rule_src, "1433")])
    nsg_ai = nsg("ai", "nsg-ollama", [("AllowOllama", 100, "Allow", "Internet", "11434")])
    lb_id = rid("ai", "loadBalancers", "lb-ollama")
    res = [
        vnet("hub", "vnet-hub", "10.0.0.0/16", [("AzureFirewallSubnet", "10.0.1.0/26", {})], [(spoke_id, True)]),
        vnet("spoke", "vnet-spoke", "10.20.0.0/16",
             [("data", "10.20.2.0/24", {"networkSecurityGroup": ref(nsg_sql["id"]),
                                        "routeTable": ref(rid("spoke", "routeTables", "rt-spoke"))}),
              ("web", "10.20.3.0/24", {})], [(hub_id, spoke_fwd)]),
        vnet("ai", "vnet-ai", "10.30.0.0/16", [("gpu", "10.30.1.0/24", {"networkSecurityGroup": ref(nsg_ai["id"])})]),
        nsg_sql, nsg_ai,
        {"id": rid("spoke", "routeTables", "rt-spoke"), "name": "rt-spoke", "type": "Microsoft.Network/routeTables",
         "properties": {"routes": [{"name": "default-via-fw", "properties": {
             "addressPrefix": "0.0.0.0/0", "nextHopType": "VirtualAppliance", "nextHopIpAddress": "10.0.1.4"}}]}},
        {"id": fw_id, "name": "fw-hub", "type": "Microsoft.Network/azureFirewalls",
         "properties": {"firewallPolicy": ref(pol_id), "ipConfigurations": [
             {"id": f"{fw_id}/azureFirewallIpConfigurations/c1", "name": "c1",
              "properties": {"privateIPAddress": "10.0.1.4", "subnet": ref(f"{hub_id}/subnets/AzureFirewallSubnet"),
                             "publicIPAddress": ref(rid("hub", "publicIPAddresses", "pip-fw"))}}]}},
        {"id": pol_id, "name": "fwpol", "type": "Microsoft.Network/firewallPolicies", "properties": {}},
        {"id": f"{pol_id}/ruleCollectionGroups/DefaultDnatRuleCollectionGroup", "name": "DefaultDnatRuleCollectionGroup",
         "type": "Microsoft.Network/firewallPolicies/ruleCollectionGroups",
         "properties": {"priority": 100, "ruleCollections": [
             {"name": "dnat-sql", "priority": 100, "ruleCollectionType": "FirewallPolicyNatRuleCollection",
              "action": {"type": "DNAT"}, "rules": [
                  {"name": "sql", "ruleType": "NatRule", "ipProtocols": ["TCP"], "sourceAddresses": ["*"],
                   "destinationAddresses": ["52.1.1.1"], "destinationPorts": ["1433"],
                   "translatedAddress": "10.20.2.4", "translatedPort": "1433"}]}]}},
        pip("hub", "pip-fw", "52.1.1.1", f"{fw_id}/azureFirewallIpConfigurations/c1"),
        nic("spoke", "nic-sql", f"{spoke_id}/subnets/data", "10.20.2.4", vm=rid("spoke", "virtualMachines", "sql01")),
        nic("spoke", "nic-web", f"{spoke_id}/subnets/web", "10.20.3.4", pip=rid("spoke", "publicIPAddresses", "pip-web")),
        pip("spoke", "pip-web", "52.2.2.2", rid("spoke", "networkInterfaces", "nic-web", "ipConfigurations", "ipconfig1")),
        nic("ai", "nic-ollama", f"{ai_id}/subnets/gpu", "10.30.1.4"),
        {"id": lb_id, "name": "lb-ollama", "type": "Microsoft.Network/loadBalancers", "sku": {"name": "Standard"},
         "properties": {
             "frontendIPConfigurations": [{"id": f"{lb_id}/frontendIPConfigurations/fe", "name": "fe",
                                           "properties": {"publicIPAddress": ref(rid("ai", "publicIPAddresses", "pip-lb"))}}],
             "backendAddressPools": [{"id": f"{lb_id}/backendAddressPools/gpu", "name": "gpu", "properties": {
                 "backendIPConfigurations": [ref(rid("ai", "networkInterfaces", "nic-ollama", "ipConfigurations", "ipconfig1"))]}}],
             "loadBalancingRules": [{"name": "ollama", "properties": {
                 "protocol": "Tcp", "frontendPort": 11434, "backendPort": 11434,
                 "frontendIPConfiguration": ref(f"{lb_id}/frontendIPConfigurations/fe"),
                 "backendAddressPool": ref(f"{lb_id}/backendAddressPools/gpu")}}]}},
        pip("ai", "pip-lb", "52.5.5.5", f"{lb_id}/frontendIPConfigurations/fe"),
    ]
    return res


def model(**kw):
    out, warnings = azure.convert(estate(**kw))
    return out, warnings


class AzureEstate(unittest.TestCase):
    def test_loads_cleanly(self):
        out, warnings = model()
        ir.load(out)
        self.assertEqual(warnings, [])

    def test_hidden_dnat_door_to_sql(self):
        """Internet → hub firewall DNAT → peering → spoke SQL. The NSG only allows the app tier,
        but SNAT makes the traffic come from the firewall, and AllowVnetInBound lets it in."""
        out, _ = model(rule_src="10.20.1.0/24")
        self.assertEqual(ask(out, "52.1.1.1", dport=1433), [("reach", "reach")])
        self.assertEqual(ask(out, "52.1.1.1", dport=3389), [("blocked", "device:azfw:hub/fw-hub:no-rule")])

    def test_standard_public_ip_without_nsg_is_closed(self):
        out, _ = model()
        self.assertEqual(ask(out, "52.2.2.2", dport=22),
                         [("blocked", "filter:azure:standard-public-ip-closed:closed-by-default")])

    def test_ollama_behind_load_balancer(self):
        out, _ = model()
        self.assertEqual(ask(out, "52.5.5.5", dport=11434), [("reach", "reach")])
        self.assertEqual(ask(out, "52.5.5.5", dport=22), [("blocked", "device:lb:ai/lb-ollama:no-rule")])

    def test_folder_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "resources.json"), "w") as fh:
                json.dump({"value": estate()}, fh)
            out, _ = azure.convert_folder(d)
            self.assertTrue(engine.analyse(ir.load(out)))

    def test_unknown_service_tag_is_a_warning(self):
        res = estate()
        res[3]["properties"]["securityRules"][0]["properties"]["sourceAddressPrefix"] = "AzureCloud"
        _, warnings = azure.convert(res)
        self.assertTrue(any("AzureCloud" in w for w in warnings))


if __name__ == "__main__":
    unittest.main()
