"""Azure → ReachSight model. Reads ARM resource JSON (from reachsight export azure, Resource Graph, or a
saved list) and writes the cloud-neutral model of docs/SEMANTICS.md.

Every Azure-specific rule lives here, each with its source in docs/DESIGN.md section 8. Anything that
cannot be modelled exactly becomes a warning, never a guess.
"""
from . import guarded
import glob
import ipaddress
import json
import os

from .. import boxes as bx
from ..engine import INTERNET

INTERNET_CIDRS = bx.to_cidrs(INTERNET[4] + INTERNET[6])
# Default system routes with next hop None (learn.microsoft.com/azure/virtual-network/virtual-networks-udr-overview)
SYSTEM_NONE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]
UDR_PRIORITY, SYSTEM_PRIORITY = 0, 2
NSG_DEFAULTS = [
    ("AllowVnetInBound", 65000, "Inbound", "Allow", "VirtualNetwork", "VirtualNetwork", "*"),
    ("AllowAzureLoadBalancerInBound", 65001, "Inbound", "Allow", "AzureLoadBalancer", "*", "*"),
    ("DenyAllInBound", 65500, "Inbound", "Deny", "*", "*", "*"),
    ("AllowVnetOutBound", 65000, "Outbound", "Allow", "VirtualNetwork", "VirtualNetwork", "*"),
    ("AllowInternetOutBound", 65001, "Outbound", "Allow", "*", "Internet", "*"),
    ("DenyAllOutBound", 65500, "Outbound", "Deny", "*", "*", "*"),
]


def low(x):
    return str(x or "").lower()


def _few(names, n=3):
    return ", ".join(names[:n]) + (f" and {len(names) - n} more" if len(names) > n else "")


def short(arm_id):
    """'/subscriptions/../resourceGroups/rg/providers/../name' -> 'rg/name'."""
    parts = (arm_id or "").split("/")
    try:
        return f"{parts[4]}/{parts[8]}"
    except IndexError:
        return arm_id


def parent(arm_id, marker):
    i = low(arm_id).find("/" + marker.lower() + "/")
    return low(arm_id[:i]) if i >= 0 else None


def as_list(*vals):
    out = []
    for v in vals:
        if v is None or v == "":
            continue
        out += v if isinstance(v, list) else [v]
    return out


def read_folder(path):
    """Every *.json in the folder: a list of resources, {"value": [...]}, or {"data": [...]} (Resource Graph)."""
    res = []
    files = [path] if os.path.isfile(path) else sorted(glob.glob(os.path.join(path, "*.json")))
    tags = None
    for f in files:
        with open(f, encoding="utf-8-sig") as fh:
            data = json.load(fh)
        if os.path.basename(f) == "serviceTags.json" or (isinstance(data, dict) and "values" in data
                                                         and "changeNumber" in data):
            tags = data
            continue
        if isinstance(data, dict):
            data = data.get("value") or data.get("data") or []
        res += [r for r in data if isinstance(r, dict) and r.get("type") and r.get("id")]
    return res, tags


class Azure:
    def __init__(self, resources, service_tags=None):
        self.by_type = {}
        self.by_id = {}
        for r in resources:
            self.by_type.setdefault(low(r["type"]), []).append(r)
            self.by_id[low(r["id"])] = r
        self.tags = {}
        for v in (service_tags or {}).get("values", []):
            self.tags[low(v.get("name"))] = (v.get("properties") or {}).get("addressPrefixes") or []
        self.warnings = []
        self.ir = {"format": "reachsight-ir/1", "networks": [], "subnets": [], "endpoints": [], "devices": [],
                   "public_ips": [], "filters": [], "route_tables": [], "links": [], "routers": [], "assets": []}
        self.subnet_of = {}      # arm subnet id -> ir subnet id
        self.vnet_of_subnet = {}  # arm subnet id -> arm vnet id
        self.vnet_prefixes = {}  # arm vnet id -> prefixes
        self.peers = {}          # arm vnet id -> [arm vnet id]
        self.ip_owner = {}       # (arm vnet id, ip) -> ir ref
        self.filters_done = set()

    def warn(self, msg):
        if msg not in self.warnings:
            self.warnings.append(msg)

    def of(self, t):
        return self.by_type.get(t.lower(), [])

    # ---- addresses ---------------------------------------------------------------------------
    def resolve(self, items, vnet, where):
        """NSG / firewall address items -> CIDR list, or None if something could not be resolved."""
        out = []
        for it in items:
            if isinstance(it, dict):  # application security group reference
                out += self.asg_ips(it.get("id"))
                continue
            x = str(it).strip()
            if x.lower() in ("*", "any"):
                out.append("*")
            elif x.lower() == "internet":
                out += INTERNET_CIDRS
            elif x.lower() == "virtualnetwork":
                out += self.vnet_space(vnet)
            elif x.lower() == "azureloadbalancer":
                pass  # Azure's own health-probe address (168.63.129.16): the platform never lets internet traffic use it
            else:
                try:
                    net = ipaddress.ip_network(x, strict=False)
                    out.append(str(net))
                except ValueError:
                    tag = self.tags.get(x.lower())
                    if tag is None:
                        self.warn(f"{where}: service tag or name {x!r} not resolved (export serviceTags.json); "
                                  f"that rule is left out, so results through it are uncertain")
                        return None
                    out += tag
        return out

    def vnet_space(self, vnet):
        space = list(self.vnet_prefixes.get(vnet, []))
        for p in self.peers.get(vnet, []):
            space += self.vnet_prefixes.get(p, [])
        if vnet in self.gateway_vnets:
            self.warn(f"VirtualNetwork tag in {short(vnet)} also covers on-premises ranges learned by its gateway; "
                      "those are not visible and are left out")
        return space

    def asg_ips(self, asg_id):
        ips = []
        for nic in self.of("Microsoft.Network/networkInterfaces"):
            for c in (nic.get("properties") or {}).get("ipConfigurations", []):
                cp = c.get("properties") or {}
                if any(low(a.get("id")) == low(asg_id) for a in cp.get("applicationSecurityGroups") or []):
                    if cp.get("privateIPAddress"):
                        ips.append(cp["privateIPAddress"] + ("/128" if ":" in cp["privateIPAddress"] else "/32"))
        return ips

    @staticmethod
    def ports(single, many):
        out = []
        for p in as_list(single, many):
            p = str(p).strip()
            if p in ("*", "Any", ""):
                return "*"
            lo, _, hi = p.partition("-")
            out.append([int(lo), int(hi or lo)])
        return out or "*"

    @staticmethod
    def proto(p):
        p = low(p)
        return {"tcp": "tcp", "udp": "udp", "*": "*", "any": "*", "all": "*"}.get(p)

    # ---- NSGs -------------------------------------------------------------------------------
    def nsg_filter(self, nsg_id, direction, vnet):
        """One IR filter per (NSG, direction, VNet), since tags such as VirtualNetwork depend on the VNet."""
        nsg = self.by_id.get(low(nsg_id))
        if nsg is None:
            self.warn(f"NSG {short(nsg_id)} is referenced but not in the export; treated as deny-all")
        fid = f"{short(nsg_id)}#{direction[:3].lower()}@{short(vnet)}"
        if fid in self.filters_done:
            return fid
        self.filters_done.add(fid)
        props = (nsg or {}).get("properties") or {}
        rules = list(props.get("securityRules") or [])
        defaults = props.get("defaultSecurityRules") or [
            {"name": n, "properties": {"priority": p, "direction": d, "access": a, "sourceAddressPrefix": s,
                                       "destinationAddressPrefix": dst, "protocol": proto, "sourcePortRange": "*",
                                       "destinationPortRange": "*"}} for n, p, d, a, s, dst, proto in NSG_DEFAULTS]
        out, names = [], set()
        for k, r in enumerate(rules + list(defaults)):
            rp = r.get("properties") or {}
            rid = r.get("name")
            if rid in names:   # a rule of its own may carry a default rule's name (a real NSG had 'DenyAllInBound')
                rid = f"{rid} (Azure default)" if k >= len(rules) else f"{rid} #{k + 1}"
            names.add(rid)
            if low(rp.get("direction")) != direction.lower():
                continue
            proto = self.proto(rp.get("protocol"))
            if proto is None:  # Icmp, Esp, Ah never match TCP/UDP
                continue
            where = f"NSG {short(nsg_id)} rule {r.get('name')}"
            src = self.resolve(as_list(rp.get("sourceAddressPrefix"), rp.get("sourceAddressPrefixes"),
                                       rp.get("sourceApplicationSecurityGroups")), vnet, where)
            dst = self.resolve(as_list(rp.get("destinationAddressPrefix"), rp.get("destinationAddressPrefixes"),
                                       rp.get("destinationApplicationSecurityGroups")), vnet, where)
            if src is None or dst is None:
                continue
            if not src or not dst:
                continue  # an ASG with no members matches nothing
            out.append({"id": rid, "priority": int(rp.get("priority", 65500)),
                        "action": "allow" if low(rp.get("access")) == "allow" else "deny", "proto": proto,
                        "src": src, "dst": dst,
                        "sport": self.ports(rp.get("sourcePortRange"), rp.get("sourcePortRanges")),
                        "dport": self.ports(rp.get("destinationPortRange"), rp.get("destinationPortRanges")),
                        "builtin": k >= len(rules)})  # Azure's default rules cannot be removed
        self.ir["filters"].append({"id": fid, "name": (nsg or {}).get("name", short(nsg_id)), "mode": "first_match",
                                   "default": "deny", "rules": out})
        return fid

    def standard_closed(self):
        fid = "azure:standard-public-ip-closed"
        if fid not in self.filters_done:
            self.filters_done.add(fid)
            self.ir["filters"].append({
                "id": fid, "name": "Standard public IP / LB: closed without an NSG", "mode": "first_match",
                "default": "allow",
                "rules": [{"id": "closed-by-default", "priority": 1, "action": "deny", "src": INTERNET_CIDRS}]})
        return fid

    # ---- build ------------------------------------------------------------------------------
    def build(self):
        self.gateway_vnets = set()
        for gw in self.of("Microsoft.Network/virtualNetworkGateways"):
            for c in (gw.get("properties") or {}).get("ipConfigurations", []):
                sub = ((c.get("properties") or {}).get("subnet") or {}).get("id")
                if sub:
                    self.gateway_vnets.add(parent(sub, "subnets"))
        self.networks()
        self.next_hop_devices = {}
        self.firewalls()
        self.collect_next_hops()
        self.nics()
        self.load_balancers()
        self.app_gateways()
        self.public_ips()
        self.route_tables()
        self.vms()
        self.managed_ai()
        self.paas()
        return self.ir

    def networks(self):
        vnets = self.of("Microsoft.Network/virtualNetworks")
        # Azure spells one resource group in different cases in different places (DEV-RG in an id, dev-rg in a
        # peering's remote id). Lookups use the lower-cased id; the model uses the network's own id, as listed.
        self.vnet_name = {low(v["id"]): short(v["id"]) for v in vnets}
        outside = {}             # peered network that was not read -> the read networks that peer with it
        for v in vnets:
            p = v.get("properties") or {}
            self.vnet_prefixes[low(v["id"])] = [x for x in (p.get("addressSpace") or {}).get("addressPrefixes") or []
                                                if isinstance(x, str)]
        for v in vnets:
            vid = low(v["id"])
            p = v.get("properties") or {}
            self.ir["networks"].append({"id": short(v["id"]), "name": v.get("name"), "cidrs": self.vnet_prefixes[vid]})
            for s in p.get("subnets") or []:
                sp = s.get("properties") or {}
                sid = f"{short(v['id'])}/{s.get('name')}"
                self.subnet_of[low(s["id"])] = sid
                self.vnet_of_subnet[low(s["id"])] = vid
                self.ir["subnets"].append({"id": sid, "name": s.get("name"), "network": short(v["id"]),
                                           "cidrs": as_list(sp.get("addressPrefix"), sp.get("addressPrefixes")),
                                           "route_table": None, "in": [], "out": [], "_arm": s,
                                           "_nsg": (sp.get("networkSecurityGroup") or {}).get("id")})
            for peer in p.get("virtualNetworkPeerings") or []:
                pp = peer.get("properties") or {}
                remote = low((pp.get("remoteVirtualNetwork") or {}).get("id"))
                if low(pp.get("peeringState")) != "connected":
                    continue
                if pp.get("useRemoteGateways"):     # the hub's gateway can add routes here, even when the hub is not read
                    self.gateway_vnets.add(vid)
                if remote not in self.vnet_prefixes:
                    outside.setdefault(remote, set()).add(short(v["id"]))
                    continue
                self.peers.setdefault(vid, []).append(remote)
        # one line per network that was not read, not one per peering: a hub is peered with every spoke
        ranked = sorted(outside.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        for remote, mine in ranked[:3]:
            sub = remote.split("/")[2] if remote.count("/") > 2 else "?"
            self.warn(f"{len(mine)} network(s) connect to {short(remote)} in subscription {sub}, which was not read "
                      f"({_few(sorted(mine))}); paths through it are not followed. Read that subscription too to "
                      "follow them")
        if len(ranked) > 3:
            rest = ranked[3:]
            subs = {r.split("/")[2] for r, _ in rest if r.count("/") > 2}
            self.warn(f"{len(rest)} more connected networks in {len(subs)} other subscription(s) were not read "
                      f"({_few([short(r) for r, _ in rest])}); paths through them are not followed (a hub is "
                      "usually connected to every spoke, so this is expected when only some subscriptions are read)")
        # links: one per pair; accept from the sender's peering, forwarded from the receiver's peering
        flags = {}
        for v in vnets:
            for peer in (v.get("properties") or {}).get("virtualNetworkPeerings") or []:
                pp = peer.get("properties") or {}
                if low(pp.get("peeringState")) == "connected":
                    flags[(low(v["id"]), low((pp.get("remoteVirtualNetwork") or {}).get("id")))] = pp
        for (a, b), pa in sorted(flags.items()):
            if a >= b or (b, a) not in flags or a not in self.vnet_name or b not in self.vnet_name:
                continue
            pb = flags[(b, a)]
            na, nb = self.vnet_name[a], self.vnet_name[b]
            self.ir["links"].append({
                "id": f"peer:{na}~{nb}", "a": na, "b": nb,
                "a_to_b": {"accept": bool(pa.get("allowVirtualNetworkAccess", True)),
                           "forwarded": bool(pb.get("allowForwardedTraffic", False))},
                "b_to_a": {"accept": bool(pb.get("allowVirtualNetworkAccess", True)),
                           "forwarded": bool(pa.get("allowForwardedTraffic", False))}})
        for s in self.ir["subnets"]:
            arm = s.pop("_arm")
            nsg = s.pop("_nsg")
            if nsg:
                vnet = self.vnet_of_subnet[low(arm["id"])]
                s["in"] = [self.nsg_filter(nsg, "Inbound", vnet)]
                s["out"] = [self.nsg_filter(nsg, "Outbound", vnet)]

    def link_id(self, a, b):
        for l in self.ir["links"]:
            if {low(l["a"]), low(l["b"])} == {low(short(a)), low(short(b))}:
                return l["id"]
        return None

    def own(self, vnet, ip, ref):
        key = (vnet, ipaddress.ip_address(ip))
        if key in self.ip_owner:
            self.warn(f"address {ip} in {short(vnet)} is used by {self.ip_owner[key]} and {ref}; the second is ignored")
            return False
        self.ip_owner[key] = ref
        return True

    # ---- Azure Firewall ------------------------------------------------------------------------
    def firewalls(self):
        groups = {}
        for g in self.of("Microsoft.Network/firewallPolicies/ruleCollectionGroups"):
            groups.setdefault(parent(g["id"], "ruleCollectionGroups"), []).append(g)
        for fw in self.of("Microsoft.Network/azureFirewalls"):
            p = fw.get("properties") or {}
            if p.get("virtualHub"):
                self.warn(f"Azure Firewall {fw.get('name')} is in a Virtual WAN hub; Virtual WAN routing is not "
                          "modelled in this version, so paths through it are not followed")
                continue
            confs = p.get("ipConfigurations") or []
            if not confs:
                continue
            cp = confs[0].get("properties") or {}
            sub = low((cp.get("subnet") or {}).get("id"))
            ip = cp.get("privateIPAddress")
            if sub not in self.subnet_of or not ip:
                self.warn(f"Azure Firewall {fw.get('name')}: subnet or private IP missing in export; skipped")
                continue
            did = "azfw:" + short(fw["id"])
            if p.get("managementIpConfiguration"):
                self.warn(f"Azure Firewall {fw.get('name')} has a management IP configuration (forced tunnelling); "
                          "DNAT is not supported in that mode, check its DNAT findings by hand")
            dnat, net_rules, app_rules = [], [], []
            pol_id = low((p.get("firewallPolicy") or {}).get("id"))
            chain = []
            while pol_id:  # parent policies first: their rule collection groups always win
                chain.insert(0, pol_id)
                pol = self.by_id.get(pol_id)
                if pol is None:
                    self.warn(f"firewall policy {short(pol_id)} not in export; its rules are missing")
                    break
                pol_id = low(((pol.get("properties") or {}).get("basePolicy") or {}).get("id"))
            for k, pid in enumerate(chain):
                for g in sorted(groups.get(pid, []), key=lambda g: (g.get("properties") or {}).get("priority", 65000)):
                    gp = g.get("properties") or {}
                    for c in sorted(gp.get("ruleCollections") or [], key=lambda c: c.get("priority", 65000)):
                        act = low((c.get("action") or {}).get("type"))
                        for r in c.get("rules") or []:
                            rid = f"{g.get('name')}/{c.get('name')}/{r.get('name')}"
                            rt = low(r.get("ruleType"))
                            if rt == "natrule":
                                dnat.append((rid, r, "policy"))
                            elif rt == "networkrule":
                                net_rules.append((rid, r, act))
                            elif rt == "applicationrule":
                                app_rules.append((rid, r, act))
            for c in sorted(p.get("natRuleCollections") or [], key=lambda c: (c.get("properties") or {}).get("priority", 65000)):
                for r in (c.get("properties") or {}).get("rules") or []:
                    dnat.append((f"{c.get('name')}/{r.get('name')}", r, "classic"))
            for c in sorted(p.get("networkRuleCollections") or [], key=lambda c: (c.get("properties") or {}).get("priority", 65000)):
                cp2 = c.get("properties") or {}
                for r in cp2.get("rules") or []:
                    net_rules.append((f"{c.get('name')}/{r.get('name')}", r, low((cp2.get("action") or {}).get("type"))))
            for c in sorted(p.get("applicationRuleCollections") or [], key=lambda c: (c.get("properties") or {}).get("priority", 65000)):
                cp3 = c.get("properties") or {}
                for r in cp3.get("rules") or []:
                    app_rules.append((f"{c.get('name')}/{r.get('name')}", r, low((cp3.get("action") or {}).get("type"))))
            vnet = self.vnet_of_subnet[sub]
            names = []  # application rules: outbound web traffic allowed by name, not by address
            for rid, r, act in app_rules:
                src = self.fw_addrs(r, "source", vnet, f"firewall {fw.get('name')} application rule {rid}")
                if src is None:
                    continue
                targets = as_list(r.get("targetFqdns")) + as_list(r.get("targetUrls"))                     + [f"tag:{x}" for x in as_list(r.get("fqdnTags"))] + [f"category:{x}" for x in as_list(r.get("webCategories"))]
                ports = sorted({int(x.get("port")) for x in r.get("protocols") or []
                                if isinstance(x, dict) and str(x.get("port", "")).isdigit()}) or [80, 443]
                names.append({"rule": rid, "action": "deny" if act == "deny" else "allow", "src": src,
                              "ports": ports, "names": [str(x) for x in targets][:50]})
            rules = []
            for rid, r, _src in dnat:
                src = self.fw_addrs(r, "source", vnet, f"firewall {fw.get('name')} DNAT {rid}")
                if src is None:
                    continue
                to_ip = r.get("translatedAddress")
                if not to_ip:
                    self.warn(f"firewall {fw.get('name')} DNAT {rid} translates to an FQDN; not followed")
                    continue
                port = r.get("translatedPort")
                rules.append({"id": rid, "match": {"proto": [self.proto(x) for x in as_list(r.get("ipProtocols"), r.get("protocols"))
                                                             if self.proto(x)] or "*",
                                                   "src": src, "dst": [a for a in as_list(r.get("destinationAddresses")) if a != "*"] or "*",
                                                   "dport": self.ports(None, r.get("destinationPorts"))},
                              "to": [{"ip": to_ip, "port": int(port) if port not in (None, "") else None}],
                              "snat": True, "skip_policy": True})
            pol_rules = []
            for k, (rid, r, act) in enumerate(net_rules):
                src = self.fw_addrs(r, "source", vnet, f"firewall {fw.get('name')} rule {rid}")
                dst = self.fw_addrs(r, "destination", vnet, f"firewall {fw.get('name')} rule {rid}")
                if src is None or dst is None or dst == []:
                    continue
                if r.get("destinationFqdns"):
                    self.warn(f"firewall {fw.get('name')} rule {rid} uses FQDNs; that part is left out")
                protos = [self.proto(x) for x in as_list(r.get("ipProtocols"), r.get("protocols")) if self.proto(x)]
                if not protos:
                    continue
                pol_rules.append({"id": rid, "priority": k, "action": "deny" if act == "deny" else "allow",
                                  "proto": protos, "src": src, "dst": dst,
                                  "dport": self.ports(None, r.get("destinationPorts"))})
            fid = f"{did}#policy"
            self.ir["filters"].append({"id": fid, "name": f"{fw.get('name')} network rules", "mode": "first_match",
                                       "default": "deny", "rules": pol_rules})
            if self.own(vnet, ip, did):
                self.ir["devices"].append({"id": did, "name": fw.get("name"), "kind": "firewall",
                                           "subnet": self.subnet_of[sub], "ips": [ip], "stateful": True,
                                           "policy": fid, "rules": rules, "names": names})
                self.next_hop_devices[ip] = did
            for c in confs:
                pip = ((c.get("properties") or {}).get("publicIPAddress") or {}).get("id")
                if pip:
                    self.pip_targets[low(pip)] = ("device", did)

    pip_targets = None

    def fw_addrs(self, r, side, vnet, where):
        items = as_list(r.get(f"{side}Addresses"))
        for g in as_list(r.get(f"{side}IpGroups")):
            grp = self.by_id.get(low(g))
            if grp is None:
                self.warn(f"{where}: IP group {short(g)} not in export; rule left out")
                return None
            items += (grp.get("properties") or {}).get("ipAddresses") or []
        if not items:
            return [] if side == "destination" else "*"
        if "*" in items:
            return "*"
        return self.resolve(items, vnet, where)

    # ---- appliances used as next hops ------------------------------------------------------------
    def collect_next_hops(self):
        unseen = {}              # next-hop address in no read subnet -> route tables that use it
        for rt in self.of("Microsoft.Network/routeTables"):
            for r in (rt.get("properties") or {}).get("routes") or []:
                rp = r.get("properties") or {}
                ip = rp.get("nextHopIpAddress")
                if low(rp.get("nextHopType")) != "virtualappliance" or not ip or ip in self.next_hop_devices:
                    continue
                for sid, vnet in self.vnet_of_subnet.items():
                    s = next(x for x in self.ir["subnets"] if x["id"] == self.subnet_of[sid])
                    if any(ipaddress.ip_address(ip) in ipaddress.ip_network(c, strict=False) for c in s["cidrs"]):
                        did = f"nva:{ip}"
                        if self.own(vnet, ip, did):
                            self.ir["devices"].append({"id": did, "name": f"appliance {ip}", "kind": "opaque",
                                                       "subnet": s["id"], "ips": [ip]})
                            self.next_hop_devices[ip] = did
                        break
                else:
                    unseen.setdefault(ip, set()).add(short(rt["id"]))
        for ip, tables in sorted(unseen.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            self.warn(f"{len(tables)} route table(s) send traffic to {ip} ({_few(sorted(tables))}), an appliance or "
                      "firewall that was not read (usually the hub firewall, in another subscription); what it allows "
                      "is unknown, so traffic sent there is shown as unknown")

    # ---- NICs and VMs --------------------------------------------------------------------------
    def nics(self):
        self.nic_ep = {}
        for nic in self.of("Microsoft.Network/networkInterfaces"):
            p = nic.get("properties") or {}
            confs = p.get("ipConfigurations") or []
            if not confs:
                continue
            sub = low(((confs[0].get("properties") or {}).get("subnet") or {}).get("id"))
            if sub not in self.subnet_of:
                continue
            vnet = self.vnet_of_subnet[sub]
            eid = "nic:" + short(nic["id"])
            ips = []
            for c in confs:
                ip = (c.get("properties") or {}).get("privateIPAddress")
                if ip and self.own(vnet, ip, eid):
                    ips.append(ip)
                    self.nic_ep[low(c["id"])] = (eid, ip)
            if not ips:
                continue
            nsg = (p.get("networkSecurityGroup") or {}).get("id")
            ep = {"id": eid, "name": nic.get("name"), "subnet": self.subnet_of[sub], "ips": ips,
                  "in": [self.nsg_filter(nsg, "Inbound", vnet)] if nsg else [],
                  "out": [self.nsg_filter(nsg, "Outbound", vnet)] if nsg else []}
            vm = (p.get("virtualMachine") or {}).get("id")
            pe = (p.get("privateEndpoint") or {}).get("id")
            ep["asset"] = short(vm) if vm else ("pe:" + short(pe) if pe else None)
            ep["_no_nsg"] = not nsg and not next(x for x in self.ir["subnets"] if x["id"] == ep["subnet"])["in"]
            self.ir["endpoints"].append(ep)
            for c in confs:
                pip = ((c.get("properties") or {}).get("publicIPAddress") or {}).get("id")
                if pip and low(c["id"]) in self.nic_ep:
                    self.pip_targets[low(pip)] = ("endpoint", eid, self.nic_ep[low(c["id"])][1])

    def backend_ips(self, pool, where):
        """Backend pool -> private IPs (NIC configs or plain addresses)."""
        out = []
        pp = (pool or {}).get("properties") or {}
        for c in pp.get("backendIPConfigurations") or []:
            hit = self.nic_ep.get(low(c.get("id")))
            if hit:
                out.append(hit[1])
            else:
                self.warn(f"{where}: backend {short(c.get('id'))} not in export")
        for a in pp.get("loadBalancerBackendAddresses") or []:
            ip = (a.get("properties") or {}).get("ipAddress")
            if ip:
                out.append(ip)
        for a in pp.get("backendAddresses") or []:
            if a.get("ipAddress"):
                out.append(a["ipAddress"])
            elif a.get("fqdn"):
                self.warn(f"{where}: backend {a['fqdn']} is a name, not an address; not followed")
        return out

    def load_balancers(self):
        for lb in self.of("Microsoft.Network/loadBalancers"):
            p = lb.get("properties") or {}
            name = lb.get("name")
            pools = {low(x["id"]): x for x in p.get("backendAddressPools") or []}
            fronts = {low(f["id"]): f for f in p.get("frontendIPConfigurations") or []}
            backend_ips = []
            for pool in pools.values():
                backend_ips += self.backend_ips(pool, f"load balancer {name}")
            # place the device in its backends' VNet: Azure hands packets straight to backend NICs
            home = None
            for ep in self.ir["endpoints"]:
                if any(ip in ep["ips"] for ip in backend_ips):
                    home = ep["subnet"]
                    break
            if home is None:
                continue
            did = "lb:" + short(lb["id"])
            rules = []
            for r in p.get("loadBalancingRules") or []:
                rp = r.get("properties") or {}
                fe = fronts.get(low((rp.get("frontendIPConfiguration") or {}).get("id")))
                targets = self.backend_ips(pools.get(low((rp.get("backendAddressPool") or {}).get("id"))), f"LB {name}")
                fport = int(rp.get("frontendPort", 0))
                bport = int(rp.get("backendPort", 0)) or None
                if rp.get("enableFloatingIP"):
                    self.warn(f"LB {name} rule {r.get('name')} uses floating IP; the backend sees the frontend "
                              "address, which NSG rules on destination address may treat differently")
                rules.append(self.lb_rule(r.get("name"), fe, rp.get("protocol"), [[fport, fport]] if fport else "*",
                                          [{"ip": t, "port": bport if fport else None} for t in targets]))
            for r in p.get("inboundNatRules") or []:
                rp = r.get("properties") or {}
                fe = fronts.get(low((rp.get("frontendIPConfiguration") or {}).get("id")))
                hit = self.nic_ep.get(low((rp.get("backendIPConfiguration") or {}).get("id")))
                if hit:
                    fp = int(rp.get("frontendPort", 0))
                    rules.append(self.lb_rule(r.get("name"), fe, rp.get("protocol"), [[fp, fp]],
                                              [{"ip": hit[1], "port": int(rp.get("backendPort", fp))}]))
                elif rp.get("frontendPortRangeStart"):
                    targets = self.backend_ips(pools.get(low((rp.get("backendAddressPool") or {}).get("id"))), f"LB {name}")
                    self.warn(f"LB {name} NAT rule {r.get('name')} maps a port range to a pool; each backend is "
                              "treated as reachable on the whole range")
                    rules.append(self.lb_rule(r.get("name"), fe, rp.get("protocol"),
                                              [[int(rp["frontendPortRangeStart"]), int(rp["frontendPortRangeEnd"])]],
                                              [{"ip": t, "port": int(rp.get("backendPort"))} for t in targets]))
            rules = [r for r in rules if r]
            priv = []
            for f in fronts.values():
                ip = (f.get("properties") or {}).get("privateIPAddress")
                fsub = low(((f.get("properties") or {}).get("subnet") or {}).get("id"))
                if ip and fsub in self.vnet_of_subnet and self.own(self.vnet_of_subnet[fsub], ip, did):
                    priv.append(ip)
                pip = ((f.get("properties") or {}).get("publicIPAddress") or {}).get("id")
                if pip:
                    self.pip_targets[low(pip)] = ("device", did)
            self.ir["devices"].append({"id": did, "name": name, "kind": "lb", "subnet": home, "ips": priv,
                                       "direct": True, "stateful": False, "rules": rules})
            if low((lb.get("sku") or {}).get("name")) != "basic":
                for ep in self.ir["endpoints"]:
                    if any(ip in ep["ips"] for ip in backend_ips) and ep.get("_no_nsg"):
                        ep["in"] = [self.standard_closed()] + ep["in"]
                        ep["_no_nsg"] = False

    def frontend_addr(self, fe):
        if fe is None:
            return None
        fp = fe.get("properties") or {}
        if fp.get("privateIPAddress"):
            return fp["privateIPAddress"]
        pip = self.by_id.get(low((fp.get("publicIPAddress") or {}).get("id")))
        return ((pip or {}).get("properties") or {}).get("ipAddress")

    def lb_rule(self, name, fe, proto, ports, to):
        addr = self.frontend_addr(fe)
        p = self.proto(proto)
        if not addr or not to or p is None:
            return None
        return {"id": name, "match": {"proto": p, "dst": [addr], "dport": ports}, "to": to, "snat": False}

    def app_gateways(self):
        for ag in self.of("Microsoft.Network/applicationGateways"):
            p = ag.get("properties") or {}
            name = ag.get("name")
            gw = (p.get("gatewayIPConfigurations") or [{}])[0]
            sub = low(((gw.get("properties") or {}).get("subnet") or {}).get("id"))
            if sub not in self.subnet_of:
                continue
            vnet = self.vnet_of_subnet[sub]
            did = "agw:" + short(ag["id"])
            fports = {low(x["id"]): (x.get("properties") or {}).get("port") for x in p.get("frontendPorts") or []}
            fronts = {low(f["id"]): f for f in p.get("frontendIPConfigurations") or []}
            pools = {low(x["id"]): x for x in p.get("backendAddressPools") or []}
            settings = {low(x["id"]): (x.get("properties") or {}).get("port") for x in p.get("backendHttpSettingsCollection") or []}
            listeners = {low(x["id"]): x for x in p.get("httpListeners") or []}
            paths = {low(x["id"]): x for x in p.get("urlPathMaps") or []}
            rules = []
            for rr in sorted(p.get("requestRoutingRules") or [], key=lambda r: (r.get("properties") or {}).get("priority", 0)):
                rp = rr.get("properties") or {}
                ln = listeners.get(low((rp.get("httpListener") or {}).get("id")))
                if ln is None:
                    continue
                lp = ln.get("properties") or {}
                port = fports.get(low((lp.get("frontendPort") or {}).get("id")))
                addr = self.frontend_addr(fronts.get(low((lp.get("frontendIPConfiguration") or {}).get("id"))))
                pairs = [(rp.get("backendAddressPool"), rp.get("backendHttpSettings"))]
                um = paths.get(low((rp.get("urlPathMap") or {}).get("id")))
                if um:
                    up = um.get("properties") or {}
                    pairs = [(up.get("defaultBackendAddressPool"), up.get("defaultBackendHttpSettings"))]
                    pairs += [((x.get("properties") or {}).get("backendAddressPool"),
                               (x.get("properties") or {}).get("backendHttpSettings")) for x in up.get("pathRules") or []]
                to = []
                for pool, st in pairs:
                    bport = settings.get(low((st or {}).get("id")))
                    for ip in self.backend_ips(pools.get(low((pool or {}).get("id"))), f"application gateway {name}"):
                        if {"ip": ip, "port": bport} not in to:
                            to.append({"ip": ip, "port": bport})
                if port and addr and to:
                    rules.append({"id": rr.get("name"), "match": {"proto": "tcp", "dst": [addr], "dport": [[port, port]]},
                                  "to": to, "snat": True})
            priv = []
            for f in fronts.values():
                ip = (f.get("properties") or {}).get("privateIPAddress")
                if ip and self.own(vnet, ip, did):
                    priv.append(ip)
                pip = ((f.get("properties") or {}).get("publicIPAddress") or {}).get("id")
                if pip:
                    self.pip_targets[low(pip)] = ("device", did)
            snat = priv[:1]
            if not snat:  # instances take addresses from the subnet; use one as the source the backend sees
                s = next(x for x in self.ir["subnets"] if x["id"] == self.subnet_of[sub])
                snat = [str(ipaddress.ip_network(s["cidrs"][0], strict=False).network_address + 4)]
            dev = {"id": did, "name": name, "kind": "proxy", "subnet": self.subnet_of[sub], "ips": priv,
                   "snat_ips": snat, "stateful": True, "rules": rules}
            if (p.get("webApplicationFirewallConfiguration") or p.get("firewallPolicy")):
                dev["waf"] = True
            self.ir["devices"].append(dev)

    def public_ips(self):
        for pip in self.of("Microsoft.Network/publicIPAddresses"):
            p = pip.get("properties") or {}
            addr = p.get("ipAddress")
            tgt = self.pip_targets.get(low(pip["id"]))
            if not addr or not tgt:
                continue
            rec = {"ip": addr, "name": pip.get("name"), "attached": f"{tgt[0]}:{tgt[1]}",
                   "sku": (pip.get("sku") or {}).get("name")}
            if tgt[0] == "endpoint":
                rec["private_ip"] = tgt[2]
                ep = next(e for e in self.ir["endpoints"] if e["id"] == tgt[1])
                if low(rec["sku"]) != "basic" and ep.get("_no_nsg"):
                    ep["in"] = [self.standard_closed()] + ep["in"]
                    ep["_no_nsg"] = False
                if ipaddress.ip_address(addr).version != ipaddress.ip_address(tgt[2]).version:
                    continue
            self.ir["public_ips"].append(rec)
        for ep in self.ir["endpoints"]:
            ep.pop("_no_nsg", None)

    def route_tables(self):
        tables = {low(t["id"]): t for t in self.of("Microsoft.Network/routeTables")}
        self.gateway_note = set()
        for s in self.ir["subnets"]:
            arm_sub = next(k for k, v in self.subnet_of.items() if v == s["id"])
            vnet = self.vnet_of_subnet[arm_sub]
            sp = (self.by_id.get(arm_sub) or {}).get("properties")
            if sp is None:
                sp = next((x.get("properties") or {} for x in (self.by_id[vnet].get("properties") or {}).get("subnets") or []
                           if low(x["id"]) == arm_sub), {})
            routes = []
            # how traffic to the internet leaves when the server has no public IP of its own
            s["egress"] = "nat" if sp.get("natGateway") else (
                "public_ip" if sp.get("defaultOutboundAccess") is False else "default")
            udr = tables.get(low((sp.get("routeTable") or {}).get("id")))
            for r in ((udr or {}).get("properties") or {}).get("routes") or []:
                rp = r.get("properties") or {}
                nxt = self.next_hop(rp, r.get("name"))
                if nxt and rp.get("addressPrefix"):
                    try:
                        ipaddress.ip_network(rp["addressPrefix"], strict=False)
                    except ValueError:
                        self.warn(f"route {r.get('name')} uses {rp['addressPrefix']!r} (a service tag); not modelled")
                        continue
                    routes.append({"id": r.get("name"), "prefix": rp["addressPrefix"], "priority": UDR_PRIORITY, "next": nxt})
            own = self.vnet_prefixes.get(vnet, [])
            for peer in self.peers.get(vnet, []):
                lid = self.link_id(vnet, peer)
                if lid is None:
                    continue
                for c in self.vnet_prefixes.get(peer, []):
                    routes.append({"id": f"peering:{short(peer)}:{c}", "prefix": c, "priority": SYSTEM_PRIORITY,
                                   "next": f"link:{lid}"})
            spaces = own + [c for peer in self.peers.get(vnet, []) for c in self.vnet_prefixes.get(peer, [])]
            for c in SYSTEM_NONE:
                n = ipaddress.ip_network(c)
                if not any(n.overlaps(ipaddress.ip_network(x, strict=False)) and ipaddress.ip_network(x, strict=False).version == 4
                           for x in spaces):
                    routes.append({"id": f"system:{c}", "prefix": c, "priority": SYSTEM_PRIORITY, "next": "none"})
            # A gateway (its own, or a hub's through useRemoteGateways) can push a learned 0.0.0.0/0 that sends internet
            # traffic to the hub firewall or on-premises; no route table shows it. Unless this subnet's route table
            # turns gateway routes off, or it is the firewall's own subnet (which Azure requires to reach the internet
            # directly), where internet traffic goes is then unknown, not 'straight out'.
            learned = (vnet in self.gateway_vnets and s.get("name") != "AzureFirewallSubnet"
                       and not ((udr or {}).get("properties") or {}).get("disableBgpRoutePropagation"))
            default = "gateway" if learned else "internet"
            did = "system:default-may-be-replaced-by-the-gateway" if learned else "system:default"
            routes.append({"id": did, "prefix": "0.0.0.0/0", "priority": SYSTEM_PRIORITY, "next": default})
            if any(":" in x for x in own):
                routes.append({"id": did + "-v6", "prefix": "::/0", "priority": SYSTEM_PRIORITY, "next": default})
            if vnet in self.gateway_vnets:
                self.gateway_note.add(vnet)
            tid = "rt@" + s["id"]
            self.ir["route_tables"].append({"id": tid, "name": (udr or {}).get("name", "system routes"), "routes": routes})
            s["route_table"] = tid
        if self.gateway_note:
            names = sorted(self.vnet_name.get(v, short(v)) for v in self.gateway_note)
            self.warn(f"{len(names)} network(s) use a VPN/ExpressRoute gateway, their own or a hub's ({_few(names)}). "
                      "Routes the gateway learns (often 'send all internet traffic to the hub firewall') are not in "
                      "any route table, so where their internet traffic goes is shown as unknown")

    def next_hop(self, rp, name):
        t = low(rp.get("nextHopType"))
        if t == "virtualappliance":
            did = self.next_hop_devices.get(rp.get("nextHopIpAddress"))
            return f"device:{did}" if did else "gateway"
        return {"internet": "internet", "none": "none", "vnetlocal": "local",
                "virtualnetworkgateway": "gateway"}.get(t) or (self.warn(f"route {name}: next hop {t!r} not known") or None)

    def vms(self):
        for vm in self.of("Microsoft.Compute/virtualMachines"):
            p = vm.get("properties") or {}
            img = ((p.get("storageProfile") or {}).get("imageReference")) or {}
            self.ir["assets"].append({"id": short(vm["id"]), "name": vm.get("name"), "type": vm.get("type"),
                                      "size": (p.get("hardwareProfile") or {}).get("vmSize"), "tags": vm.get("tags") or {},
                                      "image": {k: img.get(k) for k in ("publisher", "offer", "sku") if img.get(k)},
                                      "nics": [short(n.get("id")) for n in (p.get("networkProfile") or {}).get("networkInterfaces") or []]})

    def managed_ai(self):
        """Managed AI services: open to the internet, restricted to some addresses, or private only.

        publicNetworkAccess Disabled -> private only. Otherwise the network rules decide: defaultAction Deny with
        IP rules -> restricted to those, with none -> closed except trusted Azure services. A missing networkAcls
        means open to everyone (Azure's default for these services).
        """
        from .. import ai
        out = self.ir.setdefault("managed", [])
        for r in [r for rs in self.by_type.values() for r in rs]:
            hit = ai.managed_service(r)
            if not hit:
                continue
            label, reasons = hit
            p = r.get("properties") or {}
            pna = low(p.get("publicNetworkAccess") or "enabled")
            acl = p.get("networkAcls") or p.get("networkRuleSet") or {}
            ips = [x.get("value") for x in acl.get("ipRules") or [] if isinstance(x, dict) and x.get("value")]
            pes = len(p.get("privateEndpointConnections") or [])
            if low(r.get("type")) == "microsoft.search/searchservices":
                ips = [x.get("value") for x in (p.get("networkRuleSet") or {}).get("ipRules") or []
                       if isinstance(x, dict) and x.get("value")]
                acl = {"defaultAction": "Deny" if ips else "Allow"}
            if low(r.get("type")) == "microsoft.machinelearningservices/workspaces":
                ips = [x for x in p.get("ipAllowlist") or [] if isinstance(x, str)]
                acl = {"defaultAction": "Deny" if ips else "Allow"}
            if pna == "disabled":
                state, src = "private", "private endpoints only"
            elif low(acl.get("defaultAction") or "allow") == "allow":
                state, src = "open", "anyone on the internet"
            elif ips:
                state, src = "restricted", ", ".join(ips[:4]) + (f" (+{len(ips) - 4} more)" if len(ips) > 4 else "")
            else:
                state, src = "private", "no public addresses allowed" + (" (trusted Azure services may still reach it)"
                                                                         if low(acl.get("bypass")) == "azureservices" else "")
            vnet_rules = len(acl.get("virtualNetworkRules") or [])
            if vnet_rules:
                reasons.append(f"{vnet_rules} virtual network rule(s) also allowed")
            if pes:
                reasons.append(f"{pes} private endpoint(s)")
            if low(p.get("disableLocalAuth")) != "true" and r.get("kind"):
                reasons.append("API keys enabled (disableLocalAuth is off)")
            out.append({"id": short(r.get("id")), "name": r.get("name") or short(r.get("id")), "service": label,
                        "public": state, "from": src, "endpoint": p.get("endpoint") or "", "reasons": reasons})


    def paas(self):
        """Platform services (storage, apps, databases, Key Vault, messaging, registries): no server and no firewall
        path, so each one's own network setting decides who can reach it. Same three answers as managed AI:
        open to the internet, restricted to listed addresses, or private only; plus unknown when a setting
        could not be read. They join the managed list with ai False."""
        out = self.ir.setdefault("managed", [])
        wide = {"*", "any", "internet", "0.0.0.0/0", "0.0.0.0-255.255.255.255", "::/0"}
        for t, label in PAAS.items():
            for r in self.of(t):
                p = r.get("properties") or {}
                lt = low(t)
                reasons, ips, default, pna = [], [], "allow", low(p.get("publicNetworkAccess") or "enabled")
                net = r.get("_network")
                endpoint, svc = "", label
                if lt in ("microsoft.storage/storageaccounts", "microsoft.keyvault/vaults",
                          "microsoft.containerregistry/registries"):
                    acl = p.get("networkAcls") or p.get("networkRuleSet") or {}
                    default = low(acl.get("defaultAction") or "allow")
                    ips = [x.get("value") or x.get("ipAddressOrRange") for x in acl.get("ipRules") or [] if isinstance(x, dict)]
                    if acl.get("virtualNetworkRules"):
                        reasons.append(f"{len(acl['virtualNetworkRules'])} virtual network rule(s) also allowed")
                    if lt.startswith("microsoft.storage") and p.get("allowBlobPublicAccess") is True:
                        reasons.append("anonymous public read of blob containers is allowed (allowBlobPublicAccess)")
                    endpoint = p.get("vaultUri") or p.get("loginServer") or ((p.get("primaryEndpoints") or {}).get("blob") or "")
                elif lt == "microsoft.documentdb/databaseaccounts":
                    ips = [x.get("ipAddressOrRange") for x in p.get("ipRules") or [] if isinstance(x, dict)]
                    default = "deny" if ips or p.get("isVirtualNetworkFilterEnabled") else "allow"
                    endpoint = p.get("documentEndpoint") or ""
                elif lt == "microsoft.web/sites":
                    pna = low(p.get("publicNetworkAccess") or "enabled")
                    endpoint = p.get("defaultHostName") or ""
                    if net is None:
                        default = "unknown"
                    else:
                        cfg = net[0] if net else {}
                        rules = [x for x in cfg.get("ipSecurityRestrictions") or [] if isinstance(x, dict)]
                        allow = [x for x in rules if low(x.get("action") or "allow") == "allow"]
                        ips = [x.get("ipAddress") or x.get("tag") or ("subnet " + short(x.get("vnetSubnetResourceId")))
                               for x in allow if x.get("ipAddress") or x.get("tag") or x.get("vnetSubnetResourceId")]
                        default = low(cfg.get("ipSecurityRestrictionsDefaultAction") or ("deny" if allow else "allow"))
                    if "functionapp" in low(r.get("kind")):
                        svc = "Function App"
                elif lt in ("microsoft.sql/servers", "microsoft.dbforpostgresql/flexibleservers",
                            "microsoft.dbformysql/flexibleservers"):
                    nw = p.get("network") or {}
                    if nw.get("delegatedSubnetResourceId"):
                        pna = "disabled"
                        reasons.append("inside a virtual network (VNet integration)")
                    elif nw.get("publicNetworkAccess"):
                        pna = low(nw["publicNetworkAccess"])
                    endpoint = p.get("fullyQualifiedDomainName") or ""
                    if net is None:
                        default = "unknown"
                    else:
                        default = "deny"
                        for fw in net:
                            a, b = fw.get("startIpAddress"), fw.get("endIpAddress")
                            if a == "0.0.0.0" and b == "0.0.0.0":
                                reasons.append("'Allow Azure services' is on: any Azure resource, including other "
                                               "customers', can connect")
                                ips.append("any Azure resource")
                            elif a and b:
                                ips.append(a if a == b else f"{a}-{b}")
                elif lt in ("microsoft.servicebus/namespaces", "microsoft.eventhub/namespaces"):
                    endpoint = p.get("serviceBusEndpoint") or ""
                    rs = (net or [{}])[0] if net is not None else None
                    if rs is None:
                        default = "unknown"
                    else:
                        default = low(rs.get("defaultAction") or "allow")
                        ips = [x.get("ipMask") for x in rs.get("ipRules") or [] if isinstance(x, dict)]
                        if rs.get("publicNetworkAccess"):
                            pna = low(rs["publicNetworkAccess"])
                ips = [x for x in ips if x]
                if pna == "disabled":
                    state, src = "private", "private endpoints only"
                elif default == "unknown":
                    state, src = "unknown", "its access rules could not be read"
                elif default == "allow" or any(low(x) in wide for x in ips):
                    state, src = "open", "anyone on the internet"
                elif ips:
                    state, src = "restricted", ", ".join(ips[:4]) + (f" (+{len(ips) - 4} more)" if len(ips) > 4 else "")
                else:
                    state, src = "private", "no public addresses allowed"
                pes = len(p.get("privateEndpointConnections") or [])
                if pes:
                    reasons.append(f"{pes} private endpoint(s)")
                out.append({"id": short(r.get("id")), "name": r.get("name") or short(r.get("id")), "service": svc,
                            "public": state, "from": src, "endpoint": endpoint, "reasons": reasons, "ai": False})


PAAS = {"Microsoft.Storage/storageAccounts": "Storage account", "Microsoft.Web/sites": "Web app",
        "Microsoft.Sql/servers": "SQL server", "Microsoft.DocumentDB/databaseAccounts": "Cosmos DB",
        "Microsoft.DBforPostgreSQL/flexibleServers": "PostgreSQL", "Microsoft.DBforMySQL/flexibleServers": "MySQL",
        "Microsoft.KeyVault/vaults": "Key Vault", "Microsoft.ServiceBus/namespaces": "Service Bus",
        "Microsoft.EventHub/namespaces": "Event Hubs", "Microsoft.ContainerRegistry/registries": "Container registry"}


@guarded
def convert(resources, service_tags=None):
    """ARM resources -> (IR dict, warnings)."""
    az = Azure(resources, service_tags)
    az.pip_targets = {}
    ir = az.build()
    ir["warnings"] = az.warnings
    return ir, az.warnings


@guarded
def convert_folder(path):
    res, tags = read_folder(path)
    return convert(res, tags)
