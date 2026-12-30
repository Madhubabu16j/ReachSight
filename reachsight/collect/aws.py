"""AWS → ReachSight model. Reads the JSON written by reachsight export aws (EC2 / ELBv2 describe output).

AWS rules applied here (sources in docs/DESIGN.md section 8):
- a public IP only works if the subnet's route table sends replies to an internet gateway (return check);
- network ACLs are stateless: inbound and outbound rules both apply, replies included;
- all security groups on an interface are one allow-list (union); a rule naming another group matches the
  private addresses of that group's members only;
- VPC peering is not transitive and carries no edge-to-edge traffic (forwarded = false);
- ALB is a proxy (targets see its node addresses); NLB keeps the client address unless the target group
  says otherwise, and the cloud returns NLB replies itself (reply = platform).
"""
from . import guarded
import ipaddress
import json
import os

PROTO = {"-1": "*", "tcp": "tcp", "6": "tcp", "udp": "udp", "17": "udp"}


def tag_name(obj, default):
    for t in obj.get("Tags") or []:
        if t.get("Key") == "Name" and t.get("Value"):
            return t["Value"]
    return default


def ports(lo, hi):
    if lo in (None, -1) or (lo == 0 and hi == 65535) or (lo == 1 and hi == 65535):
        return "*"
    lo, hi = max(1, int(lo)), int(hi if hi not in (None, -1) else lo)
    return [[lo, hi]] if lo <= hi else []


class Aws:
    def __init__(self, data):
        self.data = data
        self.warnings = []
        self.ir = {"format": "reachsight-ir/1", "networks": [], "subnets": [], "endpoints": [], "devices": [],
                   "public_ips": [], "filters": [], "route_tables": [], "links": [], "routers": [], "assets": []}
        self.owned = {}

    def warn(self, msg):
        if msg not in self.warnings:
            self.warnings.append(msg)

    def own(self, vpc, ip, ref):
        key = (vpc, ipaddress.ip_address(ip))
        if key in self.owned:
            return False
        self.owned[key] = ref
        return True

    def build(self):
        for region, r in sorted((self.data.get("regions") or {}).items()):
            self.region(region, r)
        return self.ir

    # ---- one region ---------------------------------------------------------------------------
    def region(self, region, r):
        get = lambda k: r.get(k) or []  # noqa: E731
        self.plists = {p["PrefixListId"]: [e["Cidr"] for e in p.get("Entries") or []] for p in get("prefix_lists")}
        vpcs = {}
        for v in get("vpcs"):
            cidrs = [c["CidrBlock"] for c in v.get("CidrBlockAssociationSet") or []
                     if (c.get("CidrBlockState") or {}).get("State", "associated") == "associated"] or [v["CidrBlock"]]
            cidrs += [c["Ipv6CidrBlock"] for c in v.get("Ipv6CidrBlockAssociationSet") or []
                      if (c.get("Ipv6CidrBlockState") or {}).get("State", "associated") == "associated"]
            vpcs[v["VpcId"]] = cidrs
            self.ir["networks"].append({"id": v["VpcId"], "name": tag_name(v, v["VpcId"]), "cidrs": cidrs})
        self.subnet_vpc = {}
        for s in get("subnets"):
            if s.get("VpcId") not in vpcs:
                continue
            cidrs = [s["CidrBlock"]] if s.get("CidrBlock") else []
            cidrs += [c["Ipv6CidrBlock"] for c in s.get("Ipv6CidrBlockAssociationSet") or []]
            self.subnet_vpc[s["SubnetId"]] = s["VpcId"]
            self.ir["subnets"].append({"id": s["SubnetId"], "name": tag_name(s, s["SubnetId"]), "network": s["VpcId"],
                                       "cidrs": cidrs, "route_table": None, "in": [], "out": []})
        subnets = {s["id"]: s for s in self.ir["subnets"]}

        enis = get("network_interfaces")
        self.sg_members = {}
        for e in enis:
            for g in e.get("Groups") or []:
                self.sg_members.setdefault(g["GroupId"], []).extend(self.eni_ips(e))
        self.sgs = {g["GroupId"]: g for g in get("security_groups")}

        # network ACLs: stateless, each direction is a filter whose reply filter is the other one
        for acl in get("network_acls"):
            aid = acl["NetworkAclId"]
            for egress in (False, True):
                rules = []
                for en in sorted((x for x in acl.get("Entries") or [] if bool(x.get("Egress")) == egress),
                                 key=lambda x: x["RuleNumber"]):
                    proto = PROTO.get(str(en.get("Protocol")))
                    if proto is None:
                        continue
                    cidr = en.get("CidrBlock") or en.get("Ipv6CidrBlock")
                    pr = en.get("PortRange") or {}
                    rule = {"id": str(en["RuleNumber"]) + ("" if en.get("CidrBlock") else "-v6"),
                            "priority": int(en["RuleNumber"]), "action": "allow" if en.get("RuleAction") == "allow" else "deny",
                            "proto": proto, ("dst" if egress else "src"): [cidr],
                            "dport": ports(pr.get("From"), pr.get("To")) if proto != "*" else "*"}
                    if rule["dport"] == []:
                        continue
                    rules.append(rule)
                self.ir["filters"].append({"id": f"{aid}#{'out' if egress else 'in'}", "name": f"NACL {aid}",
                                           "mode": "first_match", "stateful": False, "intra_subnet": False,
                                           "reply": f"{aid}#{'in' if egress else 'out'}", "default": "deny",
                                           "rules": rules})
            for a in acl.get("Associations") or []:
                if a.get("SubnetId") in subnets:
                    subnets[a["SubnetId"]]["in"] = [f"{aid}#in"]
                    subnets[a["SubnetId"]]["out"] = [f"{aid}#out"]

        # devices that routes point at (appliances, endpoints), and load balancer nodes
        route_enis = set()
        for rt in get("route_tables"):
            for ro in rt.get("Routes") or []:
                if ro.get("NetworkInterfaceId"):
                    route_enis.add(ro["NetworkInterfaceId"])
        inst_eni = {}
        for e in enis:
            att = e.get("Attachment") or {}
            if att.get("InstanceId") and att.get("DeviceIndex", 0) == 0:
                inst_eni[att["InstanceId"]] = e
        lb_nodes = {}
        for e in enis:
            desc = e.get("Description") or ""
            if desc.startswith("ELB ") and e.get("InterfaceType") in ("interface", "network_load_balancer", None):
                lb_nodes.setdefault(desc[4:], []).append(e)
        vpce_eni = {}
        for e in enis:
            vpc, sid = e.get("VpcId"), e.get("SubnetId")
            if sid not in subnets:
                continue
            desc = e.get("Description") or ""
            itype = e.get("InterfaceType")
            if desc.startswith("ELB "):
                continue
            ips = self.eni_ips(e)
            if itype in ("gateway_load_balancer_endpoint", "vpc_endpoint") or e["NetworkInterfaceId"] in route_enis \
                    or itype == "nat_gateway":
                did = "eni:" + e["NetworkInterfaceId"]
                ips = [ip for ip in ips if self.own(vpc, ip, did)]
                self.ir["devices"].append({"id": did, "name": desc or did, "kind": "opaque", "subnet": sid, "ips": ips})
                if itype in ("gateway_load_balancer_endpoint", "vpc_endpoint"):
                    for ep in r.get("vpc_endpoints") or []:
                        if e["NetworkInterfaceId"] in (ep.get("NetworkInterfaceIds") or []):
                            vpce_eni[ep["VpcEndpointId"]] = did
                continue
            eid = "eni:" + e["NetworkInterfaceId"]
            ips = [ip for ip in ips if self.own(vpc, ip, eid)]
            if not ips:
                continue
            fid = self.sg_filter(eid, [g["GroupId"] for g in e.get("Groups") or []])
            att = e.get("Attachment") or {}
            self.ir["endpoints"].append({"id": eid, "name": desc or e["NetworkInterfaceId"], "subnet": sid, "ips": ips,
                                         "in": [fid + "#in"], "out": [fid + "#out"],
                                         "asset": att.get("InstanceId") or (desc or None)})
            self.public_for(e, f"endpoint:{eid}")

        self.load_balancers(r, lb_nodes, inst_eni, subnets)
        self.routing(r, subnets, vpcs, vpce_eni)
        for res in get("instances"):
            for i in res.get("Instances") or []:
                self.ir["assets"].append({"id": i["InstanceId"], "name": tag_name(i, i["InstanceId"]),
                                          "type": "AWS::EC2::Instance", "size": i.get("InstanceType"),
                                          "image": {"id": i.get("ImageId")},
                                          "tags": {t["Key"]: t["Value"] for t in i.get("Tags") or []}})
        self.sagemaker(r)
        if get("network_firewalls"):
            self.warn("AWS Network Firewall is in use; paths through its endpoints are marked unknown in this version")

    def sagemaker(self, r):
        """SageMaker notebooks and Studio domains whose internet access bypasses the VPC's own controls."""
        managed = self.ir.setdefault("managed", [])
        for n in r.get("sagemaker_notebooks") or []:
            if not isinstance(n, dict) or not n.get("NotebookInstanceName"):
                continue
            direct = str(n.get("DirectInternetAccess", "Enabled")).lower() == "enabled"
            managed.append({"name": n["NotebookInstanceName"], "service": "SageMaker notebook instance",
                            "id": n.get("NotebookInstanceArn") or n["NotebookInstanceName"],
                            "public": "open" if direct else "private",
                            "from": "the internet, through SageMaker's own network (not your VPC)" if direct else "your VPC only",
                            "reasons": ["DirectInternetAccess is Enabled: the notebook talks to the internet outside your "
                                        "security groups, NACLs and route tables" if direct else
                                        "DirectInternetAccess is Disabled: traffic stays in your VPC"]})
        for dmn in r.get("sagemaker_domains") or []:
            if not isinstance(dmn, dict) or not dmn.get("DomainId"):
                continue
            public = dmn.get("AppNetworkAccessType", "PublicInternetOnly") == "PublicInternetOnly"
            managed.append({"name": dmn.get("DomainName") or dmn["DomainId"], "service": "SageMaker Studio domain",
                            "id": dmn.get("DomainArn") or dmn["DomainId"], "public": "open" if public else "private",
                            "from": "the internet, through SageMaker's own network (not your VPC)" if public else "your VPC only",
                            "reasons": ["AppNetworkAccessType is PublicInternetOnly: Studio apps use SageMaker's internet "
                                        "access, outside your VPC's controls" if public else "AppNetworkAccessType is VpcOnly"]})

    @staticmethod
    def eni_ips(e):
        ips = [p["PrivateIpAddress"] for p in e.get("PrivateIpAddresses") or [] if p.get("PrivateIpAddress")]
        if not ips and e.get("PrivateIpAddress"):
            ips = [e["PrivateIpAddress"]]
        ips += [p["Ipv6Address"] for p in e.get("Ipv6Addresses") or [] if p.get("Ipv6Address")]
        return ips

    def public_for(self, e, attached):
        for p in e.get("PrivateIpAddresses") or []:
            pub = (p.get("Association") or {}).get("PublicIp")
            if pub:
                rec = {"ip": pub, "name": pub, "attached": attached}
                if attached.startswith("endpoint:"):
                    rec["private_ip"] = p["PrivateIpAddress"]
                self.ir["public_ips"].append(rec)
        for p in e.get("Ipv6Addresses") or []:  # global IPv6 addresses are public as they are
            a = p.get("Ipv6Address")
            if a and ipaddress.ip_address(a) in ipaddress.ip_network("2000::/3"):
                rec = {"ip": a, "name": a, "attached": attached}
                if attached.startswith("endpoint:"):
                    rec["private_ip"] = a
                self.ir["public_ips"].append(rec)

    # ---- security groups ----------------------------------------------------------------------
    def sg_rules(self, gid, egress):
        g = self.sgs.get(gid)
        if g is None:
            self.warn(f"security group {gid} is referenced but not in the export; it allows nothing here")
            return []
        out = []
        for k, p in enumerate(g.get("IpPermissionsEgress" if egress else "IpPermissions") or []):
            proto = PROTO.get(str(p.get("IpProtocol")))
            if proto is None:
                continue
            addrs = [x["CidrIp"] for x in p.get("IpRanges") or []] + [x["CidrIpv6"] for x in p.get("Ipv6Ranges") or []]
            for pl in p.get("PrefixListIds") or []:
                if pl["PrefixListId"] in self.plists:
                    addrs += self.plists[pl["PrefixListId"]]
                else:
                    self.warn(f"{gid}: prefix list {pl['PrefixListId']} not in export (AWS-managed lists such as "
                              "S3 are not exported); that part of the rule is left out")
            for pair in p.get("UserIdGroupPairs") or []:
                addrs += [ip + ("/128" if ":" in ip else "/32") for ip in self.sg_members.get(pair.get("GroupId"), [])]
            if not addrs:
                continue
            pr = "*" if proto == "*" else ports(p.get("FromPort"), p.get("ToPort"))
            if pr == []:
                continue
            out.append({"id": f"{gid}/{'out' if egress else 'in'}{k}", "priority": 0, "action": "allow", "proto": proto,
                        ("dst" if egress else "src"): addrs, "dport": pr})
        return out

    def sg_filter(self, owner, groups):
        fid = "sg:" + owner
        for egress in (False, True):
            rules = [x for g in groups for x in self.sg_rules(g, egress)]
            self.ir["filters"].append({"id": f"{fid}#{'out' if egress else 'in'}", "name": "security groups " + ", ".join(groups),
                                       "mode": "union", "default": "deny", "rules": rules})
        return fid

    # ---- load balancers -----------------------------------------------------------------------
    def load_balancers(self, r, nodes, inst_eni, subnets):
        tgs = {t["TargetGroupArn"]: t for t in r.get("target_groups") or []}
        for lb in r.get("load_balancers") or []:
            kind = lb.get("Type")
            arn = lb["LoadBalancerArn"]
            key = arn.split(":loadbalancer/")[-1]
            my_nodes = [n for n in nodes.get(key, []) if n.get("SubnetId") in subnets]
            if not my_nodes:
                self.warn(f"load balancer {lb.get('LoadBalancerName')}: its network interfaces are not in the export")
                continue
            vpc = lb.get("VpcId")
            did = "lb:" + lb.get("LoadBalancerName", key)
            if kind == "gateway":
                self.warn(f"gateway load balancer {lb.get('LoadBalancerName')} is marked unknown in this version")
            ips = [ip for n in my_nodes for ip in self.eni_ips(n) if self.own(vpc, ip, did)]
            rules = []
            for ls in lb.get("Listeners") or []:
                proto = {"HTTP": "tcp", "HTTPS": "tcp", "TCP": "tcp", "TLS": "tcp", "UDP": "udp", "TCP_UDP": "*"}.get(ls.get("Protocol"), "tcp")
                arns = []
                for act in (ls.get("DefaultActions") or []) + [a for ru in ls.get("Rules") or [] for a in ru.get("Actions") or []]:
                    if act.get("TargetGroupArn"):
                        arns.append(act["TargetGroupArn"])
                    for t in ((act.get("ForwardConfig") or {}).get("TargetGroups")) or []:
                        arns.append(t["TargetGroupArn"])
                for tga in dict.fromkeys(arns):
                    tg = tgs.get(tga)
                    if tg is None:
                        continue
                    to = []
                    for th in tg.get("Targets") or []:
                        t = th.get("Target") or {}
                        if tg.get("TargetType") == "instance":
                            e = inst_eni.get(t.get("Id"))
                            ip = (self.eni_ips(e) or [None])[0] if e else None
                        elif tg.get("TargetType") == "ip":
                            ip = t.get("Id")
                        else:
                            self.warn(f"{did}: {tg.get('TargetType')} targets are not followed")
                            ip = None
                        if ip:
                            to.append({"ip": ip, "port": int(t.get("Port") or tg.get("Port") or ls["Port"])})
                    if not to:
                        continue
                    attrs = {a["Key"]: a["Value"] for a in tg.get("Attributes") or []}
                    if kind == "application":
                        snat = True
                    else:
                        pres = attrs.get("preserve_client_ip.enabled")
                        if pres is None:
                            pres = "false" if tg.get("TargetType") == "ip" and tg.get("Protocol") in ("TCP", "TLS") else "true"
                        snat = pres != "true"
                    rules.append({"id": f"{ls.get('Port')}->{tg.get('TargetGroupName', tga)}",
                                  "match": {"proto": proto, "dport": [[int(ls["Port"]), int(ls["Port"])]]},
                                  "to": to, "snat": snat})
            sgs = lb.get("SecurityGroups") or []
            dev = {"id": did, "name": lb.get("LoadBalancerName"), "subnet": my_nodes[0]["SubnetId"], "ips": ips,
                   "rules": rules, "in": [], "out": []}
            if kind == "application":
                dev.update(kind="proxy", stateful=True)
            elif kind == "network":
                dev.update(kind="lb", stateful=False, reply="platform")
            else:
                dev.update(kind="opaque")
            if sgs:
                fid = self.sg_filter(did, sgs)
                dev["in"], dev["out"] = [fid + "#in"], [fid + "#out"]
            self.ir["devices"].append(dev)
            if lb.get("Scheme") == "internet-facing":
                for n in my_nodes:
                    self.public_for(n, f"device:{did}")

    # ---- routing ------------------------------------------------------------------------------
    def routing(self, r, subnets, vpcs, vpce_eni):
        # TGW: one router per TGW route table; a VPC's routes to the TGW go to the table its attachment uses
        att_vpc = {}
        for a in r.get("tgw_attachments") or []:
            if a.get("ResourceType") == "vpc" and a.get("State") in ("available", None):
                att_vpc[a["TransitGatewayAttachmentId"]] = a["ResourceId"]
        tgw_vpcs = {}
        for a in r.get("tgw_attachments") or []:
            if a.get("ResourceType") == "vpc":
                tgw_vpcs.setdefault(a["TransitGatewayId"], set()).add(a["ResourceId"])
        assoc = {}
        for t in r.get("tgw_route_tables") or []:
            tid = t["TransitGatewayRouteTableId"]
            routes = []
            for k, ro in enumerate(t.get("Routes") or []):
                dests = [ro["DestinationCidrBlock"]] if ro.get("DestinationCidrBlock") else self.plists.get(ro.get("PrefixListId"), [])
                atts = ro.get("TransitGatewayAttachments") or []
                if ro.get("State") == "blackhole" or ro.get("Type") == "blackhole" or not atts:
                    nxt = "none"
                elif atts[0].get("ResourceType") == "vpc" and atts[0].get("ResourceId") in vpcs:
                    nxt = "network:" + atts[0]["ResourceId"]
                else:
                    nxt = "gateway"
                for d in dests:
                    routes.append({"id": f"{d}->{nxt}", "prefix": d, "priority": 0, "next": nxt})
            self.ir["route_tables"].append({"id": "tgwrt:" + tid, "routes": routes})
            nets = sorted(v for v in tgw_vpcs.get(t.get("TransitGatewayId"), set()) if v in vpcs)
            self.ir["routers"].append({"id": tid, "route_table": "tgwrt:" + tid, "networks": nets})
            for a in t.get("Associations") or []:
                if a.get("ResourceType") == "vpc":
                    assoc[(t.get("TransitGatewayId"), a["ResourceId"])] = tid

        peer_ok = set()
        for p in r.get("peerings") or []:
            if (p.get("Status") or {}).get("Code") != "active":
                continue
            a, b = (p.get("RequesterVpcInfo") or {}).get("VpcId"), (p.get("AccepterVpcInfo") or {}).get("VpcId")
            if a in vpcs and b in vpcs:
                self.ir["links"].append({"id": p["VpcPeeringConnectionId"], "a": a, "b": b,
                                         "a_to_b": {"accept": True, "forwarded": False},
                                         "b_to_a": {"accept": True, "forwarded": False}})
                peer_ok.add(p["VpcPeeringConnectionId"])
            else:
                self.warn(f"peering {p['VpcPeeringConnectionId']} goes to a VPC outside the export; not followed")

        for rt in r.get("route_tables") or []:
            vpc = rt.get("VpcId")
            tid = rt["RouteTableId"]
            routes = []
            for ro in rt.get("Routes") or []:
                dests = [x for x in (ro.get("DestinationCidrBlock"), ro.get("DestinationIpv6CidrBlock")) if x]
                if ro.get("DestinationPrefixListId"):
                    dests += self.plists.get(ro["DestinationPrefixListId"], [])
                nxt = self.target(ro, vpc, assoc, peer_ok, vpce_eni)
                for d in dests:
                    routes.append({"id": f"{d}->{self.target_name(ro)}", "prefix": d, "priority": 0, "next": nxt})
            self.ir["route_tables"].append({"id": tid, "name": tag_name(rt, tid), "routes": routes})
            for a in rt.get("Associations") or []:
                if a.get("GatewayId"):
                    self.warn(f"route table {tid} is an edge (ingress routing) table on {a['GatewayId']}; "
                              "ingress routing is not modelled in this version")
                if a.get("Main"):
                    for s in subnets.values():
                        if s["network"] == vpc and s["route_table"] is None:
                            s["route_table"] = tid
                elif a.get("SubnetId") in subnets:
                    subnets[a["SubnetId"]]["route_table"] = tid
        # explicit associations must win over the main table even if the main table came first
        for rt in r.get("route_tables") or []:
            for a in rt.get("Associations") or []:
                if not a.get("Main") and a.get("SubnetId") in subnets:
                    subnets[a["SubnetId"]]["route_table"] = rt["RouteTableId"]

    @staticmethod
    def target_name(ro):
        for k in ("GatewayId", "NatGatewayId", "TransitGatewayId", "VpcPeeringConnectionId", "NetworkInterfaceId",
                  "InstanceId", "VpcEndpointId", "EgressOnlyInternetGatewayId", "CarrierGatewayId", "LocalGatewayId",
                  "CoreNetworkArn"):
            if ro.get(k):
                return ro[k]
        return "?"

    def target(self, ro, vpc, assoc, peer_ok, vpce_eni):
        if ro.get("State") == "blackhole":
            return "none"
        g = ro.get("GatewayId") or ""
        if g == "local":
            return "local"
        if g.startswith("igw-"):
            return "internet"
        if g.startswith("vgw-"):
            return "gateway"
        if g.startswith("vpce-") or ro.get("VpcEndpointId"):
            did = vpce_eni.get(g or ro.get("VpcEndpointId"))
            return f"device:{did}" if did else "gateway"
        if ro.get("NatGatewayId") or ro.get("EgressOnlyInternetGatewayId"):
            return "nat"  # outbound-only: lets connections out; a reply to an inbound connection sent here is lost
        if ro.get("TransitGatewayId"):
            t = assoc.get((ro["TransitGatewayId"], vpc))
            return f"router:{t}" if t else "gateway"
        if ro.get("VpcPeeringConnectionId"):
            return f"link:{ro['VpcPeeringConnectionId']}" if ro["VpcPeeringConnectionId"] in peer_ok else "none"
        if ro.get("NetworkInterfaceId"):
            return "device:eni:" + ro["NetworkInterfaceId"]
        return "gateway"


@guarded
def convert(data):
    a = Aws(data)
    ir = a.build()
    known = {"device": {d["id"] for d in ir["devices"]}, "link": {x["id"] for x in ir["links"]},
             "router": {x["id"] for x in ir["routers"]}, "network": {x["id"] for x in ir["networks"]}}
    for t in ir["route_tables"]:
        for ro in t["routes"]:
            kind, _, ref = ro["next"].partition(":")
            if kind in known and ref not in known[kind]:
                a.warn(f"route {ro['id']} in {t['id']} points to {ref}, which is not in the export; treated as unknown")
                ro["next"] = "gateway"
    ir["warnings"] = a.warnings
    return ir, a.warnings


@guarded
def convert_folder(path):
    f = path if os.path.isfile(path) else os.path.join(path, "aws.json")
    with open(f, encoding="utf-8-sig") as fh:
        return convert(json.load(fh))
