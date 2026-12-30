"""Terraform plan or state JSON -> the same export shapes the AWS, Azure and Google Cloud translators read.

    terraform plan -out tf.plan && terraform show -json tf.plan > plan.json      (before deployment)
    terraform show -json > state.json                                            (what is deployed)

Every gate rule is then applied by the normal cloud translator, so a plan is judged exactly like a live
export. Values Terraform only knows after apply (IDs, private and public addresses) are followed through
the plan's own references; addresses that are still unknown get clearly marked placeholders, and the
report says so. Resources outside the list below are ignored with a warning (counted per type).
"""
import ipaddress
import json
import re

from . import CollectError, guarded

PLACEHOLDER_PUBLIC = ipaddress.ip_network("198.18.0.0/15")  # benchmark range: never a real customer address
SKIP_PREFIX = ("var.", "local.", "each.", "count.", "data.", "path.", "self.", "terraform.")
NET_TYPES_AWS = {
    "aws_vpc", "aws_subnet", "aws_internet_gateway", "aws_egress_only_internet_gateway", "aws_nat_gateway",
    "aws_route_table", "aws_route", "aws_route_table_association", "aws_main_route_table_association",
    "aws_default_route_table", "aws_security_group", "aws_default_security_group", "aws_security_group_rule",
    "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule", "aws_network_acl",
    "aws_default_network_acl", "aws_network_acl_rule", "aws_network_acl_association", "aws_instance", "aws_eip",
    "aws_eip_association", "aws_lb", "aws_alb", "aws_lb_listener", "aws_alb_listener", "aws_lb_target_group",
    "aws_alb_target_group", "aws_lb_target_group_attachment", "aws_alb_target_group_attachment",
    "aws_vpc_peering_connection", "aws_sagemaker_notebook_instance"}
NET_TYPES_AZ = {
    "azurerm_virtual_network", "azurerm_subnet", "azurerm_network_security_group", "azurerm_network_security_rule",
    "azurerm_subnet_network_security_group_association", "azurerm_network_interface",
    "azurerm_network_interface_security_group_association", "azurerm_public_ip", "azurerm_route_table",
    "azurerm_route", "azurerm_subnet_route_table_association", "azurerm_linux_virtual_machine",
    "azurerm_windows_virtual_machine", "azurerm_virtual_machine", "azurerm_virtual_network_peering",
    "azurerm_nat_gateway", "azurerm_subnet_nat_gateway_association", "azurerm_cognitive_account",
    "azurerm_search_service", "azurerm_resource_group"}
NET_TYPES_GCP = {
    "google_compute_network", "google_compute_subnetwork", "google_compute_firewall", "google_compute_instance",
    "google_compute_route", "google_compute_router", "google_compute_router_nat", "google_compute_network_peering",
    "google_compute_address"}
AWS_ID_PREFIX = {"aws_internet_gateway": "igw-", "aws_vpn_gateway": "vgw-", "aws_vpc_endpoint": "vpce-",
                 "aws_nat_gateway": "nat-", "aws_egress_only_internet_gateway": "eigw-",
                 "aws_vpc_peering_connection": "pcx-", "aws_security_group": "sg-", "aws_route_table": "rtb-"}


class Res:
    __slots__ = ("address", "base", "module", "type", "name", "index", "values", "id")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))


def is_terraform(data):
    return isinstance(data, dict) and "format_version" in data and (
        "planned_values" in data or "values" in data or "resource_changes" in data)


class Doc:
    """The resources of one plan/state document, with reference lookup."""

    def __init__(self, doc):
        self.warnings = []
        self.plan = "planned_values" in doc
        root = ((doc.get("planned_values") or doc.get("values") or {}).get("root_module")) or {}
        self.cfg, self.calls, self.outputs = {}, {}, {}
        self._cfg((doc.get("configuration") or {}).get("root_module") or {}, "")
        self.items = []
        self._walk(root)
        self.by_addr = {r.address: r for r in self.items}
        self.by_base = {}
        for r in self.items:
            self.by_base.setdefault(r.base, []).append(r)
            rid = r.values.get("id")
            r.id = rid if isinstance(rid, str) and rid else AWS_ID_PREFIX.get(r.type, "") + "tf:" + r.address
        self.unknown_used = False

    def _cfg(self, mod, prefix):
        for r in mod.get("resources") or []:
            if isinstance(r, dict) and r.get("address"):
                self.cfg[prefix + r["address"]] = r.get("expressions") or {}
        for name, call in (mod.get("module_calls") or {}).items():
            if isinstance(call, dict):
                key = f"{prefix}module.{name}"
                self.calls[key] = call.get("expressions") or {}
                self.outputs[key] = (call.get("module") or {}).get("outputs") or {}
                self._cfg(call.get("module") or {}, key + ".")

    def _walk(self, mod):
        for r in mod.get("resources") or []:
            if not isinstance(r, dict) or r.get("mode", "managed") != "managed" or not r.get("type"):
                continue
            addr = str(r.get("address"))
            base = re.sub(r"\[[^\]]*\]", "", addr)
            tail = f"{r['type']}.{r.get('name')}"
            module = base[: -len(tail)] if base.endswith(tail) else ""
            self.items.append(Res(address=addr, base=base, module=module, type=r["type"], name=r.get("name"),
                                  index=r.get("index"), values=r.get("values") or {}))
        for child in mod.get("child_modules") or []:
            if isinstance(child, dict):
                self._walk(child)

    def of(self, *types):
        return [r for r in self.items if r.type in types]

    # ---- references -------------------------------------------------------------------------------
    def _expr(self, r, path):
        e = self.cfg.get(re.sub(r"\[[^\]]*\]", "", r.address))
        for k in path:
            if isinstance(e, list):
                e = e[k] if isinstance(k, int) and k < len(e) else (e[0] if e and isinstance(k, int) else None)
            elif isinstance(e, dict):
                e = e.get(k)
            else:
                return None
        return e

    def targets(self, r, *path):
        """Resources an attribute refers to, in the plan's own configuration."""
        e = self._expr(r, path)
        refs = (e or {}).get("references") if isinstance(e, dict) else None
        return self._hits(refs or [], r.module, r.index, 0)

    def _hits(self, refs, module, index, depth):
        out = []
        for ref in refs:
            if not isinstance(ref, str) or depth > 8:
                continue
            if ref.startswith("var.") and module:  # a module input: follow it to what the caller passed in
                call = module.rstrip(".")
                parent = call[:call.rfind("module.")]
                e = self.calls.get(call, {}).get(ref.split(".")[1])
                out += [h for h in self._hits((e or {}).get("references") or [], parent, index, depth + 1) if h not in out]
                continue
            if ref.startswith("module."):  # a module output: follow the output's own expression
                parts = ref.split(".")
                if len(parts) >= 3:
                    call = module + "module." + parts[1]
                    e = (self.outputs.get(call, {}).get(parts[2]) or {}).get("expression") or {}
                    out += [h for h in self._hits(e.get("references") or [], call + ".", index, depth + 1) if h not in out]
                continue
            if ref.startswith(SKIP_PREFIX):
                continue
            full = module + ref
            parts = full.split(".")
            for n in range(len(parts), 1, -1):
                cand = ".".join(parts[:n])
                hit = self.by_addr.get(cand) or None
                if hit is None and cand in self.by_base:
                    same = [x for x in self.by_base[cand] if x.index == index]
                    hit = (same or self.by_base[cand])[0]
                if hit is not None:
                    if hit not in out:
                        out.append(hit)
                    break
        return out

    def ref(self, r, value, *path):
        """A known value, else the id of the resource the attribute refers to, else None."""
        if isinstance(value, str) and value:
            return value
        t = self.targets(r, *path)
        return t[0].id if t else None

    def refs(self, r, values, *path):
        """A list attribute: known items, plus ids of referenced resources for the unknown part."""
        known = [v for v in values or [] if isinstance(v, str) and v]
        if known:
            return known
        return [t.id for t in self.targets(r, *path)]


def _attr(r, *path, default=None):
    v = r.values
    for k in path:
        if isinstance(v, dict):
            v = v.get(k)
        elif isinstance(v, list) and isinstance(k, int) and k < len(v):
            v = v[k]
        else:
            return default
    return default if v is None else v


class Addresses:
    """Placeholder addresses for what Terraform only knows after apply."""

    def __init__(self):
        self.used = set()
        self.public = PLACEHOLDER_PUBLIC.hosts()
        self.count = 0

    def private(self, cidr):
        if not isinstance(cidr, str):
            return None
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except (ValueError, TypeError):
            return None
        for k, ip in enumerate(net.hosts()):
            if k < 9:  # clouds keep the first addresses of a subnet for themselves
                continue
            if str(ip) not in self.used:
                self.used.add(str(ip))
                self.count += 1
                return str(ip)
        return None

    def pub(self):
        self.count += 1
        return str(next(self.public))


# ==== AWS ===========================================================================================
PROTO_NUM = {"tcp": "6", "udp": "17", "icmp": "1", "-1": "-1", "all": "-1", "6": "6", "17": "17", "1": "1"}


def _sg_perm(proto, lo, hi, cidrs=(), cidrs6=(), groups=()):
    p = str(proto).lower()
    p = "-1" if p in ("-1", "all") else ("tcp" if p in ("tcp", "6") else "udp" if p in ("udp", "17") else p)
    perm = {"IpProtocol": p, "IpRanges": [{"CidrIp": c} for c in cidrs if c],
            "Ipv6Ranges": [{"CidrIpv6": c} for c in cidrs6 if c], "UserIdGroupPairs": [{"GroupId": g} for g in groups if g]}
    if p != "-1":
        perm["FromPort"], perm["ToPort"] = int(lo or 0), int(hi or 0)
    return perm


def aws(d, addrs):
    out = {k: [] for k in ("vpcs", "subnets", "route_tables", "network_acls", "security_groups", "network_interfaces",
                           "load_balancers", "target_groups", "peerings")}
    out["instances"] = [{"Instances": []}]
    vpcs = {}
    for r in d.of("aws_vpc"):
        v = {"VpcId": r.id, "CidrBlock": _attr(r, "cidr_block", default="")}
        if _attr(r, "ipv6_cidr_block"):
            v["Ipv6CidrBlockAssociationSet"] = [{"Ipv6CidrBlock": _attr(r, "ipv6_cidr_block")}]
        vpcs[r.id] = v
        out["vpcs"].append(v)
    subs = {}
    for r in d.of("aws_subnet"):
        s = {"SubnetId": r.id, "VpcId": d.ref(r, _attr(r, "vpc_id"), "vpc_id"), "CidrBlock": _attr(r, "cidr_block"),
             "MapPublicIpOnLaunch": bool(_attr(r, "map_public_ip_on_launch", default=False)),
             "Tags": [{"Key": k, "Value": v} for k, v in (_attr(r, "tags", default={}) or {}).items()]}
        if _attr(r, "ipv6_cidr_block"):
            s["Ipv6CidrBlockAssociationSet"] = [{"Ipv6CidrBlock": _attr(r, "ipv6_cidr_block")}]
        subs[r.id] = s
        out["subnets"].append(s)

    # route tables
    tables = {}

    def local_routes(vpc):
        v = vpcs.get(vpc) or {}
        rs = [{"DestinationCidrBlock": v["CidrBlock"], "GatewayId": "local"}] if v.get("CidrBlock") else []
        for c in v.get("Ipv6CidrBlockAssociationSet") or []:
            rs.append({"DestinationIpv6CidrBlock": c["Ipv6CidrBlock"], "GatewayId": "local"})
        return rs

    def route(r, ro, path):
        x = {}
        for tf, aws_key in (("cidr_block", "DestinationCidrBlock"), ("destination_cidr_block", "DestinationCidrBlock"),
                            ("ipv6_cidr_block", "DestinationIpv6CidrBlock"),
                            ("destination_ipv6_cidr_block", "DestinationIpv6CidrBlock")):
            if ro.get(tf):
                x[aws_key] = ro[tf]
        for tf, aws_key in (("gateway_id", "GatewayId"), ("nat_gateway_id", "NatGatewayId"),
                            ("transit_gateway_id", "TransitGatewayId"), ("vpc_peering_connection_id", "VpcPeeringConnectionId"),
                            ("network_interface_id", "NetworkInterfaceId"), ("egress_only_gateway_id", "EgressOnlyInternetGatewayId"),
                            ("vpc_endpoint_id", "VpcEndpointId")):
            if tf in ro or d._expr(r, path + (tf,)) is not None:
                val = d.ref(r, ro.get(tf), *path, tf)
                if val:
                    x[aws_key] = val
        return x if len(x) >= 2 else None

    for r in d.of("aws_route_table", "aws_default_route_table"):
        vpc = d.ref(r, _attr(r, "vpc_id"), "vpc_id")
        if r.type == "aws_default_route_table":
            vpc = vpc or next((t.values.get("vpc_id") for t in d.of("aws_vpc")
                               if t.id == d.ref(r, None, "default_route_table_id")), None)
        rt = {"RouteTableId": r.id, "VpcId": vpc, "Routes": local_routes(vpc), "Associations": []}
        if r.type == "aws_default_route_table":
            rt["Associations"].append({"Main": True})
            dv = [t for t in d.targets(r, "default_route_table_id") if t.type == "aws_vpc"]
            if dv:
                rt["VpcId"] = dv[0].id
                rt["Routes"] = local_routes(dv[0].id)
        for k, ro in enumerate(_attr(r, "route", default=[]) or []):
            x = route(r, ro, ("route", k))
            if x:
                rt["Routes"].append(x)
        tables[r.id] = rt
        out["route_tables"].append(rt)
    for r in d.of("aws_route"):
        t = tables.get(d.ref(r, _attr(r, "route_table_id"), "route_table_id"))
        x = route(r, r.values, ())
        if t is not None and x:
            t["Routes"].append(x)
    for r in d.of("aws_route_table_association"):
        t = tables.get(d.ref(r, _attr(r, "route_table_id"), "route_table_id"))
        sid = d.ref(r, _attr(r, "subnet_id"), "subnet_id")
        if t is not None and sid:
            t["Associations"].append({"SubnetId": sid})
    for r in d.of("aws_main_route_table_association"):
        t = tables.get(d.ref(r, _attr(r, "route_table_id"), "route_table_id"))
        if t is not None:
            t["Associations"].append({"Main": True})

    # network ACLs
    acls = {}
    for r in d.of("aws_network_acl", "aws_default_network_acl"):
        a = {"NetworkAclId": r.id, "Entries": [], "Associations": [{"SubnetId": s} for s in d.refs(r, _attr(r, "subnet_ids"), "subnet_ids")]}
        for egress, key in ((False, "ingress"), (True, "egress")):
            for e in _attr(r, key, default=[]) or []:
                a["Entries"].append(_acl_entry(e.get("rule_no"), e.get("protocol"), e.get("action"), egress,
                                               e.get("cidr_block"), e.get("ipv6_cidr_block"), e.get("from_port"), e.get("to_port")))
        acls[r.id] = a
        out["network_acls"].append(a)
    for r in d.of("aws_network_acl_rule"):
        a = acls.get(d.ref(r, _attr(r, "network_acl_id"), "network_acl_id"))
        if a is not None:
            v = r.values
            a["Entries"].append(_acl_entry(v.get("rule_number"), v.get("protocol"), v.get("rule_action"), bool(v.get("egress")),
                                           v.get("cidr_block"), v.get("ipv6_cidr_block"), v.get("from_port"), v.get("to_port")))
    for r in d.of("aws_network_acl_association"):
        a = acls.get(d.ref(r, _attr(r, "network_acl_id"), "network_acl_id"))
        sid = d.ref(r, _attr(r, "subnet_id"), "subnet_id")
        if a is not None and sid:
            a["Associations"].append({"SubnetId": sid})
    for a in acls.values():
        for egress in (False, True):
            a["Entries"].append({"RuleNumber": 32767, "Protocol": "-1", "RuleAction": "deny", "Egress": egress,
                                 "CidrBlock": "0.0.0.0/0"})

    # security groups
    sgs, default_sg = {}, {}
    for r in d.of("aws_security_group", "aws_default_security_group"):
        g = {"GroupId": r.id, "GroupName": _attr(r, "name", default=r.name), "VpcId": d.ref(r, _attr(r, "vpc_id"), "vpc_id"),
             "IpPermissions": [], "IpPermissionsEgress": []}
        for key, field in (("ingress", "IpPermissions"), ("egress", "IpPermissionsEgress")):
            for k, ru in enumerate(_attr(r, key, default=[]) or []):
                groups = d.refs(r, ru.get("security_groups"), key, k, "security_groups")
                if ru.get("self"):
                    groups.append(r.id)
                g[field].append(_sg_perm(ru.get("protocol"), ru.get("from_port"), ru.get("to_port"),
                                         ru.get("cidr_blocks") or [], ru.get("ipv6_cidr_blocks") or [], groups))
        sgs[r.id] = g
        if r.type == "aws_default_security_group":
            default_sg[g["VpcId"]] = r.id
        out["security_groups"].append(g)
    for r in d.of("aws_security_group_rule"):
        g = sgs.get(d.ref(r, _attr(r, "security_group_id"), "security_group_id"))
        if g is None:
            continue
        v = r.values
        groups = [x for x in [d.ref(r, v.get("source_security_group_id"), "source_security_group_id")] if x]
        if v.get("self"):
            groups.append(g["GroupId"])
        field = "IpPermissionsEgress" if v.get("type") == "egress" else "IpPermissions"
        g[field].append(_sg_perm(v.get("protocol"), v.get("from_port"), v.get("to_port"), v.get("cidr_blocks") or [],
                                 v.get("ipv6_cidr_blocks") or [], groups))
    for r in d.of("aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule"):
        g = sgs.get(d.ref(r, _attr(r, "security_group_id"), "security_group_id"))
        if g is None:
            continue
        v = r.values
        groups = [x for x in [d.ref(r, v.get("referenced_security_group_id"), "referenced_security_group_id")] if x]
        field = "IpPermissionsEgress" if r.type.endswith("egress_rule") else "IpPermissions"
        g[field].append(_sg_perm(v.get("ip_protocol"), v.get("from_port"), v.get("to_port"), [v.get("cidr_ipv4")],
                                 [v.get("cidr_ipv6")], groups))

    def vpc_default_sg(vpc):
        if vpc not in default_sg:  # AWS's own default group: members talk to each other, everything may go out
            gid = "sg-tf:default:" + str(vpc)
            g = {"GroupId": gid, "GroupName": "default", "VpcId": vpc,
                 "IpPermissions": [_sg_perm("-1", 0, 0, groups=[gid])],
                 "IpPermissionsEgress": [_sg_perm("-1", 0, 0, ["0.0.0.0/0"])]}
            out["security_groups"].append(g)
            default_sg[vpc] = gid
        return default_sg[vpc]

    # public addresses attached later by EIPs
    eip_for = {}
    for r in d.of("aws_eip"):
        target = d.ref(r, _attr(r, "instance"), "instance") or d.ref(r, _attr(r, "network_interface"), "network_interface")
        if target:
            eip_for[target] = _attr(r, "public_ip") or None
    for r in d.of("aws_eip_association"):
        target = d.ref(r, _attr(r, "instance_id"), "instance_id") or d.ref(r, _attr(r, "network_interface_id"), "network_interface_id")
        alloc = [t for t in d.targets(r, "allocation_id") if t.type == "aws_eip"]
        if target:
            eip_for[target] = (_attr(alloc[0], "public_ip") if alloc else None) or _attr(r, "public_ip") or None

    def eni(eid, sid, ip, groups, desc="", instance=None, public=None, itype="interface"):
        s = subs.get(sid) or {}
        e = {"NetworkInterfaceId": eid, "SubnetId": sid, "VpcId": s.get("VpcId"), "PrivateIpAddress": ip,
             "PrivateIpAddresses": [{"PrivateIpAddress": ip, "Primary": True}], "Groups": [{"GroupId": g} for g in groups],
             "Description": desc, "InterfaceType": itype}
        if public:
            e["PrivateIpAddresses"][0]["Association"] = {"PublicIp": public}
        if instance:
            e["Attachment"] = {"InstanceId": instance, "DeviceIndex": 0}
        out["network_interfaces"].append(e)
        return e

    for r in d.of("aws_instance", "aws_sagemaker_notebook_instance"):
        sid = d.ref(r, _attr(r, "subnet_id"), "subnet_id")
        if sid not in subs:
            d.warnings.append(f"{r.address}: subnet not in the plan; left out")
            continue
        ip = _attr(r, "private_ip") or addrs.private(subs[sid].get("CidrBlock"))
        if not _attr(r, "private_ip"):
            d.unknown_used = True
        groups = d.refs(r, _attr(r, "vpc_security_group_ids"), "vpc_security_group_ids") \
            or d.refs(r, _attr(r, "security_groups"), "security_groups") or [vpc_default_sg(subs[sid].get("VpcId"))]
        public = None
        if r.type == "aws_instance":
            want = _attr(r, "associate_public_ip_address")
            if want is None:
                want = subs[sid].get("MapPublicIpOnLaunch")
            if r.id in eip_for:
                public = eip_for[r.id] or addrs.pub()
            elif want:
                public = _attr(r, "public_ip") or addrs.pub()
            if public and not (_attr(r, "public_ip") or eip_for.get(r.id)):
                d.unknown_used = True
            tags = _attr(r, "tags", default={}) or {}
            out["instances"][0]["Instances"].append({
                "InstanceId": r.id, "InstanceType": _attr(r, "instance_type"), "ImageId": _attr(r, "ami"),
                "Tags": [{"Key": "Name", "Value": tags.get("Name") or r.name}] + [{"Key": k, "Value": v} for k, v in tags.items() if k != "Name"]})
            eni("eni-tf:" + r.address, sid, ip, groups, desc=tags.get("Name") or r.name, instance=r.id, public=public)
        else:  # SageMaker notebook in a VPC subnet: an AI tool; DirectInternetAccess decides its way out
            out["instances"][0]["Instances"].append({
                "InstanceId": r.id, "InstanceType": "sagemaker-notebook-" + str(_attr(r, "instance_type", default="")),
                "Tags": [{"Key": "Name", "Value": _attr(r, "name", default=r.name)}, {"Key": "service", "Value": "sagemaker notebook"}]})
            eni("eni-tf:" + r.address, sid, ip, groups, desc=_attr(r, "name", default=r.name), instance=r.id)

    # load balancers
    tgs = {}
    for r in d.of("aws_lb_target_group", "aws_alb_target_group"):
        tg = {"TargetGroupArn": r.id, "TargetGroupName": _attr(r, "name", default=r.name),
              "TargetType": _attr(r, "target_type", default="instance"), "Protocol": _attr(r, "protocol", default="HTTP"),
              "Port": _attr(r, "port", default=80), "Targets": []}
        tgs[r.id] = tg
        out["target_groups"].append(tg)
    for r in d.of("aws_lb_target_group_attachment", "aws_alb_target_group_attachment"):
        tg = tgs.get(d.ref(r, _attr(r, "target_group_arn"), "target_group_arn"))
        target = d.ref(r, _attr(r, "target_id"), "target_id")
        if tg is not None and target:
            if tg["TargetType"] == "ip":
                inst = next((e for e in out["network_interfaces"] if (e.get("Attachment") or {}).get("InstanceId") == target), None)
                target = inst["PrivateIpAddress"] if inst and not _ip_like(target) else target
            tg["Targets"].append({"Target": {"Id": target, "Port": _attr(r, "port", default=tg["Port"])}})
    lbs = {}
    for r in d.of("aws_lb", "aws_alb"):
        kind = {"network": "net", "gateway": "gwy"}.get(_attr(r, "load_balancer_type", default="application"), "app")
        name = _attr(r, "name", default=r.name) or r.name
        arn = f"arn:aws:elasticloadbalancing:tf:0:loadbalancer/{kind}/{name}/tf"
        internal = bool(_attr(r, "internal", default=False))
        lb = {"LoadBalancerArn": arn, "LoadBalancerName": name,
              "Type": {"app": "application", "net": "network", "gwy": "gateway"}[kind],
              "Scheme": "internal" if internal else "internet-facing", "SecurityGroups": d.refs(r, _attr(r, "security_groups"), "security_groups"),
              "Listeners": []}
        sids = d.refs(r, _attr(r, "subnets"), "subnets") or [d.ref(r, m.get("subnet_id"), "subnet_mapping", k, "subnet_id")
                                                             for k, m in enumerate(_attr(r, "subnet_mapping", default=[]) or [])]
        for k, sid in enumerate(x for x in sids if x in subs):
            lb["VpcId"] = subs[sid].get("VpcId")
            eni(f"eni-tf-lb:{r.address}:{k}", sid, addrs.private(subs[sid].get("CidrBlock")), lb["SecurityGroups"],
                desc=f"ELB {kind}/{name}/tf", public=None if internal else addrs.pub())
            d.unknown_used = True
        lbs[r.id] = lb
        out["load_balancers"].append(lb)
    for r in d.of("aws_lb_listener", "aws_alb_listener"):
        lb = lbs.get(d.ref(r, _attr(r, "load_balancer_arn"), "load_balancer_arn"))
        if lb is None:
            continue
        acts = []
        for k, a in enumerate(_attr(r, "default_action", default=[]) or []):
            tg = d.ref(r, a.get("target_group_arn"), "default_action", k, "target_group_arn")
            acts.append({"Type": a.get("type", "forward"), "TargetGroupArn": tg})
        lb["Listeners"].append({"Port": _attr(r, "port", default=80), "Protocol": _attr(r, "protocol", default="HTTP"),
                                "DefaultActions": acts})

    for r in d.of("aws_vpc_peering_connection"):
        a, b = d.ref(r, _attr(r, "vpc_id"), "vpc_id"), d.ref(r, _attr(r, "peer_vpc_id"), "peer_vpc_id")
        out["peerings"].append({"VpcPeeringConnectionId": r.id, "Status": {"Code": "active"},
                                "RequesterVpcInfo": {"VpcId": a}, "AccepterVpcInfo": {"VpcId": b}})
    managed = []
    for r in d.of("aws_sagemaker_notebook_instance"):
        direct = str(_attr(r, "direct_internet_access", default="Enabled")).lower() == "enabled"
        managed.append({"name": _attr(r, "name", default=r.name), "service": "SageMaker notebook", "id": r.id,
                        "public": "open" if direct else "private", "from": "its own outbound internet access" if direct else "the VPC only",
                        "reasons": ["DirectInternetAccess is Enabled: the notebook can reach the internet directly, outside your VPC's controls"
                                    if direct else "DirectInternetAccess is Disabled: traffic goes through your VPC"]})
    return {"regions": {"terraform": out}}, managed


def _ip_like(x):
    try:
        ipaddress.ip_address(x)
        return True
    except (ValueError, TypeError):
        return False


def _acl_entry(num, proto, action, egress, cidr, cidr6, lo, hi):
    e = {"RuleNumber": int(num or 0), "Protocol": PROTO_NUM.get(str(proto).lower(), str(proto)),
         "RuleAction": str(action or "deny").lower(), "Egress": bool(egress)}
    if cidr:
        e["CidrBlock"] = cidr
    elif cidr6:
        e["Ipv6CidrBlock"] = cidr6
    else:
        e["CidrBlock"] = "0.0.0.0/0"
    if e["Protocol"] not in ("-1",):
        e["PortRange"] = {"From": int(lo or 0), "To": int(hi or 0)}
    return e


# ==== Azure =========================================================================================
def _arm(sub, rg, typ, name):
    return f"/subscriptions/{sub}/resourceGroups/{rg}/providers/{typ}/{name}"


def azure(d, addrs):
    sub = "00000000-0000-0000-0000-00000000tf00"
    res, ids = [], {}

    def aid(r, typ, name=None):
        rg = _attr(r, "resource_group_name", default="tf") or "tf"
        real = r.values.get("id")
        a = real if isinstance(real, str) and real.startswith("/subscriptions/") else _arm(sub, rg, typ, name or _attr(r, "name", default=r.name))
        ids[r.id] = a
        return a

    def arm_ref(r, value, *path):
        v = d.ref(r, value, *path)
        return ids.get(v, v)

    vnets, subnets, nsgs, rts, nics, pips = {}, {}, {}, {}, {}, {}
    for r in d.of("azurerm_virtual_network"):
        a = aid(r, "Microsoft.Network/virtualNetworks")
        v = {"id": a, "name": _attr(r, "name", default=r.name), "type": "Microsoft.Network/virtualNetworks",
             "properties": {"addressSpace": {"addressPrefixes": _attr(r, "address_space", default=[])},
                            "subnets": [], "virtualNetworkPeerings": []}}
        for s in _attr(r, "subnet", default=[]) or []:
            sid = f"{a}/subnets/{s.get('name')}"
            sp = {"id": sid, "name": s.get("name"), "properties": {"addressPrefix": s.get("address_prefix") or
                                                                  (s.get("address_prefixes") or [None])[0]}}
            if s.get("security_group"):
                sp["properties"]["networkSecurityGroup"] = {"id": s["security_group"]}
            v["properties"]["subnets"].append(sp)
            subnets[sid] = sp
        vnets[r.id] = v
        res.append(v)
    for r in d.of("azurerm_subnet"):
        vn_id = d.ref(r, _attr(r, "virtual_network_name"), "virtual_network_name")
        vnet = vnets.get(vn_id) or next((v for v in vnets.values() if v["name"] == _attr(r, "virtual_network_name")), None)
        if vnet is None:
            d.warnings.append(f"{r.address}: virtual network not in the plan; left out")
            continue
        sid = f"{vnet['id']}/subnets/{_attr(r, 'name', default=r.name)}"
        ids[r.id] = sid
        sp = {"id": sid, "name": _attr(r, "name", default=r.name),
              "properties": {"addressPrefixes": _attr(r, "address_prefixes", default=[])}}
        if _attr(r, "default_outbound_access_enabled") is False:
            sp["properties"]["defaultOutboundAccess"] = False
        vnet["properties"]["subnets"].append(sp)
        subnets[sid] = sp
    for r in d.of("azurerm_network_security_group"):
        a = aid(r, "Microsoft.Network/networkSecurityGroups")
        g = {"id": a, "name": _attr(r, "name", default=r.name), "type": "Microsoft.Network/networkSecurityGroups",
             "properties": {"securityRules": [_nsg_rule(x) for x in _attr(r, "security_rule", default=[]) or []]}}
        nsgs[a] = g
        res.append(g)
    for r in d.of("azurerm_network_security_rule"):
        g = nsgs.get(arm_ref(r, None, "network_security_group_name")) or next(
            (x for x in nsgs.values() if x["name"] == _attr(r, "network_security_group_name")), None)
        if g is not None:
            g["properties"]["securityRules"].append(_nsg_rule(r.values))
    for r in d.of("azurerm_subnet_network_security_group_association"):
        s = subnets.get(arm_ref(r, _attr(r, "subnet_id"), "subnet_id"))
        n = arm_ref(r, _attr(r, "network_security_group_id"), "network_security_group_id")
        if s is not None and n:
            s["properties"]["networkSecurityGroup"] = {"id": n}
    for r in d.of("azurerm_route_table"):
        a = aid(r, "Microsoft.Network/routeTables")
        t = {"id": a, "name": _attr(r, "name", default=r.name), "type": "Microsoft.Network/routeTables",
             "properties": {"routes": [_az_route(x) for x in _attr(r, "route", default=[]) or []]}}
        rts[a] = t
        res.append(t)
    for r in d.of("azurerm_route"):
        t = rts.get(arm_ref(r, None, "route_table_name")) or next(
            (x for x in rts.values() if x["name"] == _attr(r, "route_table_name")), None)
        if t is not None:
            t["properties"]["routes"].append(_az_route(r.values))
    for r in d.of("azurerm_subnet_route_table_association"):
        s = subnets.get(arm_ref(r, _attr(r, "subnet_id"), "subnet_id"))
        t = arm_ref(r, _attr(r, "route_table_id"), "route_table_id")
        if s is not None and t:
            s["properties"]["routeTable"] = {"id": t}
    for r in d.of("azurerm_nat_gateway"):
        aid(r, "Microsoft.Network/natGateways")
    for r in d.of("azurerm_subnet_nat_gateway_association"):
        s = subnets.get(arm_ref(r, _attr(r, "subnet_id"), "subnet_id"))
        if s is not None:
            s["properties"]["natGateway"] = {"id": arm_ref(r, _attr(r, "nat_gateway_id"), "nat_gateway_id") or "nat"}
    for r in d.of("azurerm_public_ip"):
        a = aid(r, "Microsoft.Network/publicIPAddresses")
        ip = _attr(r, "ip_address") or addrs.pub()
        if not _attr(r, "ip_address"):
            d.unknown_used = True
        p = {"id": a, "name": _attr(r, "name", default=r.name), "type": "Microsoft.Network/publicIPAddresses",
             "sku": {"name": _attr(r, "sku", default="Standard")}, "properties": {"ipAddress": ip}}
        pips[a] = p
        res.append(p)
    for r in d.of("azurerm_network_interface"):
        a = aid(r, "Microsoft.Network/networkInterfaces")
        confs = []
        for k, c in enumerate(_attr(r, "ip_configuration", default=[]) or []):
            sid = arm_ref(r, c.get("subnet_id"), "ip_configuration", k, "subnet_id")
            s = subnets.get(sid)
            ip = c.get("private_ip_address") or (addrs.private(_first_prefix(s)) if s else None)
            if not c.get("private_ip_address"):
                d.unknown_used = True
            cid = f"{a}/ipConfigurations/{c.get('name') or 'ipconfig' + str(k)}"
            conf = {"id": cid, "name": c.get("name"), "properties": {"privateIPAddress": ip, "subnet": {"id": sid}}}
            pid = arm_ref(r, c.get("public_ip_address_id"), "ip_configuration", k, "public_ip_address_id")
            if pid:
                conf["properties"]["publicIPAddress"] = {"id": pid}
                if pid in pips:
                    pips[pid]["properties"]["ipConfiguration"] = {"id": cid}
            confs.append(conf)
        n = {"id": a, "name": _attr(r, "name", default=r.name), "type": "Microsoft.Network/networkInterfaces",
             "properties": {"ipConfigurations": confs}}
        nics[a] = n
        res.append(n)
    for r in d.of("azurerm_network_interface_security_group_association"):
        n = nics.get(arm_ref(r, _attr(r, "network_interface_id"), "network_interface_id"))
        g = arm_ref(r, _attr(r, "network_security_group_id"), "network_security_group_id")
        if n is not None and g:
            n["properties"]["networkSecurityGroup"] = {"id": g}
    for r in d.of("azurerm_linux_virtual_machine", "azurerm_windows_virtual_machine", "azurerm_virtual_machine"):
        a = aid(r, "Microsoft.Compute/virtualMachines")
        nic_ids = [ids.get(x, x) for x in d.refs(r, _attr(r, "network_interface_ids"), "network_interface_ids")]
        res.append({"id": a, "name": _attr(r, "name", default=r.name), "type": "Microsoft.Compute/virtualMachines",
                    "tags": _attr(r, "tags", default={}) or {},
                    "properties": {"hardwareProfile": {"vmSize": _attr(r, "size") or _attr(r, "vm_size")},
                                   "storageProfile": {"imageReference": (_attr(r, "source_image_reference", 0, default={}) or {})},
                                   "networkProfile": {"networkInterfaces": [{"id": x} for x in nic_ids]}}})
        for x in nic_ids:
            if x in nics:
                nics[x]["properties"]["virtualMachine"] = {"id": a}
    for r in d.of("azurerm_virtual_network_peering"):
        local = vnets.get(d.ref(r, None, "virtual_network_name")) or next(
            (v for v in vnets.values() if v["name"] == _attr(r, "virtual_network_name")), None)
        remote = arm_ref(r, _attr(r, "remote_virtual_network_id"), "remote_virtual_network_id")
        if local is not None and remote:
            local["properties"]["virtualNetworkPeerings"].append({
                "name": _attr(r, "name", default=r.name),
                "properties": {"remoteVirtualNetwork": {"id": remote}, "peeringState": "Connected",
                               "allowVirtualNetworkAccess": _attr(r, "allow_virtual_network_access", default=True),
                               "allowForwardedTraffic": _attr(r, "allow_forwarded_traffic", default=False),
                               "useRemoteGateways": _attr(r, "use_remote_gateways", default=False)}})
    for r in d.of("azurerm_cognitive_account"):
        a = aid(r, "Microsoft.CognitiveServices/accounts")
        acl = (_attr(r, "network_acls", 0, default={}) or {})
        res.append({"id": a, "name": _attr(r, "name", default=r.name), "type": "Microsoft.CognitiveServices/accounts",
                    "kind": _attr(r, "kind"), "properties": {
                        "publicNetworkAccess": "Enabled" if _attr(r, "public_network_access_enabled", default=True) else "Disabled",
                        "disableLocalAuth": not _attr(r, "local_auth_enabled", default=True),
                        "networkAcls": {"defaultAction": acl.get("default_action", "Allow"),
                                        "ipRules": [{"value": x} for x in acl.get("ip_rules") or []]}}})
    for r in d.of("azurerm_search_service"):
        a = aid(r, "Microsoft.Search/searchServices")
        res.append({"id": a, "name": _attr(r, "name", default=r.name), "type": "Microsoft.Search/searchServices",
                    "properties": {"publicNetworkAccess": "enabled" if _attr(r, "public_network_access_enabled", default=True) else "disabled",
                                   "disableLocalAuth": not _attr(r, "local_authentication_enabled", default=True),
                                   "networkRuleSet": {"ipRules": [{"value": x} for x in _attr(r, "allowed_ips", default=[]) or []]}}})
    return res


def _first_prefix(s):
    p = s.get("properties") or {}
    return p.get("addressPrefix") or (p.get("addressPrefixes") or [None])[0]


def _nsg_rule(x):
    p = {"priority": x.get("priority"), "direction": x.get("direction"), "access": x.get("access"),
         "protocol": x.get("protocol"), "sourcePortRange": x.get("source_port_range"),
         "sourcePortRanges": x.get("source_port_ranges") or [], "destinationPortRange": x.get("destination_port_range"),
         "destinationPortRanges": x.get("destination_port_ranges") or [],
         "sourceAddressPrefix": x.get("source_address_prefix"), "sourceAddressPrefixes": x.get("source_address_prefixes") or [],
         "destinationAddressPrefix": x.get("destination_address_prefix"),
         "destinationAddressPrefixes": x.get("destination_address_prefixes") or []}
    return {"name": x.get("name"), "properties": {k: v for k, v in p.items() if v not in (None, "")}}


def _az_route(x):
    p = {"addressPrefix": x.get("address_prefix"), "nextHopType": x.get("next_hop_type")}
    if x.get("next_hop_in_ip_address"):
        p["nextHopIpAddress"] = x["next_hop_in_ip_address"]
    return {"name": x.get("name"), "properties": p}


# ==== Google Cloud ==================================================================================
def gcp(d, addrs):
    def link(project, kind, name, region=None):
        where = f"regions/{region}" if region else "global"
        return f"https://www.googleapis.com/compute/v1/projects/{project}/{where}/{kind}/{name}"

    proj = lambda r: _attr(r, "project") or "tf-project"  # noqa: E731
    nets, subs, ids = {}, {}, {}
    out = {"networks": [], "subnetworks": [], "instances": [], "firewalls": [], "routes": [], "routers": []}
    for r in d.of("google_compute_network"):
        sl = _attr(r, "self_link") or link(proj(r), "networks", _attr(r, "name", default=r.name))
        n = {"selfLink": sl, "name": _attr(r, "name", default=r.name), "peerings": []}
        nets[r.id] = n
        ids[r.id] = sl
        out["networks"].append(n)
        if _attr(r, "auto_create_subnetworks"):
            d.warnings.append(f"{r.address}: auto-mode network; its automatic subnets are not in the plan")
        if not _attr(r, "delete_default_routes_on_create", default=False):
            out["routes"].append({"name": f"default-route-{n['name']}", "network": sl, "destRange": "0.0.0.0/0",
                                  "priority": 1000, "nextHopGateway": "default-internet-gateway"})

    def gref(r, value, *path):
        v = d.ref(r, value, *path)
        if v in ids:
            return ids[v]
        return v if isinstance(v, str) and "/" in v else next((n["selfLink"] for n in nets.values() if n["name"] == v), v)

    for r in d.of("google_compute_subnetwork"):
        region = _attr(r, "region") or "tf-region"
        sl = _attr(r, "self_link") or link(proj(r), "subnetworks", _attr(r, "name", default=r.name), region)
        s = {"selfLink": sl, "name": _attr(r, "name", default=r.name), "network": gref(r, _attr(r, "network"), "network"),
             "ipCidrRange": _attr(r, "ip_cidr_range"), "region": f"regions/{region}",
             "secondaryIpRanges": [{"ipCidrRange": x.get("ip_cidr_range")} for x in _attr(r, "secondary_ip_range", default=[]) or []]}
        subs[r.id] = s
        ids[r.id] = sl
        out["subnetworks"].append(s)
    for r in d.of("google_compute_firewall"):
        if _attr(r, "disabled"):
            continue
        out["firewalls"].append({
            "name": _attr(r, "name", default=r.name), "network": gref(r, _attr(r, "network"), "network"),
            "direction": _attr(r, "direction", default="INGRESS"), "priority": _attr(r, "priority", default=1000),
            "sourceRanges": _attr(r, "source_ranges", default=[]) or [], "destinationRanges": _attr(r, "destination_ranges", default=[]) or [],
            "sourceTags": _attr(r, "source_tags", default=[]) or [], "targetTags": _attr(r, "target_tags", default=[]) or [],
            "sourceServiceAccounts": _attr(r, "source_service_accounts", default=[]) or [],
            "targetServiceAccounts": _attr(r, "target_service_accounts", default=[]) or [],
            "allowed": [{"IPProtocol": a.get("protocol"), "ports": a.get("ports") or []} for a in _attr(r, "allow", default=[]) or []],
            "denied": [{"IPProtocol": a.get("protocol"), "ports": a.get("ports") or []} for a in _attr(r, "deny", default=[]) or []]})
    for r in d.of("google_compute_route"):
        ro = {"name": _attr(r, "name", default=r.name), "network": gref(r, _attr(r, "network"), "network"),
              "destRange": _attr(r, "dest_range"), "priority": _attr(r, "priority", default=1000),
              "tags": _attr(r, "tags", default=[]) or []}
        if _attr(r, "next_hop_gateway"):
            ro["nextHopGateway"] = _attr(r, "next_hop_gateway")
        elif _attr(r, "next_hop_ip"):
            ro["nextHopIp"] = _attr(r, "next_hop_ip")
        elif _attr(r, "next_hop_instance") or d.targets(r, "next_hop_instance"):
            ro["nextHopInstance"] = d.ref(r, _attr(r, "next_hop_instance"), "next_hop_instance")
        elif _attr(r, "next_hop_ilb"):
            ro["nextHopIlb"] = _attr(r, "next_hop_ilb")
        else:
            ro["nextHopVpnTunnel"] = d.ref(r, _attr(r, "next_hop_vpn_tunnel"), "next_hop_vpn_tunnel") or "unknown"
        out["routes"].append(ro)
    routers = {}
    for r in d.of("google_compute_router"):
        rt = {"name": _attr(r, "name", default=r.name), "network": gref(r, _attr(r, "network"), "network"),
              "region": f"regions/{_attr(r, 'region') or 'tf-region'}", "nats": []}
        routers[r.id] = rt
        out["routers"].append(rt)
    for r in d.of("google_compute_router_nat"):
        rt = routers.get(d.ref(r, _attr(r, "router"), "router")) or next(
            (x for x in routers.values() if x["name"] == _attr(r, "router")), None)
        if rt is not None:
            rt["nats"].append({"name": _attr(r, "name", default=r.name),
                               "sourceSubnetworkIpRangesToNat": _attr(r, "source_subnetwork_ip_ranges_to_nat", default=""),
                               "subnetworks": [{"name": gref(r, x.get("name"), "subnetwork", k, "name")}
                                               for k, x in enumerate(_attr(r, "subnetwork", default=[]) or [])]})
    for r in d.of("google_compute_instance"):
        zone = _attr(r, "zone") or "tf-zone"
        name = _attr(r, "name", default=r.name)
        nics = []
        for k, ni in enumerate(_attr(r, "network_interface", default=[]) or []):
            sk = gref(r, ni.get("subnetwork"), "network_interface", k, "subnetwork")
            s = next((x for x in subs.values() if x["selfLink"] == sk or x["name"] == sk), None)
            if s is None:
                d.warnings.append(f"{r.address}: subnet not in the plan; left out")
                continue
            ip = ni.get("network_ip") or addrs.private(s["ipCidrRange"])
            if not ni.get("network_ip"):
                d.unknown_used = True
            nic = {"network": s["network"], "subnetwork": s["selfLink"], "networkIP": ip, "accessConfigs": []}
            for ac in ni.get("access_config") or []:
                nat = (ac or {}).get("nat_ip") or addrs.pub()
                if not (ac or {}).get("nat_ip"):
                    d.unknown_used = True
                nic["accessConfigs"].append({"name": "External NAT", "natIP": nat})
            nics.append(nic)
        out["instances"].append({
            "selfLink": link(proj(r), "instances", name).replace("/global/", f"/zones/{zone}/"), "name": name,
            "machineType": f"zones/{zone}/machineTypes/{_attr(r, 'machine_type')}", "networkInterfaces": nics,
            "tags": {"items": _attr(r, "tags", default=[]) or []}, "labels": _attr(r, "labels", default={}) or {},
            "serviceAccounts": [{"email": x.get("email")} for x in _attr(r, "service_account", default=[]) or [] if x.get("email")],
            "guestAccelerators": [{"acceleratorType": g.get("type"), "acceleratorCount": g.get("count")}
                                  for g in _attr(r, "guest_accelerator", default=[]) or []]})
    for r in d.of("google_compute_network_peering"):
        n = next((x for x in nets.values() if x["selfLink"] == gref(r, _attr(r, "network"), "network")), None)
        if n is not None:
            n["peerings"].append({"network": gref(r, _attr(r, "peer_network"), "peer_network"), "state": "ACTIVE"})
    return {"projects": {"terraform": out}, "source": "terraform"}


def split(doc):
    """Terraform JSON -> [(cloud, export data)], warnings."""
    d = Doc(doc)
    addrs = Addresses()
    seen = {}
    for r in d.items:
        seen[r.type] = seen.get(r.type, 0) + 1
    known = NET_TYPES_AWS | NET_TYPES_AZ | NET_TYPES_GCP
    parts, managed = [], []
    if any(t in NET_TYPES_AWS for t in seen):
        data, managed = aws(d, addrs)
        parts.append(("aws", data))
    if any(t in NET_TYPES_AZ for t in seen):
        parts.append(("azure", azure(d, addrs)))
    if any(t in NET_TYPES_GCP for t in seen):
        parts.append(("gcp", gcp(d, addrs)))
    if not parts:
        raise CollectError("no AWS, Azure or Google Cloud network resources in this Terraform file")
    warnings = list(d.warnings)
    other = sorted(t for t in seen if t not in known and t.split("_")[0] in ("aws", "azurerm", "google"))
    if other:
        warnings.append("Terraform resource types not read (no effect on network paths, or not supported yet): "
                        + ", ".join(other[:15]) + (f" (+{len(other) - 15} more)" if len(other) > 15 else ""))
    if d.unknown_used:
        warnings.append("this plan leaves some addresses to be chosen at deploy time; ReachSight used placeholders "
                        "(private: free addresses in the right subnet; public: 198.18.x.x) so the paths can be checked")
    return parts, managed, warnings


@guarded
def convert(doc):
    """-> (IR dict, warnings), merging the clouds the plan contains."""
    from . import aws as aws_t, azure as az_t, gcp as gcp_t
    parts, managed, warnings = split(doc)
    merged = None
    for cloud, data in parts:
        if cloud == "aws":
            ir, w = aws_t.convert(data)
        elif cloud == "azure":
            ir, w = az_t.convert(data)
        else:
            ir, w = gcp_t.convert(data)
        warnings += [f"{cloud}: {x}" for x in w] if len(parts) > 1 else list(w)
        if merged is None:
            merged = ir
        else:
            for k, v in ir.items():
                if isinstance(v, list):
                    merged.setdefault(k, []).extend(v)
    merged.setdefault("managed", []).extend(managed)
    return merged, warnings


@guarded
def convert_file(path):
    try:
        with open(path, encoding="utf-8-sig") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as e:
        raise CollectError(f"{path}: cannot read ({e})") from None
    if not is_terraform(doc):
        raise CollectError(f"{path}: not Terraform JSON (use 'terraform show -json')")
    return convert(doc)
