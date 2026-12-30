"""Google Cloud → ReachSight model. Reads the JSON written by reachsight export gcp (gcloud list output).

Google rules applied here (sources in docs/DESIGN.md section 8):
- VPC firewall rules: lowest priority number wins, deny beats allow at equal priority, implied deny ingress;
  rules pick instances by network tag or service account;
- hierarchical policies (organization) run first, then VPC rules and network firewall policies in the
  network's enforcement order; `goto_next` passes on (a chain filter);
- routes can apply to tagged instances only, so instances with different route sets get their own model subnet;
- an external IP works only if the reply can leave through the default internet gateway (return check);
- passthrough network LBs keep the client address; proxy LBs (Google front ends) reach backends from
  35.191.0.0/16 and 130.211.0.0/22, or from the proxy-only subnet for regional ones, and return replies
  themselves.
"""
from . import guarded
import ipaddress
import json
import os

GFE_SOURCE = "35.191.0.1"
PROTO = {"tcp": "tcp", "6": "tcp", "udp": "udp", "17": "udp", "all": "*"}


def tail(url, n=1):
    parts = (url or "").rstrip("/").split("/")
    return "/".join(parts[-n:])


def key(url):
    """selfLink -> 'project/name' (global) or 'project/region-or-zone/name'."""
    p = (url or "").split("/projects/")[-1].split("/")
    if len(p) >= 4 and p[1] == "global":
        return f"{p[0]}/{p[3]}"
    if len(p) >= 4:
        return f"{p[0]}/{p[2]}/{p[4] if len(p) > 4 else p[3]}"
    return url


def port_list(ports):
    if not ports:
        return "*"
    out = []
    for p in ports:
        lo, _, hi = str(p).partition("-")
        out.append([int(lo), int(hi or lo)])
    return out


class Gcp:
    def __init__(self, data):
        self.data = data
        self.warnings = []
        self.ir = {"format": "reachsight-ir/1", "networks": [], "subnets": [], "endpoints": [], "devices": [],
                   "public_ips": [], "filters": [], "route_tables": [], "links": [], "routers": [], "assets": []}

    def warn(self, msg):
        if msg not in self.warnings:
            self.warnings.append(msg)

    def all(self, k):
        return [x for p in (self.data.get("projects") or {}).values() for x in (p.get(k) or [])]

    def build(self):
        nets = {key(n["selfLink"]): n for n in self.all("networks")}
        subs = {key(s["selfLink"]): s for s in self.all("subnetworks")}
        self.subs = subs
        insts = self.all("instances")
        # addresses per network: subnets' primary, secondary and IPv6 ranges
        space = {}
        for s in subs.values():
            rng = [s["ipCidrRange"]] + [x["ipCidrRange"] for x in s.get("secondaryIpRanges") or []]
            rng += [x for x in (s.get("ipv6CidrRange"), s.get("externalIpv6Prefix")) if x]
            space.setdefault(key(s["network"]), []).extend(rng)
        for nk, n in nets.items():
            self.ir["networks"].append({"id": nk, "name": n.get("name"), "cidrs": space.get(nk, [])})

        # who forwards traffic for routes (appliances) and who owns which address
        hop_instances = {key(r["nextHopInstance"]) for r in self.all("routes") if r.get("nextHopInstance")}
        hop_ips = {r["nextHopIp"] for r in self.all("routes") if r.get("nextHopIp")}
        self.primary = {}  # instance key -> {network key: primary internal ip}
        for i in insts:
            for nic in i.get("networkInterfaces") or []:
                self.primary.setdefault(key(i["selfLink"]), {})[key(nic["network"])] = nic.get("networkIP")

        routes_by_net = {}
        for r in self.all("routes"):
            routes_by_net.setdefault(key(r["network"]), []).append(r)
        peer_routes = self.peerings(nets, subs)

        self.nat_subs = self.cloud_nat(subs)
        self.subnet_ids = {}
        self.policies = self.firewall_setup(nets)
        for i in insts:
            ik = key(i["selfLink"])
            tags = set((i.get("tags") or {}).get("items") or [])
            sas = {s.get("email") for s in i.get("serviceAccounts") or []}
            for k, nic in enumerate(i.get("networkInterfaces") or []):
                nk, sk = key(nic["network"]), key(nic.get("subnetwork"))
                if nk not in nets or sk not in subs:
                    self.warn(f"instance {i.get('name')}: network or subnet not in export (Shared VPC host project "
                              "missing?); skipped")
                    continue
                applicable = [r for r in routes_by_net.get(nk, [])
                              if not r.get("tags") or tags & set(r["tags"])]
                sid = self.subnet_for(sk, nk, applicable, peer_routes.get(nk, []))
                ips = [nic["networkIP"]] if nic.get("networkIP") else []
                ext6 = [c.get("externalIpv6") for c in nic.get("ipv6AccessConfigs") or [] if c.get("externalIpv6")]
                ips += [x for x in [nic.get("ipv6Address")] + ext6 if x and x not in ips]
                if ik in hop_instances or set(ips) & hop_ips:
                    did = f"vm:{ik}/nic{k}"
                    self.ir["devices"].append({"id": did, "name": i.get("name"), "kind": "opaque", "subnet": sid, "ips": ips})
                    continue
                eid = f"vm:{ik}/nic{k}"
                fin, fout = self.instance_filters(eid, nk, tags, sas)
                self.ir["endpoints"].append({"id": eid, "name": f"{i.get('name')}/nic{k}", "subnet": sid, "ips": ips,
                                             "in": fin, "out": fout, "asset": ik})
                for c in nic.get("accessConfigs") or []:
                    if c.get("natIP"):
                        self.ir["public_ips"].append({"ip": c["natIP"], "name": c.get("name") or c["natIP"],
                                                      "attached": f"endpoint:{eid}", "private_ip": nic["networkIP"]})
                for x in ext6:
                    self.ir["public_ips"].append({"ip": x, "name": x, "attached": f"endpoint:{eid}", "private_ip": x})
            self.ir["assets"].append({"id": ik, "name": i.get("name"), "type": "compute#instance",
                                      "size": tail(i.get("machineType")), "tags": i.get("labels") or {},
                                      "network_tags": sorted(tags),
                                      "gpus": [{"type": tail(g.get("acceleratorType")), "count": g.get("acceleratorCount")}
                                               for g in i.get("guestAccelerators") or []]})
        self.load_balancers(nets, routes_by_net, peer_routes)
        self.vertex()
        return self.ir

    def vertex(self):
        """Vertex AI endpoints: public (anyone can connect, Google IAM decides who gets answers) or private."""
        projects = (self.data.get("projects") or {}).values()
        if not any("vertex_endpoints" in p for p in projects) and self.data.get("source") != "terraform":
            self.warn("Vertex AI endpoints were not exported (add --ai-region to the export to include them)")
        managed = self.ir.setdefault("managed", [])
        for ep in self.all("vertex_endpoints"):
            if not isinstance(ep, dict):
                continue
            psc = (ep.get("privateServiceConnectConfig") or {}).get("enablePrivateServiceConnect")
            private = bool(psc or ep.get("network"))
            how = "Private Service Connect" if psc else "VPC peering (private endpoint)"
            managed.append({"name": ep.get("displayName") or tail(ep.get("name")), "service": "Vertex AI endpoint",
                            "id": ep.get("name"), "public": "private" if private else "open",
                            "from": "your network only" if private else "anyone on the internet",
                            "endpoint": ep.get("dedicatedEndpointDns") or "",
                            "reasons": [f"private endpoint ({how})"] if private else
                            ["public endpoint: anyone on the internet can connect; Google IAM decides who gets answers"]
                            + (["dedicated public endpoint"] if ep.get("dedicatedEndpointEnabled") else [])})

    def cloud_nat(self, subs):
        """Subnets whose servers can reach the internet through Cloud NAT. None = routers not exported."""
        projects = (self.data.get("projects") or {}).values()
        if not any("routers" in p for p in projects):
            self.warn("Cloud Routers were not exported, so outbound access without an external IP is unknown "
                      "(re-run the export to include them)")
            return None
        out = set()
        for r in self.all("routers"):
            net, region = key(r.get("network")), tail(r.get("region"))
            for nat in r.get("nats") or []:
                mode = nat.get("sourceSubnetworkIpRangesToNat", "")
                if mode.startswith("ALL_SUBNETWORKS"):
                    out |= {sk for sk, s in subs.items() if key(s.get("network")) == net and tail(s.get("region")) == region}
                else:
                    out |= {key(x.get("name")) for x in nat.get("subnetworks") or []}
        return out

    # ---- peering ------------------------------------------------------------------------------
    def peerings(self, nets, subs):
        active = {}
        for nk, n in nets.items():
            for p in n.get("peerings") or []:
                if p.get("state") == "ACTIVE":
                    active[(nk, key(p["network"]))] = p
        out = {}
        for (a, b), _p in sorted(active.items()):
            if a >= b or (b, a) not in active:
                continue
            lid = f"peer:{a}~{b}"
            self.ir["links"].append({"id": lid, "a": a, "b": b, "a_to_b": {"accept": True, "forwarded": True},
                                     "b_to_a": {"accept": True, "forwarded": True}})
            for x, y in ((a, b), (b, a)):
                for s in subs.values():
                    if key(s["network"]) == y:
                        out.setdefault(x, []).append({"id": f"peering:{y}:{s['ipCidrRange']}", "prefix": s["ipCidrRange"],
                                                      "priority": 0, "next": f"link:{lid}"})
        for (a, b) in active:
            if b not in nets:
                self.warn(f"{a} peers with {b}, which is not in the export; not followed")
        return out

    # ---- routes (per subnet and route set) ------------------------------------------------------
    def subnet_for(self, sk, nk, routes, peer_routes):
        sig = tuple(sorted(r["name"] for r in routes))
        if (sk, sig) in self.subnet_ids:
            return self.subnet_ids[(sk, sig)]
        n = sum(1 for k in self.subnet_ids if k[0] == sk)
        sid = sk if n == 0 else f"{sk}#routes{n}"
        self.subnet_ids[(sk, sig)] = sid
        s = self.subs[sk]
        cidrs = [s["ipCidrRange"]] + [x for x in (s.get("ipv6CidrRange"), s.get("externalIpv6Prefix")) if x]
        out = []
        for r in routes:
            nxt = self.next_hop(r)
            if nxt is not None:
                out.append({"id": r["name"], "prefix": r["destRange"], "priority": int(r.get("priority", 1000)), "next": nxt})
        out += peer_routes
        self.ir["route_tables"].append({"id": "rt@" + sid, "routes": out})
        self.ir["subnets"].append({"id": sid, "name": s.get("name"), "network": nk, "cidrs": cidrs,
                                   "route_table": "rt@" + sid, "in": [], "out": [],
                                   "egress": "unknown" if self.nat_subs is None else ("nat" if sk in self.nat_subs else "public_ip")})
        return sid

    def next_hop(self, r):
        if r.get("nextHopGateway"):
            return "internet"
        if r.get("nextHopNetwork"):
            return "local"
        if r.get("nextHopVpnTunnel") or r.get("nextHopHub") or r.get("nextHopInterconnectAttachment"):
            return "gateway"
        if r.get("nextHopPeering"):
            return None  # peering routes are added from the peer's subnets
        if r.get("nextHopInstance") or r.get("nextHopIp") or r.get("nextHopIlb"):
            return "pending:" + (key(r.get("nextHopInstance")) if r.get("nextHopInstance") else (r.get("nextHopIp") or r.get("nextHopIlb")))
        self.warn(f"route {r.get('name')}: next hop not understood; treated as unknown")
        return "gateway"

    # ---- firewalls ----------------------------------------------------------------------------
    def firewall_setup(self, nets):
        self.vpc_rules = {}
        for f in self.all("firewalls"):
            if not f.get("disabled"):
                self.vpc_rules.setdefault(key(f["network"]), []).append(f)
        self.net_policies = {}
        for p in self.all("network_firewall_policies"):
            for a in p.get("associations") or []:
                self.net_policies.setdefault(key(a.get("attachmentTarget")), []).append(p)
        self.hier = []
        for p in self.data.get("hierarchical_policies") or []:
            targets = [a.get("attachmentTarget", "") for a in p.get("associations") or []]
            if any(t.startswith("organizations/") for t in targets):
                self.hier.append(p)
            if any(t.startswith("folders/") for t in targets):
                self.warn(f"hierarchical policy {p.get('displayName') or p.get('name')} is attached to a folder; "
                          "folder membership of projects is not exported, so it is left out")
        if not self.data.get("hierarchical_policies"):
            where = "are not part of this Terraform file" if self.data.get("source") == "terraform"                 else "were not exported (needs --organization)"
            self.warn(f"hierarchical firewall policies {where}; if your organization "
                      "uses them, their rules run first and can close or open paths, so findings may differ from reality")
        self.order = {nk: n.get("networkFirewallPolicyEnforcementOrder", "AFTER_CLASSIC_FIREWALL") for nk, n in nets.items()}
        self.inst_index = []
        for i in self.all("instances"):
            tags = set((i.get("tags") or {}).get("items") or [])
            sas = {s.get("email") for s in i.get("serviceAccounts") or []}
            self.inst_index.append((tags, sas, self.primary.get(key(i["selfLink"]), {})))
        return None

    def sources_of(self, nk, tags=(), sas=()):
        out = []
        for itags, isas, prim in self.inst_index:
            if (set(tags) & itags or set(sas) & isas) and prim.get(nk):
                out.append(prim[nk] + "/32")
        return out

    def vpc_rule_list(self, nk, tags, sas, direction):
        rules = []
        for f in self.vpc_rules.get(nk, []):
            if f.get("direction", "INGRESS") != direction:
                continue
            tt, ts = f.get("targetTags"), f.get("targetServiceAccounts")
            if (tt and not tags & set(tt)) or (ts and not sas & set(ts)):
                continue
            if direction == "INGRESS":
                src = list(f.get("sourceRanges") or []) + self.sources_of(nk, f.get("sourceTags") or [],
                                                                       f.get("sourceServiceAccounts") or [])
                if not src:
                    continue
                addr = {"src": src}
                if f.get("destinationRanges"):
                    addr["dst"] = f["destinationRanges"]
            else:
                addr = {"dst": f.get("destinationRanges") or ["0.0.0.0/0", "::/0"]}
            for action, entries in (("allow", f.get("allowed")), ("deny", f.get("denied"))):
                for k, e in enumerate(entries or []):
                    proto = PROTO.get(str(e.get("IPProtocol")).lower())
                    if proto is None:
                        continue
                    rules.append(dict({"id": f"{f['name']}" + (f"#{k}" if k else ""), "priority": int(f.get("priority", 1000)),
                                       "action": action, "proto": proto, "dport": port_list(e.get("ports"))}, **addr))
        return rules

    def policy_rules(self, pol, direction, nk, tags, sas):
        rules = []
        for r in pol.get("rules") or []:
            if r.get("direction", "INGRESS") != direction or r.get("disabled"):
                continue
            if r.get("targetServiceAccounts") and not sas & set(r["targetServiceAccounts"]):
                continue
            if r.get("targetSecureTags"):
                self.warn(f"policy {pol.get('name')} rule {r.get('priority')} targets secure tags, which are not "
                          "exported; the rule is applied to every instance")
            m = r.get("match") or {}
            act = {"allow": "allow", "deny": "deny", "goto_next": "next"}.get(r.get("action"))
            if r.get("action") == "apply_security_profile_group":
                act = "allow"
                self.warn(f"policy {pol.get('name')}: L7 inspection rule treated as allow")
            if act is None:
                continue
            addr = {}
            if direction == "INGRESS":
                src = m.get("srcIpRanges") or []
                if m.get("srcSecureTags") or m.get("srcFqdns") or m.get("srcRegionCodes") or m.get("srcThreatIntelligences"):
                    self.warn(f"policy {pol.get('name')} rule {r.get('priority')} uses tag, FQDN, geo or threat-intel "
                              "sources; only its address ranges are modelled")
                if not src:
                    continue
                addr["src"] = src
            else:
                addr["dst"] = m.get("destIpRanges") or ["0.0.0.0/0", "::/0"]
            for k, l4 in enumerate(m.get("layer4Configs") or [{"ipProtocol": "all"}]):
                proto = PROTO.get(str(l4.get("ipProtocol")).lower())
                if proto is None:
                    continue
                rules.append(dict({"id": f"{r.get('priority')}" + (f"#{k}" if k else ""), "priority": int(r.get("priority", 0)),
                                   "action": act, "proto": proto, "dport": port_list(l4.get("ports"))}, **addr))
        return rules

    def instance_filters(self, eid, nk, tags, sas):
        out = []
        for direction, suffix in (("INGRESS", "in"), ("EGRESS", "out")):
            vpc = self.vpc_rule_list(nk, tags, sas, direction)
            default = "deny" if direction == "INGRESS" else "allow"
            net_pols = self.net_policies.get(nk, [])
            if self.order.get(nk) == "BEFORE_CLASSIC_FIREWALL":
                pols = self.hier + net_pols + [None]
            else:
                pols = self.hier + [None] + net_pols
            fid = f"fw:{eid}#{suffix}"
            if len(pols) == 1:
                self.ir["filters"].append({"id": fid, "name": f"VPC firewall rules ({direction.lower()})",
                                           "mode": "deny_first", "default": default, "rules": vpc})
                out.append(fid)
                continue
            stages = []
            for k, p in enumerate(pols):
                sid = f"{fid}/stage{k}"
                last = k == len(pols) - 1
                if p is None:  # VPC rules: deny wins ties, so sort that way and keep first-match order
                    ordered = sorted(vpc, key=lambda r: (r["priority"], r["action"] != "deny"))
                    rules = [dict(r, priority=n) for n, r in enumerate(ordered)]
                    name = "VPC firewall rules"
                    dflt = default if last else "next"
                else:
                    rules = self.policy_rules(p, direction, nk, tags, sas)
                    name = f"policy {p.get('displayName') or p.get('name')}"
                    dflt = default if last else "next"
                self.ir["filters"].append({"id": sid, "name": name, "mode": "first_match", "default": dflt, "rules": rules})
                stages.append(sid)
            self.ir["filters"].append({"id": fid, "name": f"firewall ({direction.lower()})", "mode": "chain",
                                       "stages": stages, "default": "deny"})
            out.append(fid)
        return out[:1], out[1:]

    # ---- load balancers -----------------------------------------------------------------------
    def load_balancers(self, nets, routes_by_net, peer_routes):
        groups = {key(g["selfLink"]): g for g in self.all("instance_groups")}
        bes = {key(b["selfLink"]): b for b in self.all("backend_services")}
        pools = {key(p["selfLink"]): p for p in self.all("target_pools")}
        maps = {key(m["selfLink"]): m for m in self.all("url_maps")}
        proxies = {}
        for k in ("target_http_proxies", "target_https_proxies", "target_tcp_proxies", "target_ssl_proxies"):
            for p in self.all(k):
                proxies[key(p["selfLink"])] = p
        inst_ip = {}
        for e in self.ir["endpoints"]:
            inst_ip.setdefault(e["asset"], e)

        def group_targets(be):
            out = []
            for b in be.get("backends") or []:
                g = groups.get(key(b.get("group")))
                if g is None:
                    self.warn(f"backend service {be.get('name')}: backend {tail(b.get('group'))} is not an exported "
                              "instance group (NEGs are not followed in this version)")
                    continue
                port = be.get("port")
                for npt in g.get("namedPorts") or []:
                    if npt.get("name") == be.get("portName"):
                        port = npt.get("port")
                for m in g.get("instances") or []:
                    e = inst_ip.get(key(m.get("instance")))
                    if e:
                        out.append((e, port))
            return out

        for fr in self.all("forwarding_rules"):
            scheme = fr.get("loadBalancingScheme", "EXTERNAL")
            if not scheme.startswith("EXTERNAL"):
                continue
            proto = {"TCP": "tcp", "UDP": "udp", "L3_DEFAULT": "*"}.get(fr.get("IPProtocol", "TCP"), "tcp")
            if fr.get("allPorts") or not (fr.get("portRange") or fr.get("ports")):
                ports = "*"
            else:
                ports = port_list(fr.get("ports") or [fr["portRange"]])
            tgt = key(fr.get("target") or fr.get("backendService"))
            passthrough = True
            targets = []
            if tgt in pools:
                targets = [(inst_ip[key(u)], None) for u in pools[tgt].get("instances") or [] if key(u) in inst_ip]
            elif tgt in bes:
                targets = [(e, None) for e, _ in group_targets(bes[tgt])]
            elif tgt in proxies:
                passthrough = False
                px = proxies[tgt]
                services = []
                if px.get("service"):
                    services.append(key(px["service"]))
                um = maps.get(key(px.get("urlMap")))
                if um:
                    services.append(key(um.get("defaultService")))
                    for pm in um.get("pathMatchers") or []:
                        services.append(key(pm.get("defaultService")))
                        services += [key(pr.get("service")) for pr in pm.get("pathRules") or []]
                for s in dict.fromkeys(x for x in services if x in bes):
                    targets += group_targets(bes[s])
            else:
                self.warn(f"forwarding rule {fr.get('name')}: target {tail(fr.get('target') or fr.get('backendService'))} "
                          "not understood or not exported")
                continue
            if not targets:
                continue
            home = targets[0][0]["subnet"]
            did = "lb:" + key(fr["selfLink"])
            dev = {"id": did, "name": fr.get("name"), "subnet": home, "ips": [], "direct": True,
                   "rules": [{"id": fr.get("name"), "match": {"proto": proto, "dport": ports},
                              "to": [{"ip": e["ips"][0], "port": (p if not passthrough else None)} for e, p in targets],
                              "snat": not passthrough}]}
            if passthrough:
                dev.update(kind="lb", stateful=False)
            else:
                src = GFE_SOURCE
                if fr.get("region") and scheme == "EXTERNAL_MANAGED":
                    net = next(n for n in self.ir["subnets"] if n["id"] == home)["network"]
                    proxy_sub = [s for s in self.subs.values() if s.get("purpose") == "REGIONAL_MANAGED_PROXY"
                                 and key(s["network"]) == net and tail(s.get("region")) == tail(fr.get("region"))]
                    if proxy_sub:
                        src = str(ipaddress.ip_network(proxy_sub[0]["ipCidrRange"]).network_address + 2)
                    else:
                        self.warn(f"{fr.get('name')}: regional proxy LB without an exported proxy-only subnet")
                dev.update(kind="proxy", stateful=True, reply="platform", snat_ips=[src])
                for e, p in targets:
                    if p is None:
                        self.warn(f"{fr.get('name')}: backend port unknown for {e['name']}; same port assumed")
            self.ir["devices"].append(dev)
            if fr.get("IPAddress"):
                self.ir["public_ips"].append({"ip": fr["IPAddress"], "name": fr.get("name"), "attached": f"device:{did}"})

    def finish(self):
        """Resolve 'pending:' next hops to the device or endpoint that owns them."""
        devs = {d["id"]: d for d in self.ir["devices"]}
        by_ip = {ip: d["id"] for d in self.ir["devices"] for ip in d["ips"]}
        for t in self.ir["route_tables"]:
            for r in t["routes"]:
                if r["next"].startswith("pending:"):
                    ref = r["next"][8:]
                    did = next((d for d in devs if d.startswith(f"vm:{ref}/")), None) or by_ip.get(ref)
                    if did is None:
                        self.warn(f"route {r['id']} points to {ref}, which is not in the export; treated as unknown")
                    r["next"] = f"device:{did}" if did else "gateway"


@guarded
def convert(data):
    g = Gcp(data)
    ir = g.build()
    g.finish()
    ir["warnings"] = g.warnings
    return ir, g.warnings


@guarded
def convert_folder(path):
    f = path if os.path.isfile(path) else os.path.join(path, "gcp.json")
    with open(f, encoding="utf-8-sig") as fh:
        return convert(json.load(fh))
