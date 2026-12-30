# ReachSight design note

Status: written before the engine (2026-12-31) and kept as the design record. It is built; version 1.1.0
added NAT routes (`next: "nat"`, blocked inbound), a per-subnet way out (`egress`: `public_ip`, `nat`,
`default`, `unknown`), the outbound view (`reachsight/egress.py`), proven one-rule fixes
(`reachsight/fixes.py`), Terraform input (`reachsight/collect/terraform.py`) and the scan diff
(`reachsight/diff.py`).

This note fixes four things before the engine is written:

1. the **data model** every cloud is translated into,
2. the **gate rules** for each cloud (what makes each gate say yes or no),
3. the **reference evaluator**, a second simple checker used to catch bugs in the main one,
4. the **fuzz plan**: 1,000,000+ random networks on which the two must agree.

Plain-words glossary at the end. Facts not yet checked against official docs are marked **(verify)** and
collected in the last section; none of them will be relied on in code until checked.

---

## 1. The one idea

A packet from the internet reaches a server only if **every gate on its way says yes**.
ReachSight walks those gates in order, for every resource, in all three clouds, and records the gate that
said no (or that every gate said yes).

```
internet ─► front door ─► address change ─► road choice ─► bridge ─► guards ─► target
            (public IP,    (DNAT, load        (route        (peering,   (NSG, SG, NACL,
             LB, AppGW)     balancer)          table)        TGW)        GCP firewall)
```

Everything below is about doing that walk **exactly**, and proving we did.

---

## 2. Data model

Each cloud collector turns its JSON into one cloud-neutral model (the "IR"). The engine, the reference
evaluator, the reports and the fuzzer only ever see the IR. Collectors are the only cloud-specific code
outside the gate functions.

### 2.1 Objects

| Object | What it is | Key fields |
|---|---|---|
| `Network` | a VNet / VPC | id, cloud, address ranges, route table ids |
| `Subnet` | a slice of a network | id, network, CIDR, route table, subnet filter (Azure NSG, AWS NACL) |
| `Interface` | a network card on a server | id, subnet, private IPs, filters (NIC NSG / SGs / GCP tags + service account) |
| `Asset` | the thing being protected | id, kind, interfaces or PaaS endpoint, tags, SKU, listening ports if known |
| `Entry` | a door from the internet | public IP, ports, what it leads to (interface, LB, firewall, AppGW, Front Door) |
| `Translator` | something that changes the address | DNAT rule, LB rule, inbound NAT rule, listener → backend pool; says if it **keeps** the caller's source address or **replaces** it with its own |
| `Filter` | an ordered list of rules | rules, **semantics** (see 2.3), stateful or stateless |
| `RouteTable` | the road signs | routes: prefix → next hop kind + target |
| `Link` | a bridge between networks | peering / TGW attachment / Shared VPC, with its flags |
| `Appliance` | a firewall in the middle | Azure Firewall (modelled), third-party appliance (marked **unknown**) |

Every object keeps `source_ref`: the cloud resource id and the exact rule name, so each finding can say
"blocked by NSG `nsg-app`, rule `DenyAll-Inbound`, priority 4096".

### 2.2 The traffic description ("header space")

A question is: *from which internet sources, on which protocol and port, can traffic reach this asset?*
Traffic is described by three axes:

- **source address**: IPv4 **and IPv6**, as a set of ranges. "Internet" = all public IPv4 plus global
  IPv6 (`2000::/3`), minus private and reserved ranges.
- **protocol**: TCP and UDP.
- **source port** (the attacker picks it) and **destination port**: sets of ranges, 1–65535.

The engine carries a **set** of traffic through the gates, not single packets. Each gate cuts the set down.
The set is a union of non-overlapping 4-D boxes (protocol × source address × source port × destination
port), so every cut is exact: no sampling, no approximation. The exact rules the engine follows are written
in [SEMANTICS.md](SEMANTICS.md); the engine and the reference evaluator are both built from that file.

### 2.3 Filter semantics (only four kinds exist)

| Kind | Used by | Rule |
|---|---|---|
| `FIRST_MATCH` | Azure NSG, AWS NACL | sort by priority / rule number, first matching rule decides |
| `ALLOW_UNION` | AWS security groups | no deny rules; allowed if **any** rule of **any** attached SG allows |
| `PRIORITY_DENY_WINS` | GCP VPC firewall | lowest priority number wins; at equal priority, deny beats allow |
| `POLICY_CHAIN` | Azure Firewall, GCP hierarchical policies | ordered stages; a stage may allow, deny or pass to the next (`goto_next`) |

Stateless filters (AWS NACL) are checked **twice**: the way in, and the reply on the way out
(ephemeral ports 1024–65535). Stateful filters (NSG, SG, GCP firewall, Azure Firewall) are checked once.

### 2.4 Verdicts

Like the four states in the owner's Bicep tool, a verdict is never squeezed into yes/no:

| Verdict | Meaning |
|---|---|
| `REACHABLE` | every gate allows traffic from **any** internet address |
| `REACHABLE_RESTRICTED` | every gate allows, but only from listed source addresses (e.g. the office IP) |
| `BLOCKED` | a gate says no; the finding names it ("looks open but is blocked" in the summary) |
| `UNKNOWN` | a gate cannot be judged: VPN / ExpressRoute / Direct Connect / Interconnect, a third-party firewall, a missing export file, a PaaS rule the API does not show |

`UNKNOWN` never turns into `BLOCKED` or `REACHABLE`. Each `UNKNOWN` carries its reason.

### 2.5 The walk

```
for each Entry:
    traffic = internet sources × entry protocol × entry ports
    walk(entry.target, traffic, path=[entry])

walk(node, traffic, path):
    apply the gate at this node → (allowed traffic, blocked traffic, unknown traffic)
    record blocked and unknown parts on the path, with the deciding rule
    if allowed is empty: stop
    if node is a Translator: rewrite destination (and source if it is a proxy / SNAT)
    choose next hop by longest-prefix route lookup on the destination
    if next hop leaves the network: cross the Link only if its flags allow
    stop at an Asset, record the allowed traffic as reachable
    never visit the same (node, traffic) twice  → loops cannot hang it
```

"The one rule to change" = for each reachable path, the gate rules that allowed it; ReachSight picks the one
whose change breaks the most reachable paths while touching nothing else on the path (ties: prefer the rule
closest to the target, then the narrower fix). The report shows the exact rule and the suggested new value.

**Egress view** (for AI workloads) is the same walk turned around: from the asset out to
`0.0.0.0/0`. Answer: "any internet", "only these N destinations", "none", or "unknown".

---

## 3. Gate rules per cloud

Only the rules that decide reachability. Each line becomes a unit test.

### 3.1 Azure

| Gate | Rule ReachSight applies |
|---|---|
| Public IP on a NIC | entry straight to that NIC. **Standard SKU** public IPs are closed unless an NSG allows; **Basic** were open by default (Basic retired 2025-09-30 **(verify)**; still handled for old exports) |
| NSG | `FIRST_MATCH`, priority 100–4096 then defaults: 65000 AllowVnetInBound, 65001 AllowAzureLoadBalancerInBound, 65500 DenyAllInBound. Inbound order: **subnet NSG, then NIC NSG; both must allow**. Service tags `Internet`, `VirtualNetwork`, `AzureLoadBalancer`, `*` resolved to ranges. Application security groups resolved to member NIC IPs |
| No NSG at all | allowed (subnet and NIC both without NSG) |
| Load Balancer (Standard) | frontend IP:port → LB rule or inbound NAT rule → backend NIC:port. Keeps the caller's source address, so the backend NSG must allow internet sources. Health probes assumed healthy (stated as a limit) |
| Application Gateway | listener port → backend pool. **Proxy**: backend sees the AppGW's private IP as source, so a backend NSG that only allows `VirtualNetwork` still lets internet traffic through. WAF is shown as information, not as a block |
| Front Door | listener → origin. If the origin is a public IP, it is also reachable directly unless the origin only allows tag `AzureFrontDoor.Backend` **and** checks the `X-Azure-FDID` header; the header check is not visible in config, so that case is `UNKNOWN` with that reason |
| Azure Firewall | `POLICY_CHAIN`: rule collection groups by priority, inside them DNAT, then network, then application rules. A DNAT match is let through without a separate network rule **(verify)** and is **SNATed** to the firewall's private IP **(verify)**. So the spoke NSG sees a source inside `VirtualNetwork`, and the default rule 65000 allows it. This is the "hidden door" single-rule tools miss |
| Route table / UDR | longest prefix wins; equal length: user route > BGP > system route. Next hop `VirtualAppliance` → Azure Firewall if the IP is one, else `UNKNOWN`; `VirtualNetworkGateway` → `UNKNOWN` (on-premises); `None` → blocked; `Internet` → leaves Azure |
| Peering | one hop only (not transitive). Needs state `Connected` and `allowVirtualNetworkAccess`. Traffic that did not start in the peered VNet (e.g. after the hub firewall) also needs `allowForwardedTraffic`. `useRemoteGateways` → paths to on-premises are `UNKNOWN` |
| Return path | stateful firewalls need the reply to come back the same way. If a DNAT path's spoke has a UDR sending replies somewhere other than that firewall, the path is marked `BLOCKED (asymmetric route)` |
| PaaS (Azure OpenAI, AI Search, Storage, ...) | `publicNetworkAccess` + `networkAcls` (defaultAction, ipRules, virtual network rules). Private endpoint alone does not close public access. This is a gate of its own because most managed AI services are PaaS |

### 3.2 AWS

| Gate | Rule ReachSight applies |
|---|---|
| Public IP / EIP | entry to the ENI, **only if** the subnet's route table sends `0.0.0.0/0` to an internet gateway. A public IP in a private subnet is not reachable |
| NACL | `FIRST_MATCH` by rule number, final `*` deny. **Stateless**: inbound rule on the request **and** outbound rule on the reply (ports 1024–65535) |
| Security groups | `ALLOW_UNION` across all SGs on the ENI. A rule that names another SG matches only private addresses of that SG's members, never the internet. Managed prefix lists resolved |
| ALB | internet-facing, listener → target group → target:port. Its own SGs are a gate. **Proxy**: targets see the ALB's private IPs |
| NLB | listener → target group. Keeps the client address for instance targets (default) **(verify)**, so the target SG must allow internet sources. NLB SGs (optional since 2023) are a gate when present |
| Routes, peering, TGW | longest prefix; peering not transitive and no "edge-to-edge" routing; TGW route tables by association and propagation |
| AWS Network Firewall, Gateway LB, third-party appliances | `UNKNOWN` in v1, with that reason |
| PaaS (Bedrock, SageMaker endpoints) | Bedrock is an AWS API reached over the internet and guarded by login (IAM), not by network rules. Reported as "API, identity-gated", not as a network finding. SageMaker endpoints / notebooks with direct internet access are network findings |

### 3.3 Google Cloud

| Gate | Rule ReachSight applies |
|---|---|
| External IP | entry to the VM's NIC. The reply needs a route to the default internet gateway; if that route was deleted, the path is blocked **(verify)** |
| VPC firewall | `PRIORITY_DENY_WINS`, priority 0–65535, implied deny-ingress / allow-egress at 65535. Targets by all instances, network tags or service account. The `default` network's `default-allow-ssh/rdp` rules from `0.0.0.0/0` are a common real finding |
| Hierarchical and network firewall policies | `POLICY_CHAIN`: organisation → folders → VPC rules / network policy (order configurable) **(verify)**; `goto_next` passes on. If policies exist but were not exported (needs org-level access) → `UNKNOWN`, never silently skipped |
| Passthrough network LB | forwarding rule IP:port → backends; keeps the client address, so firewall must allow internet sources |
| Application LB (proxy) | backends see Google front-end ranges `35.191.0.0/16`, `130.211.0.0/22` **(verify)**; reachable if the forwarding rule exists and the firewall allows those ranges on the backend port. Cloud Armor shown as information |
| Routes, VPC peering, Shared VPC | longest prefix then priority; peering not transitive, firewall rules not shared across peering; Shared VPC read from the host project |
| PaaS (Vertex AI) | public vs private endpoint, VPC Service Controls when visible; otherwise `UNKNOWN` with reason |

### 3.4 Scope limits for v1 (stated in the README too)

- **IPv4 and IPv6** are both analysed, side by side (owner decision, 2026-12-31).
- ICMP (ping) is not analysed; it is not an attack path into a service.
- Third-party firewalls and AWS Network Firewall: `UNKNOWN`.
- On-premises (VPN, ExpressRoute, Direct Connect, Interconnect): `UNKNOWN`.
- What runs on the server (is anything listening on the port?) is outside config. "Prove it" mode answers it.

---

## 4. The reference evaluator

**Goal:** catch bugs in the main engine by checking it against a second program built in a completely
different way.

| | Main engine | Reference evaluator |
|---|---|---|
| Unit of work | sets of traffic (atoms) | **one concrete packet at a time** |
| Rules | sorted once, interval maths | linear scan of the raw rule list every time |
| Routes | prefix index | loops over every route, keeps the longest |
| Code shared with engine | — | **none.** It reads the same IR JSON file and nothing else from the package |
| Speed | fast | slow on purpose; simple enough to read in one sitting (target: under 400 lines) |
| Location | `reachsight/engine.py` | `tests/reference_eval.py` (not shipped) |

**How they are compared.** For each random network the fuzzer builds a test packet list: every CIDR
start, end and one-off neighbours of every rule, every port edge ±1, each protocol, plus random fill.
For every (entry, asset, packet):

- the reference says reachable / blocked / unknown by simulating the packet hop by hop;
- the engine's answer set must contain that packet with the same verdict **and** the same deciding gate.

Any mismatch is a bug in one of the two.

**What this cannot catch:** if both share the same wrong belief about a cloud (for example how NSG defaults
work), they will agree and both be wrong. That is why validation steps 2 and 3 in the brief exist (each
cloud's own path tool, and real test networks). The README will say this plainly.

---

## 5. Fuzz plan (1,000,000+ topologies)

### 5.1 Generator

- Seeded and deterministic: `seed → topology`. Any failure can be re-made from its seed.
- **Small and crowded on purpose**: 1–4 networks, 1–6 subnets, 0–3 filters per hop, 0–10 rules each,
  CIDRs drawn from a tiny address pool and a short port list (22, 80, 443, 1433, 3389, 8265, 11434, plus
  random ranges) so that rules overlap, tie and shadow each other often. Bugs live in overlaps.
- Per-cloud generators so each gate rule in section 3 gets exercised: NSG pairs, NACL return traffic,
  SG unions with SG references, GCP equal-priority deny/allow ties, policy `goto_next`, DNAT + SNAT,
  proxies, peering flags, UDR `None` and `VirtualAppliance`, asymmetric routes, loops, VPN hops (→ unknown).

### 5.2 Run

- CI on every push: **10,000** topologies (about a minute).
- Before each release: **1,000,000+**, split across CPU cores, in the background. Estimated a few hours
  on a laptop; the real number goes in the README.
- Output: counts of topologies, packets and verdicts compared, and the number of disagreements (target 0).

### 5.3 Proving the fuzzer has teeth

A fuzzer that never finds anything proves nothing. Two checks:

1. **Planted bugs (mutation test).** Ten deliberate bugs are switched on one at a time in the engine
   (e.g. ignore the NIC NSG, allow-wins at equal GCP priority, forget NACL return traffic, treat peering
   as transitive, skip the DNAT SNAT). Each must be caught within 10,000 topologies. The table of
   "bug → caught after N" goes in the README.
2. **Balance report.** Every verdict kind, and every gate as the blocking gate, must appear in at least
   1% of cases. If the generator only makes blocked networks, the test is too easy and fails.

### 5.4 When they disagree

- **Shrink**: remove networks, subnets, rules and hops one at a time, keeping each removal only if the
  disagreement remains, until nothing more can be removed. Usually leaves 2–5 objects.
- Save the shrunk case to `tests/fuzz_regressions/` and add it to the normal test suite forever.
- Fix whichever side was wrong; note it in the CHANGELOG.

### 5.5 Parser robustness (separate fuzzer)

Malformed, truncated, huge and partial export files fed to each collector: the result must be a clear
error or `UNKNOWN`, never a crash. Same 0-crash bar as CryptoSunset.

---

## 6. Proposed layout

```
reachsight/
  ir.py            data model (section 2)
  engine.py        the walk, atoms, "one rule to change"
  gates/           azure.py  aws.py  gcp.py   (section 3)
  collect/         azure.py  aws.py  gcp.py  terraform.py   (live SDK optional)
  ai.py            AI asset classification and reasons
  prove.py         TCP-connect proof mode (off by default)
  report/          cli, html, json, csv, sarif, diff
  gui.py           Tk window (CryptoSunset patterns)
export/            one read-only export script per cloud
tests/             unit tests, reference_eval.py, fuzz.py, fuzz_regressions/
docs/              DESIGN.md (this file)
```

A package, not one file: three clouds plus GUI and reports will be several thousand lines.

---

## 7. Owner decisions (2026-12-31)

1. **IPv4 and IPv6 both**, analysed at the same time.
2. **PaaS public access** (Azure OpenAI, AI Search, Vertex endpoints) is a gate in v1.
3. **Third-party firewalls → `UNKNOWN`**, not modelled.
4. **Name**: ReachSight stays in the code; renaming later is a search-and-replace.
5. **Optional AI**: a plain-English question mode using a local model (Ollama), off by default, no paid
   key. The tool stays complete without it.

---

## 8. Facts to verify before they are coded

| # | Claim | Status (2026-12-31) |
|---|---|---|
| 1 | Azure Firewall SNATs inbound DNAT traffic to its private IP | **Confirmed**: "Inbound connections ... are SNATed to one of the firewall private IP addresses" ([known issues](https://learn.microsoft.com/en-us/troubleshoot/azure/firewall/firewall-known-issues), [design guide](https://learn.microsoft.com/en-us/azure/networking/design-guide/azure-firewall)). DNAT is not supported in forced-tunnelling mode: collector must mark that `UNKNOWN` |
| 2 | Azure Firewall DNAT matches need no separate network rule | **Confirmed**: DNAT adds an implicit network rule ([DNAT tutorial](https://learn.microsoft.com/en-us/azure/firewall/tutorial-firewall-dnat)) → `skip_policy: true` |
| 3 | Basic public IP retirement date and Standard "closed by default" | **Confirmed**: Basic retired 2025-09-30; Standard is "secure by default and closed to inbound traffic", an NSG must allow; Basic was open by default ([public IP addresses](https://learn.microsoft.com/en-us/azure/virtual-network/ip-services/public-ip-addresses)) |
| 4 | NLB client IP preservation default | **Confirmed with a nuance**: on for instance targets; for IP targets with TCP/TLS it is **off** by default ([target group attributes](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html)). Collector reads the attribute, defaults by target type |
| 5 | GCP Google front-end ranges for proxy LBs | **Confirmed**: global external Application LBs reach backends from `130.211.0.0/22` and `35.191.0.0/16`; regional ones from the proxy-only subnet ([firewall rules](https://docs.cloud.google.com/load-balancing/docs/firewall-rules), [overview](https://docs.cloud.google.com/load-balancing/docs/https)) |
| 6 | GCP firewall policy evaluation order | **Confirmed**: hierarchical (org → folders) first; VPC rules vs network policies order is configurable, `AFTER_CLASSIC_FIREWALL` by default; `goto_next` passes on ([evaluation order](https://docs.cloud.google.com/firewall/docs/firewall-policies-rule-eval-order)) → a `chain` filter |
| 7 | GCP external IP reply needs the default internet route | **Confirmed for outbound**: direct internet access needs an external IP *and* a route to the default internet gateway ([routes](https://docs.cloud.google.com/vpc/docs/routes)); the reply leg of inbound traffic uses the same path. To prove on a live network (step 6) |
| 8 | ShadowRay (2024) and ~175k exposed Ollama figures | **Confirmed, one correction**: ShadowRay by Oligo, March 2024, CVE-2023-48022, exposed Ray clusters ([Oligo](https://www.oligo.security/blog/shadowray-attack-ai-workloads-actively-exploited-in-the-wild)); ShadowRay 2.0 in Nov 2025. The 175,108 exposed Ollama hosts figure is from **SentinelLABS and Censys** (Jan 2026), not the Cloud Security Alliance as the brief said ([SentinelLABS](https://www.sentinelone.com/labs/silent-brothers-ollama-hosts-form-anonymous-ai-network-beyond-platform-guardrails/)). Cite the original reports, not news sites |

Each will be checked against the official page and the link written into the code comment and README.

---

## Glossary (plain words)

- **Public IP**: an address anyone on the internet can send traffic to.
- **Load balancer (LB)**: a front door that passes traffic on to one of several servers behind it.
- **Proxy**: a middleman that opens a *new* connection to the server, so the server sees the middleman's
  address, not the real caller's.
- **DNAT**: a firewall rule that says "traffic arriving at my public address and port X, send it to that
  private server and port Y". A hidden door.
- **SNAT**: the firewall swaps the caller's address for its own on the way in, so the server thinks the
  traffic came from inside.
- **Route table / UDR**: road signs that say which way traffic to an address goes next.
- **Longest prefix match**: when two road signs fit, the more specific one wins (`10.1.2.0/24` beats `10.0.0.0/8`).
- **Peering**: a direct bridge between two networks. Not transitive: A–B and B–C does not give A–C.
- **Transit Gateway (TGW)**: an AWS hub that many networks connect to.
- **NSG / SG / NACL / GCP firewall**: guard lists that allow or deny traffic by address and port.
- **Stateful**: the guard remembers a conversation, so replies are let out automatically.
  **Stateless** (AWS NACL): replies must be allowed by a separate rule.
- **Egress**: traffic going *out*. For AI agents: where could it send data if tricked.
- **Header space / atom**: all possible (source, protocol, port) combinations, cut into pieces that every
  rule treats the same way.
