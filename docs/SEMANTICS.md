# ReachSight engine contract (IR format `reachsight-ir/1`)

This file is the single source of truth for what the engine computes. The engine
(`reachsight/engine.py`) and the independent reference evaluator (`tests/reference_eval.py`) are both
written from this file and share no code. Cloud collectors translate AWS, Azure and Google Cloud into this
format; every cloud-specific rule lives in a collector, never in the engine.

## 1. Objects

All ids are strings, unique per kind. Addresses are IPv4 or IPv6. A CIDR list may contain `"*"` (all
IPv4 and all IPv6). Port lists are lists of `[lo, hi]` pairs, or `"*"` = `[[1, 65535]]`.

| Object | Fields |
|---|---|
| network | `id`, `cidrs` |
| subnet | `id`, `network`, `cidrs`, `route_table` (id or null), `in`, `out` (lists of filter ids) |
| endpoint | `id`, `subnet`, `ips`, `in`, `out`, `asset` (optional) |
| device | `id`, `kind` (`firewall`, `proxy`, `lb`, `opaque`), `subnet` (id or null = edge device outside every network), `ips`, `snat_ips` (optional, defaults to `ips`), `ephemeral` (`[lo, hi]`, default `[1024, 65535]`), `stateful` (bool), `direct` (bool, needs a subnet), `reply` (`route` or `platform`, default `route`), `in`, `out`, `policy` (filter id or null), `rules` |
| device rule | `id`, `match` (`proto`, `src`, `sport`, `dst`, `dport`), `to` (list of `{ip, port}`; `port` null = keep), `snat` (bool), `skip_policy` (bool) |
| public_ip | `ip`, `attached` (`endpoint:<id>` or `device:<id>`), `private_ip` (for endpoints) |
| filter | `id`, `mode` (`first_match`, `deny_first`, `union`, `chain`), `stateful` (bool), `reply` (filter id, required when stateless), `intra_subnet` (bool), `default` (`allow`, `deny`, `next`), `rules`, `stages` (chain only) |
| filter rule | `id`, `priority` (int), `action` (`allow`, `deny`, `next`), `proto` (`tcp`, `udp`, `*`), `src`, `sport`, `dst`, `dport` |
| route_table | `id`, `routes`: `{id, prefix, priority, next}` |
| link | `id`, `a`, `b` (network ids), `a_to_b`, `b_to_a`: `{accept, forwarded}` |
| router | `id`, `route_table`, `networks` (attached network ids) |

Route `next` values: `local`, `internet`, `none`, `gateway`, `device:<id>`, `link:<id>`, `router:<id>`,
and (router tables only) `network:<id>`.

## 2. Traffic

A packet is `(proto, src, sport, dst, dport)`, proto in {tcp, udp}. Entry traffic for a public IP of
family F is every packet with proto tcp/udp, src in **internet(F)**, sport 1–65535, dport 1–65535,
dst = that public IP.

- internet(IPv4) = 0.0.0.0/0 minus 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16,
  224/4, 240/4.
- internet(IPv6) = 2000::/3.

Results are always stated in **entry coordinates**: the packet as it left the attacker.

A branch carries a *header transform*: `src` (attacker's, or a fixed SNAT address), `sport` (attacker's,
or *device-chosen* = the device's `ephemeral` range), `dport` (attacker's, or a fixed translated port),
and `dst` (always one concrete address).

## 3. Matching a rule

A rule matches a packet when all hold: proto (`*` = both), src in `src`, sport in `sport`, dst in `dst`,
dport in `dport`. An address only matches a CIDR of its own family. `"*"` matches everything.

**Device-chosen source port.** If the packet's sport is device-chosen with range E, a rule's sport
condition is *true* if it contains all of E, *false* if it shares nothing with E, and *partial*
otherwise. A filter in which any rule with a *partial* sport condition matches the packet on every other
condition gives `unknown` (gate `filter:<id>:device-port`), whatever its mode.

## 4. Filters

- `first_match`: rules sorted by (priority, position in list). First matching rule's action decides; if
  none matches, `default`.
- `deny_first`: among matching rules, take the lowest priority. If any of them is `deny` → deny, else
  allow. No match → `default`. Actions must be allow/deny. The deciding rule is the first deny (in list
  order) at that priority, else the first allow. (Google Cloud VPC firewall.)
- `union`: allowed if any `allow` rule matches; otherwise `default` (must be deny). Rules must all be
  allow. (AWS security groups, all groups on one interface merged.)
- `chain`: `stages` is an ordered list of filter ids, each `first_match`. A stage's allow or deny is
  final; `next` (as an action or as the stage default) passes to the following stage. `next` from the
  last stage is deny. (Azure Firewall policy, Google hierarchical firewall policy.)

Gate labels: `filter:<fid>:<rule id>` or `filter:<fid>:default`. For a chain, the label names the stage
filter and rule that decided.

**Stateless filters** (`stateful: false`): after the packet passes, the reply is checked against the
`reply` filter. The reply of `(proto, s, sp, d, dp)` is `(proto, d, dp, s, sp)`. If the reply is denied
the gate is `reply:<reply fid>:<rule id>`; unknown → `reply:<reply fid>:device-port`. The reply check runs
immediately after the forward check of the same filter.

A filter listed in a subnet's `in` or `out` is skipped when its `intra_subnet` is false and the sending
subnet equals the receiving subnet. Endpoint and device filters are never skipped.

`next` (action or default) is only valid inside chain stages. In the last stage it means deny, and the
gate names the rule (or `default`) that said `next`.

## 5. The walk

Order of checks is fixed; the **first** check that fails decides the gate.

**Arrival at a public IP** (from the internet). If attached to an endpoint: dst becomes `private_ip`,
then *arrival at endpoint* with no sending subnet. If attached to a device: *arrival at device* as owner,
dst unchanged. The *anchor* (where the reply must go) is `internet` on the first arrival from the internet; a
re-arrival (an edge device sending to a public IP) keeps the branch's anchor and transform.

**Arrival at endpoint** E (sending subnet S0): E.subnet's `in` filters (skipped as per §4), then E's
`in` filters, then the *return check* (§6). Pass → outcome `reach` at E.

**Arrival at device** D (sending subnet S0, as owner if dst is one of D.ips or a public IP attached to D):
1. `opaque` → unknown `device:<id>:opaque`.
2. If D.subnet and not D.direct: D.subnet's `in` filters. Then D's `in` filters. (A direct device is a
   platform function; its subnet only says which network it serves.)
3. As owner: D's rules in list order; the first rule whose `match` matches takes the packet (a rule
   whose `match` is *partial* on a device-chosen sport, as in §3, gives unknown `device:<id>:device-port`
   for every packet it matches on the other conditions). No rule →
   blocked `device:<id>:no-rule`. For each `to` target i (a separate branch `(<D>, <rule>, i)`):
   dst := target ip (target must be the same family, otherwise blocked `device:<id>:family`); dport :=
   target port if given. If `snat`: src := the first of D.`snat_ips` (default D.ips) of that family (none → blocked
   `device:<id>:family`), sport := device-chosen,
   anchor := `snat:<D>`. Else if D.stateful: anchor := `via:<D>`. Finally, if D.reply is `platform`
   (the cloud returns replies through D whatever the routes say, e.g. AWS Network Load Balancer, Google
   front ends), anchor := `platform`, overriding the two above. Then, unless `skip_policy`, D.policy
   (if any) is applied. Then *send from device*.
4. Not owner (routed through D): kind must be `firewall`, else unknown `device:<id>:not-a-router`.
   D.policy must exist, else blocked `device:<id>:no-policy`; it is applied. If D.stateful: anchor :=
   `via:<D>`. Then *send from device*.

**Send from device** D: D's `out` filters, then:
- D.subnet null (edge device): dst must be a public IP of this topology → *arrival at public IP*
  (src unchanged); else unknown `exit:internet`.
- D.direct (a platform load balancer that hands packets straight to its backends): owner of dst in
  D's network (dst outside its cidrs or no owner → blocked `owner:<N>`), then *arrival at the owner*
  with no sending subnet. No route table and no subnet `out` filters are used.
- else *route* from D.subnet.

**Route** from subnet S (network N, route table T; no table = only implicit routes): candidate routes are
T's routes plus one implicit route per N.cidr: `{id: "local", prefix: cidr, priority: 1000000, next:
local}`. Pick the routes whose prefix contains dst with the longest prefix, then the lowest priority. If
the picked routes disagree on `next` → unknown `route:<T>:ecmp`. None → blocked `route:<T>:no-route`
(implicit table id `-`). Then, by `next`:
- `none` → blocked `route:<T>:<route id>`. `gateway` → unknown `route:<T>:<route id>`.
  `internet` → unknown `route:<T>:<route id>` (traffic leaves the cloud network).
- `local`: owner = the endpoint or device in N whose ips include dst (dst outside N.cidrs or no owner →
  blocked `owner:<N>`). Target network M = N.
- `device:<X>`: owner = X. M = X's network (edge device → blocked `device:<X>:edge`).
- `link:<L>`: L must have N as one side (else blocked `link:<L>:missing`); M = the other side.
- `router:<R>`: R must list N (else blocked `router:<R>:not-attached`). R's table is looked up the same
  way (no implicit routes); `network:<M>` with M attached to R → owner in M; `none` → blocked;
  `gateway`/other → unknown. Gate labels use R's table id.
Then, in this order:
1. S's `out` filters (skipped as per §4 if the owner's subnet is S).
2. If M ≠ N and the hop is not via a router: a link joining N and M is needed (for `local` it is N=M;
   for `device:` across networks, the first link in list order joining them). Missing → blocked `link:-:missing`. Direction
   N→M settings: `accept` false → blocked `link:<L>:accept`. If the packet's src is not inside N.cidrs,
   `forwarded` must be true, else blocked `link:<L>:forwarded`.
3. For `link:` and `router:` the owner lookup is in M; dst not in any M.cidr or no owner → blocked
   `owner:<M>`.
4. Arrival at the owner (endpoint or device) with sending subnet S.

Arrivals at public IPs, devices and endpoints count as hops. Each branch keeps a set of visited `(location, dst, dport, src)` states; a repeat → unknown `loop`.
More than 64 hops → unknown `loop`.

## 6. Return check (at the endpoint)

The reply leaves E.subnet (table T as in §5). Reply destination = the packet's current src.
- anchor `platform`: always OK (the label is still the picked route, or `no-route`/`ecmp` as below).
- anchor `internet`: the route picked for the reply destination must have next `internet`.
- anchor `via:<D>`: the route must have next `device:<D>`.
- anchor `snat:<D>` (reply goes to D's SNAT address): OK if next is `local` and D is in E's network;
  or `device:<D>`; or `link:<L>` joining E's network and D's network with `accept` true in that
  direction; or `router:<R>` listing both networks whose table sends D's address to `network:<D's network>`.
If D is an edge device (no subnet), `via:<D>` and `snat:<D>` both require next `internet` (the reply
goes to a public address). Otherwise blocked `return:<T>:<route id>` (`return:<T>:no-route` if nothing matched; ecmp →
unknown `return:<T>:ecmp`).

Only the first leg of the reply is checked. This is a stated limit.

## 7. Outcomes

For every public IP, the engine returns regions `(branch, end, status, gate, traffic)` where end is the
endpoint id (reach) or the place the walk stopped, status is `reach`, `blocked` or `unknown`, and traffic
is a set in entry coordinates. Within one branch the regions never overlap. The reference evaluator
returns the same tuple (minus traffic) for one concrete packet; the fuzzer checks they agree.
