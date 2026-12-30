# How ReachSight is tested

ReachSight answers one question: "which of my servers can the internet actually reach?" A wrong "no" is the
worst outcome, so every answer is checked by two independent methods.

## 1. Two checkers that share no code

- **The engine** (`reachsight/engine.py`) works on whole sets of traffic at once: every source address, every
  port and both protocols together, IPv4 and IPv6 side by side. That makes it fast.
- **The reference checker** (`tests/reference_eval.py`) follows one packet at a time, written separately
  from the same rule book (`docs/SEMANTICS.md`).

If both say the same thing for every packet we try, a bug would have to be in both, written twice in
different ways. That is much less likely than a bug in one.

## 2. The differential fuzzer

`tests/fuzz.py` builds random networks: hub-and-spoke, peering, firewalls with port forwarding, load
balancers, stateless lists, IPv6, routing loops and broken replies. It then asks both checkers about
about 60 packets per network. Any difference is shrunk to the smallest network that still shows it, and saved
in `tests/fuzz_regressions/` so it is re-tested forever.

```
python tests/fuzz.py --count 1000000 --workers 8
```

### Planted bugs: does the fuzzer catch mistakes?

`--mutants` runs the engine with 12 deliberate bugs, one at a time: skipping the server firewall, allow
beating deny at a tie, no reply check, wrong owner, no address translation, ignoring the "forwarded traffic"
flag, no return check, shortest-prefix routing, default allow, ignoring priority, ignoring same-subnet rules,
ignoring port forwarding. **All 12 were caught.** A test that cannot catch a planted bug proves nothing.

### Results

Of the 59.8 million packets, 10.7% reached a server, 86.7% were blocked and 5.9% ended at a gate the
model cannot see inside (UNKNOWN). Every one of them got the same answer from both checkers.

| Run | Code | Networks | Packets | Disagreements |
|---|---|---|---|---|
| Mutants (10,000 networks) | engine core | 10,000 | | all 12 bugs caught |
| Full run (8 cores, 40 min) | `b1bd81f` | 1,000,000 | 59,825,832 | **0** |
| 1.1.0, with NAT-gateway routes | `1937053` | 200,000 | 12,312,869 | **0** |
| 1.1.0 mutants (3,000 networks) | `1937053` | 3,000 | | all 12 bugs caught |

## 3. Cloud translators against realistic exports

Each cloud has a test estate written in that cloud's own export format (`tests/test_azure.py`,
`test_aws.py`, `test_gcp.py`, saved under `tests/fixtures/`). These check known answers:

- Azure: a port-forwarding rule hidden on a hub firewall reaches a database two networks away; a Standard
  public IP with no firewall rules is closed; Ollama behind a load balancer is open.
- AWS: a public IP on a server in a private subnet does not work (replies leave through the NAT gateway);
  load balancer to app through a security-group reference; NLB replies; stateless list blocks replies.
- Google Cloud: default-allow-ssh; deny wins a tie; a tagged route breaks an external IP; organization policy
  runs first; GPU server behind a Google front end.

## 4. Broken input

`tests/test_collect_robust.py` damages each test estate 1,500 times (wrong types, missing fields, bad
addresses) and checks that ReachSight either works or stops with a clear message. It must never crash.
`tests/test_engine.py` does the same for the model loader.

## 5. AI labels

`tests/test_ai.py` checks that AI labels appear when they should (GPU sizes on all three clouds, Ollama,
Ray, vector databases, AI images) and, as importantly, **stay quiet** for an ordinary web server, mail server
or API on port 8000 with no other AI sign. Every label must carry its reasons.

## 6. Fixes, outbound, Terraform and diff (1.1.0)

`tests/test_v11.py`:

- **Every fix is proven.** For every open path in the demo, and in 150 random networks from the fuzzer, the
  named rule is removed and the whole analysis run again: the path must be gone. When no single rule closes
  a path the answer must say so ("several"), and each rule it lists must really open part of it.
- **Outbound.** Known answers on the demo across all three clouds: through a NAT gateway, through the cloud's
  default outbound access, through a firewall that denies everything, and through a route the model cannot
  see (UNKNOWN). "Anywhere" is only used when every internet address is reachable on tcp/443.
- **Terraform.** A plan with modules and values that are only known after apply, and a state file across
  `aws`, `azurerm` and `google`; damaged Terraform files stop with a clear message.
- **Diff and live.** Plan-to-state comparison with known counts; ports and status changes; `--fail-on new`
  exit codes; `live` removes its temporary export folder.
- The fuzzer now also produces NAT-gateway routes (`nat`), which must block inbound traffic like `none`.

## What is not proven yet

- Other people's real estates, and the clouds' own analyzers as judges (for example AWS Reachability
  Analyzer on the same network). Both need live accounts, so they have not been done.
- Real cloud networks. The cloud rules come from official documentation (`docs/DESIGN.md` section 8), but
  three behaviours still need a live test network: Azure peering flag direction, Google external IP replies
  with no internet route, and AWS NLB replies for IP targets.
- Anything listed as a warning in the report (Virtual WAN, AWS Network Firewall, gateway load balancers,
  third-party firewalls). These are marked UNKNOWN, never "safe".
