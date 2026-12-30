# Changelog

All notable changes are listed here. Versions follow [semantic versioning](https://semver.org):
1.0.1 fixes bugs, 1.1.0 adds features, 2.0.0 changes how something already works.

## 1.0.0

The first release.

**What it does**
- Follows every path from the internet to every server, through each firewall rule, route, peering link,
  load balancer and port forward, and reports each public address as reachable, restricted (with the
  allowed sources), blocked (with the exact gate) or unknown (never called safe).
- Checks the reply path too: a reply that leaves by a NAT gateway or another firewall breaks the connection.
- IPv4 and IPv6 side by side, TCP and UDP, every port, in one run.
- Labels AI assets with their reasons (GPU sizes on all three clouds, AI images, names and tags, AI-specific
  ports) and lists them first. Marks Azure OpenAI / AI Services, AI Search and Machine Learning workspaces as
  open, restricted or private.

**What it reads**
- AWS: VPCs, subnets, route tables, internet and NAT gateways, network ACLs, security groups (with group
  references), Elastic IPs, IPv6, peering, Transit Gateway, Application and Network Load Balancers.
- Azure: virtual networks, NSGs (service tags, application security groups), routes, peering, Azure
  Firewall (policies, DNAT, network rules, classic rules), load balancers, Application Gateway, public IPs,
  managed AI services.
- Google Cloud: VPC networks, firewall rules (tags, service accounts), hierarchical and network firewall
  policies, tagged routes, peering, external IPv4 and IPv6, passthrough and proxy load balancers.
- Read-only exporters for each cloud: `reachsight export aws | azure | gcp`.

**The app and reports**
- Window with summary tiles, findings, every gate in plain words, managed AI services, warnings, and a
  tab that states what it cannot tell you.
- HTML (self-contained, nothing in it can run), JSON, CSV (formula-safe) and SARIF reports.
- `--fail-on reachable | ai` for pipelines.
- Optional: `prove` (TCP connect to your own exported addresses only, rate-limited, opt-in) and `ask`
  (questions answered by a model on this computer through Ollama; never a paid service).
- Windows program; Windows, Linux and macOS with Python 3.10 or newer. No dependencies.

**How it was tested**
- Two checkers that share no code (the engine and a one-packet-at-a-time reference) agreed on
  1,000,000 random networks and 59,825,832 packets: 0 disagreements.
- The same test caught 12 of 12 deliberately planted bugs.
- Realistic AWS, Azure and Google Cloud test estates; about 4,500 damaged exports with 0 crashes;
  75 automated tests on Windows, Linux and macOS.
