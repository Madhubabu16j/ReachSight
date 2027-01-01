# Changelog

All notable changes are listed here. Versions follow [semantic versioning](https://semver.org):
1.0.1 fixes bugs, 1.1.0 adds features, 2.0.0 changes how something already works.

## 1.2.0

**New**
- **Cloud services (Azure).** Storage accounts, web and function apps, SQL, Cosmos DB, PostgreSQL, MySQL,
  Key Vault, Service Bus, Event Hubs and container registries are marked open, restricted, private or
  unknown from their own network settings. SQL servers with "Allow Azure services" on are called out (any
  Azure resource, including other customers', can connect). Shown in a new "Cloud services" tab with a
  filter, and in every report (HTML, JSON `cloud_services`, CSV, SARIF rule PL006).
- **Connect.** Read AWS, Azure or Google Cloud from the app, with the command-line login you already have.
  The window says what it will read, shows progress line by line, and opens the result. Nothing is typed in
  and nothing is changed in the cloud.
- **No command line? Use the browser shell.** Help explains how to run the read-only export in Azure Cloud
  Shell, AWS CloudShell or Google Cloud Shell and download it as one zip. Open… and `scan` now take that zip.
- **Help** inside the app: the three ways to start, what each cloud needs, and what every result means.
- **Plainer words.** Tabs are "Open to the internet", "Outbound (AI)", "Managed AI", "Cloud services",
  "Can't tell" and "What it can't see". The demo explains itself in a note above the tabs.
- **"Fix these first"** at the top of the HTML report: AI servers, managed AI and data services that are
  open, in that order.
- Light and dark theme, and the Save button asks which format (Excel, Word, PDF, web page, CSV, JSON).
- `--full-outbound` checks every server's outbound access with no time limit (see Fixed).

**Fixed**
- **Large estates are fast.** The outbound check could run for more than 15 minutes on a few thousand
  servers; it now takes seconds (675 servers: 3 to 5 seconds). AI servers are always checked first; any
  other server that would take over 30 seconds, or anything past 2 minutes in total, is marked "not
  checked", never safe.
- A network security group with its own rule named like one of Azure's default rules (for example
  `DenyAllInBound`) no longer stops the whole report.
- The Azure export runs at most 10 reads at once, shows progress per resource type, and clears old files
  when it writes into the same folder again, so two reads never mix.
- Cloud tool errors are explained in plain words: a proxy or antivirus checking secure connections, not
  signed in, or no permission. Connect never says "Done" when nothing was read.
- The app fits the screen, long lists scroll, and servers with the same outbound answer are grouped, so 200
  AI servers stay one screen instead of hundreds of lines.
- The Windows program is smaller: 9 MB instead of 11 MB (unused parts of Python are left out).

Tested against a real hub-and-spoke Azure estate (hubs in other subscriptions, PaaS services): thousands of
servers analysed in seconds.

## 1.1.1

**New**
- **Word, Excel and PDF reports**, from the app's Save button or `--out report.docx` / `.xlsx` / `.pdf`. Word and
  PDF draw every path as boxes, gate by gate, with its fix; Excel has one sheet each for the findings, every
  path step, managed AI and outbound. Made with Python's standard library only.
- **Apps for macOS and Linux**: `ReachSight-1.1.1-macos-arm64.zip` and `ReachSight-1.1.1-linux-x64.tar.gz`,
  next to the Windows program. Python is not needed.
- **The path as boxes in the app.** Clicking a finding draws the whole path, gate by gate (green means the
  gate lets the traffic through), with the fix right under it; the step-by-step text follows.
- New explainer video: what other tools do, and what ReachSight adds. A short how-to video shows how to read
  the app.

**Fixed**
- Prove refuses the demo, whose addresses are made up; it only tests addresses from your own export.
- The Prove window no longer wraps its lines, and the Managed AI tab explains what it lists.

## 1.1.0

**New**
- **The fix.** Every open path names the one rule to change, proven by removing it and running the whole
  analysis again. Rules the cloud will not let you delete (Azure's default NSG rules) are never suggested.
  When no single rule closes a path, the rules that each open part of it are listed.
- **Outbound view.** For every server, AI first: can it reach the whole internet, some of it, only named
  websites (Azure Firewall application rules), or nothing, and by which way out (its own public address, a
  NAT gateway, or the cloud's default outbound access). Shown in a new "Outbound (AI)" tab and every report.
- **Terraform.** `scan` reads `terraform show -json` plans and state for `aws`, `azurerm` and `google`,
  including modules, so a change can be checked before it is applied.
- **`diff`** compares two scans (exports, Terraform files or saved JSON reports): newly reachable, closed and
  changed paths, wider outbound access and managed AI services that became more open. `--fail-on new` for
  pipelines.
- **`live`** exports with your own login into a temporary folder and scans it, in one step.
- **More managed AI:** SageMaker notebook instances and Studio domains with direct internet access; Vertex
  AI endpoints (export with `--ai-region`). Google TPU and A4 machine types count as AI accelerators.
- **NAT gateways** are modelled on all three clouds (AWS NAT and egress-only gateways, Azure NAT gateway and
  default outbound access, Google Cloud NAT).
- Each report opens with one line comparing the result with a tool that reads one rule at a time.
- The HTML report draws each path as a row of gates; the full list folds away.

**Fixed**
- A finding that mixed ports with different sources (for example 443 from anyone, 22 from the office) said
  "from anyone" for all of them. Each port now lists its own sources, and a finding is only "reachable" when
  some port is open to anyone.
- Azure: the `AzureLoadBalancer` service tag no longer counts as internet traffic, which had produced a path
  that cannot exist.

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
