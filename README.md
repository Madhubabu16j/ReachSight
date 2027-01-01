<img src="assets/logo.png" width="96" alt="ReachSight logo">

# ReachSight: which servers, and which AI, can the internet really reach?

[![CI](https://github.com/Madhubabu16j/ReachSight/actions/workflows/ci.yml/badge.svg)](https://github.com/Madhubabu16j/ReachSight/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg?logo=python&logoColor=white)](#quick-start)
[![Windows | Linux | macOS](https://img.shields.io/badge/Windows%20%7C%20Linux%20%7C%20macOS-555.svg)](#download)
[![AWS · Azure · Google Cloud](https://img.shields.io/badge/AWS%20%C2%B7%20Azure%20%C2%B7%20Google%20Cloud-555.svg)](#what-it-reads)
[![Offline](https://img.shields.io/badge/network-none-555.svg)](SECURITY.md)

**A public IP address is not the same as an open door. ReachSight follows every path from the internet,
through each firewall rule, route, peering link, load balancer and port forward, and tells you which servers
are really reachable, on which ports, from where. AI servers come first. It also shows where your AI
workloads can send data, and the one rule to change to close each path.**

<img src="docs/screenshots/app.png" alt="ReachSight app on the demo: 11 public addresses, 8 servers open to the internet, 5 of them AI, with every gate on the path drawn as boxes" width="100%">

## Contents

- [Why ReachSight](#why-reachsight)
- [How it compares](#how-it-compares)
- [What it reads](#what-it-reads)
- [A tour](#a-tour)
- [Download](#download)
- [Quick start](#quick-start)
- [Getting the exports](#getting-the-exports)
- [Reports](#reports)
- [Compare two scans](#compare-two-scans)
- [Optional: prove it, and ask it](#optional-prove-it-and-ask-it)
- [How it works](#how-it-works)
- [Validation](#validation)
- [Limitations](#limitations)
- [For developers](#for-developers)

## Why ReachSight

Most cloud tools list "resources with a public IP". That list is wrong in both directions:

| What the list says | What is actually true |
|---|---|
| "This VM has a public IP, so it is exposed" | Its replies are routed to a NAT gateway or a firewall, so the public IP does not work at all |
| "This database has no public IP, so it is safe" | A port-forwarding rule on a hub firewall, two networks away, sends port 1433 straight to it |
| "The NSG allows 8888 from the internet" | The subnet's own rule list, a route, or an organization policy closes it before it gets there |

AI made this urgent. Self-hosted model servers, notebooks and GPU boxes are set up fast, often outside the
usual review. In January 2026 SentinelLABS and Censys counted **175,108 Ollama servers open to the internet**;
in 2024 the "ShadowRay" attacks took over exposed Ray dashboards (CVE-2023-48022). Managed services such as
Azure OpenAI accept internet traffic by default unless someone turns that off.

ReachSight answers the one question that matters, **for every public address, gate by gate**, and puts AI
first:

- **Reachable:** anyone on the internet can open a connection to this server and port.
- **Restricted:** only some addresses can (for example your office). It lists them.
- **Blocked:** it names the exact rule or route that stops it.
- **Unknown:** the path goes through something it cannot see inside (a third-party firewall, a VPN, an
  appliance). It never calls those safe.

Every answer shows the full path, in plain words, and two more things:

- **The fix.** For each open path, ReachSight removes each rule on the path in turn, runs the whole
  analysis again, and names the rule whose removal really closes it (the one closest to the server, and not
  a rule the cloud will not let you delete). If no single rule closes it, it says so and lists them.
- **The way out.** For every server, and AI first, it follows the traffic the other way: outbound rules,
  routes, firewalls, then the way out (its own public address, a NAT gateway, or the cloud's default
  outbound access). "support-bot can reach any website" matters: an AI agent that is tricked by prompt
  injection can send your data anywhere it can reach.

Each report starts with one line such as: *11 servers checked → 8 truly reachable → 2 more look open but
are blocked on the way. A tool that reads one rule at a time would raise 8 "open to the internet"
warnings.*

## How it compares

Checked on 31 December 2026. Corrections are welcome.

| Tool | Follows the whole path (routes, firewalls, NAT, load balancers, replies) | Clouds | Runs offline on an export | Cost |
|---|---|---|---|---|
| **ReachSight** | Yes, for every public address at once, IPv4 and IPv6 | AWS · Azure · Google Cloud, and Terraform | Yes | Free, MIT |
| [Prowler Attack Paths](https://docs.prowler.com/user-guide/tutorials/prowler-app-attack-paths) | A graph of exposure, lateral movement and identity, built on Cartography | AWS (others planned) | Self-hosted server and graph database | Free open source; paid cloud service |
| [Cartography](https://github.com/cartography-cncf/cartography) | Marks compute as internet-exposed from security-group and similar rules | AWS · Azure · Google Cloud and many more | Needs a graph database | Free open source |
| [AWS Reachability Analyzer](https://docs.aws.amazon.com/vpc/latest/reachability/what-is-reachability-analyzer.html) / [Network Access Analyzer](https://docs.aws.amazon.com/vpc/latest/network-access-analyzer/what-is-network-access-analyzer.html) | Yes, very exact, on the live account | AWS only | No, runs in AWS | Charged per analysis / per network interface |
| Azure Network Watcher, Google Connectivity Tests | Yes, one source and destination at a time, on the live account | Their own cloud | No | Part of the cloud |

ReachSight does not do identity paths (who can sign in, IAM roles); Prowler and Cartography do. Use them
together.

## What it reads

| Cloud | What is modelled |
|---|---|
| **AWS** | VPCs, subnets, route tables, internet and NAT gateways, network ACLs (stateless, replies checked), security groups (including references to other groups), Elastic IPs, IPv6, VPC peering, Transit Gateway route tables, Application and Network Load Balancers with client-IP preservation |
| **Azure** | Virtual networks, subnets, NSGs (service tags, application security groups), route tables and system routes, peering (including "forwarded traffic"), Azure Firewall (policies with parents, DNAT, network rules, classic rules), load balancers, Application Gateway, public IPs (Standard SKU closed by default), Azure OpenAI / AI Services, AI Search and Machine Learning workspaces; storage, web and function apps, SQL, Cosmos DB, PostgreSQL, MySQL, Key Vault, Service Bus, Event Hubs and container registries (their own network settings) |
| **Google Cloud** | VPC networks, subnets, firewall rules (tags, service accounts, deny wins a tie), hierarchical and network firewall policies (`goto_next`), routes that apply to tagged instances, peering, external IPv4 and IPv6, passthrough and proxy load balancers (Google front ends), Cloud NAT, Vertex AI endpoints |
| **Terraform** | `terraform show -json` of a plan or of the state, for `aws`, `azurerm` and `google` resources, including modules. Addresses that are only known after apply get clearly marked placeholders, so you can check a change **before** it is deployed |

AWS also covers SageMaker notebook instances and Studio domains with direct internet access. Azure also
covers NAT gateways, default outbound access and Azure Firewall application rules (the website names they
allow). IPv4 and IPv6 are checked side by side, in the same run.

**AI assets** are labelled with their reasons: GPU and accelerator sizes on all three clouds, AI images,
names and tags, and ports that belong to AI tools (Ollama 11434, Ray 8265, Qdrant, Milvus). A common port
such as 8000 only counts together with another sign, so an ordinary web server is not flagged.

## A tour

### Every gate, in plain words
Pick a finding to see why it is reachable: the public address, the load balancer or firewall rule that
forwards it, every filter rule that allows it, and the route the reply takes back out. If any gate closes,
the finding is not there.

### Managed AI services
<img src="docs/screenshots/managed.png" alt="Managed AI services tab: Azure OpenAI open to anyone, AI Search limited to one address, a private Azure OpenAI with a private endpoint" width="100%">

Azure OpenAI, AI Search and Machine Learning workspaces, SageMaker notebooks and Studio domains, and
Vertex AI endpoints are marked **open**, **restricted** (with the allowed addresses) or **private**, with
private endpoints and API-key sign-in noted. Amazon Bedrock has no network setting of its own (access is
decided by IAM), so it is not listed.

### Cloud services
<img src="docs/screenshots/services.png" alt="Cloud services tab: an open storage account and web app, a SQL server with Allow Azure services on, a restricted storage account" width="100%">

Storage, apps, databases, Key Vault, messaging and registries have no server and no firewall path: each
one's own network setting decides who can reach it. Data services that are open come first; SQL servers
with "Allow Azure services" on are called out.

### Outbound (AI)
<img src="docs/screenshots/outbound.png" alt="Outbound (AI) tab: AI servers that can reach anywhere on the internet, and through which NAT gateway or public address" width="100%">

### What it can and cannot tell you
<img src="docs/screenshots/limits.png" alt="What it can't see tab: what ReachSight can tell you, what it cannot, and what it sends (nothing)" width="100%">

The limits are part of the app, not hidden in a footnote.

## Download

| You have | Get |
|---|---|
| **Windows** | `ReachSight-1.2.0-windows-x64.exe` from [Releases](../../releases): the app and the command line in one program. Python is not needed |
| **macOS** (Apple silicon) | `ReachSight-1.2.0-macos-arm64.zip`: unzip and open `ReachSight.app`. It is not signed by Apple, so the first time right-click it and choose **Open**. Python is not needed |
| **Linux** (x64) | `ReachSight-1.2.0-linux-x64.tar.gz`: unpack and run `./ReachSight`. Python is not needed |
| **Windows, Linux or macOS with Python 3.10+** | `reachsight-1.2.0-py3-none-any.whl` from [Releases](../../releases), then `pipx install reachsight-1.2.0-py3-none-any.whl` (or `pip install`). This adds the `reachsight` command and the `reachsight-app` window |

Check a download against `SHA256SUMS.txt`: `certutil -hashfile FILE SHA256` on Windows,
`sha256sum -c SHA256SUMS.txt` on Linux and macOS.

ReachSight has no dependencies outside Python's standard library. The window uses Tkinter, which comes with
Python on Windows and macOS (python.org); on Linux install `python3-tk` if your distribution splits it out.

It is a desktop and command-line tool. There is no phone version: iOS and Android cannot run it, and it has
nothing to do on a phone.

## Quick start

```
reachsight                 # open the app
reachsight demo            # see it work on a built-in estate across AWS · Azure · Google Cloud
reachsight scan aws-export azure-export gcp-export --out report.html
reachsight scan plan.json                       # a Terraform plan: check before you apply
reachsight live aws --region eu-west-1          # export with your own login, then scan, in one step
```

`scan` finds out by itself whether each folder holds an AWS, Azure or Google Cloud export. Several can be
read together.

## Getting the exports

Three ways, all read-only, all with **your own login**:

1. **Connect…** in the app reads AWS, Azure or Google Cloud with the command-line login you already have
   (`az login`, `aws configure` or `aws sso login`, `gcloud auth login`).
2. **No command line on your computer?** Use the cloud's browser shell (Azure Cloud Shell, AWS CloudShell,
   Google Cloud Shell). It is already signed in and has Python. Upload the wheel from Releases, then:
   ```
   pip install --user reachsight-*.whl
   python3 -m reachsight export azure --out mydata     # or: export aws --region R / export gcp --project P
   zip -r mydata.zip mydata
   ```
   Download `mydata.zip` and open it with **Open… > A file…** (or `reachsight scan mydata.zip`).
3. **The command line**, below.

The exporters only list and describe. They never change anything.

| Cloud | Command | Permission needed |
|---|---|---|
| **AWS** | `reachsight export aws --out aws-export --region eu-west-1 [--region …] [--profile p]` | `ReadOnlyAccess` (or `SecurityAudit` plus `elasticloadbalancing:Describe*`) |
| **Azure** | `reachsight export azure --out azure-export [--subscription ID …]` | `Reader` on the subscriptions |
| **Google Cloud** | `reachsight export gcp --out gcp-export --project P [--project …] [--organization ORG] [--ai-region R …]` | `Compute Network Viewer` (plus `Compute Organization Firewall Policy Viewer` for organization policies). Include the Shared VPC host project |

Secrets are removed from the Azure export as it is written (passwords, keys, connection strings, custom data).

For Terraform, run `terraform show -json plan.out > plan.json` (or `terraform show -json > state.json`)
and scan that file. Terraform state can hold secrets: ReachSight reads only network fields and never prints
anything else, but treat the file with care.

## Reports

| Format | For |
|---|---|
| **HTML** | People. One file, opens offline, nothing in it can run |
| **Word** (.docx) | Sharing and review: every path drawn as boxes, gate by gate, with its fix |
| **Excel** (.xlsx) | Sorting and filtering: one sheet each for findings, path steps, managed AI, outbound |
| **PDF** | Printing and sending, with the same path boxes |
| **JSON** | Everything, for other tools |
| **CSV** | Any spreadsheet. Cells cannot start a formula, so a resource named `=HYPERLINK(…)` cannot run |
| **SARIF** | Code-scanning dashboards (GitHub, Azure DevOps) |

```
reachsight scan EXPORT --out report.html          # format from the extension
reachsight scan EXPORT --out report.docx          # also .xlsx .pdf .csv .sarif .json
reachsight scan EXPORT --fail-on ai               # exit code 1 if any AI asset is reachable (pipelines)
```

Every format carries the fix for each finding and the outbound results.

## Compare two scans

```
reachsight scan EXPORT --out last-month.json
reachsight diff last-month.json EXPORT            # what is newly reachable, closed or changed
reachsight diff old-plan.json new-plan.json --fail-on new   # exit code 1 if anything new opens
```

Each side can be an export folder, a Terraform file, or a saved JSON report. The result lists newly
reachable paths (with their fix), closed ones, changed ports or sources, wider outbound access and managed
AI services that became more open, as text, JSON or HTML.

## Optional: prove it, and ask it

Both are off unless you ask for them.

- **Prove** (`reachsight prove EXPORT --i-own-these`, or **Prove…** in the app) opens a plain TCP
  connection to each address and port the model says is reachable, then closes it. It only uses addresses
  from your export, sends no data, makes at most 2 connections a second and 200 in total. Only run it on
  addresses you own or may test.
- **Ask** (`reachsight ask EXPORT "Which AI servers are open?"`, or **Ask (local AI)**) answers questions
  about the report with a model running **on this computer** through [Ollama](https://ollama.com). It talks
  only to `127.0.0.1`. No paid service, no key, nothing leaves the computer.

## How it works

1. Each cloud's export is translated into one cloud-neutral model: networks, subnets, servers, firewalls,
   filters, routes and links ([the exact rules](docs/SEMANTICS.md)).
2. The engine starts at every public address with all of the internet's traffic at once (every source
   address, every port, TCP and UDP, IPv4 and IPv6) and carries it through each gate. Each gate removes what
   it blocks, and names itself in the path.
3. At every server it reaches, the reply path is checked too: a reply that leaves by a NAT gateway or a
   different firewall breaks the connection, so that finding is dropped.
4. AI labels and managed-service checks are added, and the findings are sorted, AI first.

The cloud rules come from official documentation, each with a link ([design note](docs/DESIGN.md), section 8).

## Validation

ReachSight is checked by two programs that share no code: the engine, which works on whole sets of traffic,
and a reference checker that follows one packet at a time ([how](docs/TESTING.md)).

- **1,000,000 random networks, 59,825,832 packets: 0 disagreements** between the two.
- **12 of 12 deliberately planted bugs caught** by the same test, so it is known to find mistakes.
- Realistic AWS, Azure and Google Cloud test estates with known answers.
- About 4,500 damaged export files: 0 crashes.
- 125 automated tests on Windows, Linux and macOS on every change, including the proof behind each fix:
  for every open path in the demo and in 150 random networks, removing the named rule really closes it.

## Limitations

- **It reads configuration.** It does not know whether a program is listening on an open port (use Prove).
- **Cloud services are judged by their own network setting only.** OPEN means anyone can try to connect; a
  sign-in or key may still be needed. Private endpoints are noted, not followed.
- **It does not check identity.** Who can sign in, keys and passwords are out of scope.
- **Outside the export, nothing is known:** on-premises firewalls, CDN and DNS rules, other accounts.
- **Marked UNKNOWN, never safe:** third-party firewalls and appliances, VPN gateways, AWS Network Firewall,
  gateway load balancers, Azure Virtual WAN hubs.
- **Not yet proven on live networks:** three cloud behaviours (Azure peering flag direction, Google external
  IP replies without an internet route, AWS NLB replies for IP targets) follow the documentation but have not
  been tested on a real account yet.
- Google Cloud network endpoint groups (NEGs) behind load balancers are not followed yet.
- **Outbound names:** firewall application rules that allow website names are listed, but where those names
  lead is not resolved (that would need DNS).
- **Bedrock and other identity-only AI services** have no network setting, so they are out of scope.
- **Not yet tested on real estates from other people, or judged by the clouds' own analyzers.** The
  checks above are against the published cloud behaviour and the two-checker test; a comparison against
  AWS Reachability Analyzer and real customer estates has not been done, because it needs live accounts.

## Video and landing page

- Two videos are attached to the release, each with a smaller `-phone` copy: `ReachSight-short.mp4` (under two
  minutes, for posting) and `ReachSight-explainer.mp4` (three minutes, the full tour).
  They are built from `video/` (scenes, voice; the short cut's script is `video/short/script.txt`) with
  `python video/voices.py` and `python video/build.py [--short]`.
- `site/` is a ready-to-publish landing page (plain HTML, no scripts). Put `ReachSight-short.mp4` beside
  it as `reachsight-video.mp4`, then publish the folder with GitHub Pages or any static host.

## For developers

```
python -m unittest discover -s tests            # the test suite
python tests/fuzz.py --count 20000 --workers 8  # the two checkers against each other
python tests/fuzz.py --count 2000 --mutants     # check the fuzzer still catches the 12 planted bugs
python tools/build_windows.py                   # the Windows program, the wheel and SHA256SUMS.txt
```

MIT licence. Security reports: see [SECURITY.md](SECURITY.md).

## Acknowledgements and legal

- The cloud behaviour comes from the public documentation of Amazon Web Services, Microsoft Azure and Google
  Cloud ([sources](docs/DESIGN.md)). The Ollama count comes from public SentinelLABS and Censys research.
- AWS, Azure, Google Cloud, Terraform, Ollama and other names are trademarks of their owners. ReachSight is
  an independent project and is not made, endorsed or supported by any of them.
- Provided under the MIT licence, without warranty. Results describe configuration, not a guarantee of
  security; use Prove only on addresses you own or may test.
