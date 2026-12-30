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
are really reachable, on which ports, from where. AI servers come first.**

<img src="docs/screenshots/app.png" alt="ReachSight app: 11 public addresses checked, 8 servers reachable, 4 of them AI assets, with every gate on the path listed in plain words" width="100%">

## Contents

- [Why ReachSight](#why-reachsight)
- [What it reads](#what-it-reads)
- [A tour](#a-tour)
- [Download](#download)
- [Quick start](#quick-start)
- [Getting the exports](#getting-the-exports)
- [Reports](#reports)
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

Every answer shows the full path, in plain words.

## What it reads

| Cloud | What is modelled |
|---|---|
| **AWS** | VPCs, subnets, route tables, internet and NAT gateways, network ACLs (stateless, replies checked), security groups (including references to other groups), Elastic IPs, IPv6, VPC peering, Transit Gateway route tables, Application and Network Load Balancers with client-IP preservation |
| **Azure** | Virtual networks, subnets, NSGs (service tags, application security groups), route tables and system routes, peering (including "forwarded traffic"), Azure Firewall (policies with parents, DNAT, network rules, classic rules), load balancers, Application Gateway, public IPs (Standard SKU closed by default), Azure OpenAI / AI Services, AI Search and Machine Learning workspaces |
| **Google Cloud** | VPC networks, subnets, firewall rules (tags, service accounts, deny wins a tie), hierarchical and network firewall policies (`goto_next`), routes that apply to tagged instances, peering, external IPv4 and IPv6, passthrough and proxy load balancers (Google front ends) |

IPv4 and IPv6 are checked side by side, in the same run.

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

Azure OpenAI, AI Search and Machine Learning workspaces are marked **open**, **restricted** (with the
allowed addresses) or **private**, with private endpoints and API-key sign-in noted.

### What it can and cannot tell you
<img src="docs/screenshots/limits.png" alt="Limits tab: what ReachSight can tell you, what it cannot, and what it sends (nothing)" width="100%">

The limits are part of the app, not hidden in a footnote.

## Download

| You have | Get |
|---|---|
| **Windows** | `ReachSight-1.0.0-windows-x64.exe` from [Releases](../../releases): the app and the command line in one program. Python is not needed |
| **Windows, Linux or macOS with Python 3.10+** | `reachsight-1.0.0-py3-none-any.whl` from [Releases](../../releases), then `pipx install reachsight-1.0.0-py3-none-any.whl` (or `pip install`). This adds the `reachsight` command and the `reachsight-app` window |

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
```

`scan` finds out by itself whether each folder holds an AWS, Azure or Google Cloud export. Several can be
read together.

## Getting the exports

You export with **your own login** and the cloud's own command-line tool; ReachSight only reads the files.
The exporters only list and describe. They never change anything.

| Cloud | Command | Permission needed |
|---|---|---|
| **AWS** | `reachsight export aws --out aws-export --region eu-west-1 [--region …] [--profile p]` | `ReadOnlyAccess` (or `SecurityAudit` plus `elasticloadbalancing:Describe*`) |
| **Azure** | `reachsight export azure --out azure-export [--subscription ID …]` | `Reader` on the subscriptions |
| **Google Cloud** | `reachsight export gcp --out gcp-export --project P [--project …] [--organization ORG]` | `Compute Network Viewer` (plus `Compute Organization Firewall Policy Viewer` for organization policies). Include the Shared VPC host project |

Secrets are removed from the Azure export as it is written (passwords, keys, connection strings, custom data).

## Reports

| Format | For |
|---|---|
| **HTML** | People. One file, opens offline, nothing in it can run |
| **JSON** | Everything, for other tools |
| **CSV** | Excel. Cells cannot start a formula, so a resource named `=HYPERLINK(…)` cannot run |
| **SARIF** | Code-scanning dashboards (GitHub, Azure DevOps) |

```
reachsight scan EXPORT --out report.html          # format from the extension
reachsight scan EXPORT --fail-on ai               # exit code 1 if any AI asset is reachable (pipelines)
```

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
- 75 automated tests on Windows, Linux and macOS on every change.

## Limitations

- **It reads configuration.** It does not know whether a program is listening on an open port (use Prove).
- **It does not check identity.** Who can sign in, keys and passwords are out of scope.
- **Outside the export, nothing is known:** on-premises firewalls, CDN and DNS rules, other accounts.
- **Marked UNKNOWN, never safe:** third-party firewalls and appliances, VPN gateways, AWS Network Firewall,
  gateway load balancers, Azure Virtual WAN hubs.
- **Not yet proven on live networks:** three cloud behaviours (Azure peering flag direction, Google external
  IP replies without an internet route, AWS NLB replies for IP targets) follow the documentation but have not
  been tested on a real account yet.
- Google Cloud network endpoint groups (NEGs) behind load balancers are not followed yet.

## Video and landing page

- A two-minute explainer, `ReachSight-explainer.mp4` (and a smaller `-phone` copy), is attached to the release.
  It is built from `video/` (script, scenes, voice) with `python video/voices.py` and `python video/build.py`.
- `site/` is a ready-to-publish landing page (plain HTML, no scripts). Put `ReachSight-explainer.mp4` beside
  it as `reachsight-video.mp4`, then publish the folder with GitHub Pages or any static host.

## For developers

```
python -m unittest discover -s tests            # the test suite
python tests/fuzz.py --count 20000 --workers 8  # the two checkers against each other
python tests/fuzz.py --count 2000 --mutants     # check the fuzzer still catches the 12 planted bugs
python tools/build_windows.py                   # the Windows program, the wheel and SHA256SUMS.txt
```

MIT licence. Security reports: see [SECURITY.md](SECURITY.md).
