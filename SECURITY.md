# Security

ReachSight reads exports of your cloud networks: addresses, firewall rules and routes. It is built so that
nothing it reads can change your cloud, leave your computer, or run as code.

## Reporting a vulnerability

Please report it privately through GitHub: **Security › Report a vulnerability** on this repository.
Include the version (`reachsight --version`), what you ran and, if you can, a small made-up export that
shows the problem. Please do not attach real exports from your organisation.

| Version | Supported |
|---|---|
| 1.0.x | yes |

## What the design protects

| Boundary | Threat | Control |
|---|---|---|
| **Tool → your cloud** | Changing a setting | The analysis never connects to a cloud. The exporters (and `live`, which runs them) use the cloud's own CLI with your login and only call `list`, `describe`, `get` and `show`. Fixes are suggestions in the report; ReachSight never applies them |
| **Exports → tool** | Crafted or damaged files meant to crash it | Every translator turns bad input into a clear message. Tested with about 4,500 damaged exports: 0 crashes. Paths stop after 64 hops, so routing loops end |
| **Tool → network** | Sending your network map anywhere | The analysis has no network code. Only two optional modes connect, and only when asked: `prove` (TCP connect to your own exported addresses, at most 2 a second and 200 in total, no data sent) and `ask` (Ollama on 127.0.0.1 only; any other address is refused) |
| **Secrets** | A password or key ending up in an export or report | The Azure exporter removes values whose names look like passwords, secrets, keys, connection strings, SAS tokens or custom data before writing. Terraform files are read for network fields only; nothing else from them reaches a report. ReachSight never prints secrets |
| **Reports → readers** | A report that runs code | HTML reports escape every value and carry a content policy that blocks scripts and outside requests. CSV cells cannot start a spreadsheet formula |
| **Supply chain** | A dependency being swapped | Python's standard library only. Nothing to download, nothing to pin. Release files come with SHA256SUMS.txt |

## What it does not protect

- Reports list your public addresses, open ports and internal names. Treat them as internal documents.
- A wrong "blocked" would be the worst mistake this tool can make. Every result is checked against a second,
  independent checker (see `docs/TESTING.md`), but a model is only as complete as the export: anything
  outside it (on-premises firewalls, other accounts) is not seen.
