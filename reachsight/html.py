"""One self-contained HTML report: no scripts, no outside links, every value escaped."""
import base64
import datetime
import html
import os

from . import __version__, ai
from . import findings as fnd

CSS = """
:root{--bg:#0d1218;--card:#141b23;--line:#243040;--ink:#eef6f4;--mute:#93a1ad;--acc:#2ee6c5;--red:#ff6b6b;--amb:#ffc35c;--blu:#7ab8ff}
@media (prefers-color-scheme: light){:root{--bg:#f6f8fa;--card:#fff;--line:#dde3ea;--ink:#111a22;--mute:#5a6876;--acc:#0b9f86;--red:#c62828;--amb:#a86400;--blu:#1f5fbf}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 "Segoe UI",system-ui,-apple-system,sans-serif}
main{max-width:1100px;margin:0 auto;padding:32px 20px 60px}
header{display:flex;align-items:center;gap:14px;margin-bottom:8px}header img{width:44px;height:44px}
h1{font-size:26px;margin:0}h2{font-size:19px;margin:34px 0 10px}.mute{color:var(--mute)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:22px 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}.tile b{display:block;font-size:30px}
.f{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--red);border-radius:10px;padding:12px 16px;margin:10px 0}
.f.restricted{border-left-color:var(--amb)}.f.unknown{border-left-color:var(--blu)}.f.private{border-left-color:var(--acc)}
.tag{display:inline-block;font-size:12px;font-weight:600;padding:1px 8px;border-radius:99px;margin-right:6px;border:1px solid currentColor}
.tag.reachable,b.reachable,.tag.open{color:var(--red)}.restricted .tag.s{color:var(--amb)}.ai{color:var(--acc)}
.path{font:12.5px/1.7 Consolas,"Cascadia Mono",monospace;color:var(--mute);word-break:break-all;margin-top:6px}
ul{margin:6px 0 0 18px;padding:0}li{margin:3px 0}footer{margin-top:40px;font-size:13px}
.lead{font-size:16px;margin:6px 0 0}.fix{margin-top:8px;padding:8px 12px;border-radius:8px;background:rgba(46,230,197,.08);border:1px solid var(--line)}
.chain{display:flex;flex-wrap:wrap;align-items:center;gap:4px;margin-top:8px}.chain span.n{font-size:12px;padding:3px 8px;border-radius:6px;border:1px solid var(--line);background:var(--bg)}
.chain span.a{color:var(--mute);font-size:12px}.chain .k-public{color:var(--red)}.chain .k-endpoint{color:var(--acc);font-weight:600}.chain .k-return{color:var(--mute)}
details{margin-top:6px}summary{cursor:pointer;color:var(--mute);font-size:13px}
"""


def e(x):
    return html.escape("" if x is None else str(x), quote=True)


def logo_data():
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logo.png")
    if os.path.exists(p):
        with open(p, "rb") as fh:
            return "data:image/png;base64," + base64.b64encode(fh.read()).decode()
    return ""


def chain(path):
    """The path as a row of gates: a diagram made of text, so it needs no script and no picture."""
    label = {"public": "internet → public address", "endpoint": "server", "device": "device", "filter": "filter",
             "route": "route", "link": "link", "return": "reply goes back"}
    parts = []
    for step in path:
        kind, _, rest = step.partition(":")
        short = rest.rsplit(":", 1)[-1] if kind in ("filter", "route", "return") else rest
        parts.append(f"<span class='n k-{e(kind)}' title='{e(fnd.describe(step))}'>{e(label.get(kind, kind))}: {e(short)}</span>")
    return "<div class='chain'>" + "<span class='a'>→</span>".join(parts) + "</div>"


RISKY = ("Storage account", "SQL server", "Cosmos DB", "PostgreSQL", "MySQL", "Key Vault", "Container registry")


def fix_first(reach, ai_reach, open_managed, open_services):
    """A short plain list at the top: what to look at first, most worrying first. The sections below have detail."""
    items = []
    ai_names = sorted({getattr(f, "target_name", None) or f.target for f in ai_reach})
    if ai_names:
        items.append(f"<b>{len(ai_names)} AI server(s) anyone on the internet can reach</b>: " + e(", ".join(ai_names[:8])))
    if open_managed:
        items.append(f"<b>{len(open_managed)} managed AI service(s) open to everyone</b>: "
                     + e(", ".join(sorted(m['name'] for m in open_managed)[:8])))
    data = sorted((m for m in open_services if m.get("service") in RISKY), key=lambda m: (m.get("service"), m["name"]))
    if data:
        items.append(f"<b>{len(data)} data service(s) open to the internet</b> (storage, databases, Key Vault, "
                     "registries usually should not be): "
                     + e(", ".join(f"{m['name']} ({m.get('service')})" for m in data[:10]))
                     + (f" and {len(data) - 10} more" if len(data) > 10 else ""))
    servers = sorted({f.target for f in reach} - {f.target for f in ai_reach})
    if servers:
        items.append(f"<b>{len(servers)} other server(s) reachable from the internet</b>: check each one is meant to be")
    apps = [m for m in open_services if m.get("service") not in RISKY]
    if apps:
        items.append(f"{len(apps)} app(s) open to the internet (normal for public sites and APIs; check the ones that "
                     "should be internal)")
    if not items:
        return "<h2>Fix these first</h2><p>Nothing open to the internet was found.</p>"
    return "<h2>Fix these first</h2><ol>" + "".join(f"<li>{x}</li>" for x in items) + "</ol>"


def render(topo, regions, warnings=(), sources=()):
    fs = fnd.build(topo, regions)
    reach = [f for f in fs if f.status != "blocked"]
    reached_entries = {f.entry for f in reach}
    unknown = [f for f in fs if f.status == "blocked" and f.unknown and f.entry not in reached_entries]
    managed = fnd.ai_managed(topo)
    open_managed = [m for m in managed if m.get("public") == "open"]
    services = fnd.paas(topo)
    open_services = [m for m in services if m.get("public") == "open"]
    ai_reach = [f for f in reach if f.ai]
    out = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
           f"<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; img-src data:; style-src 'unsafe-inline'\">"
           f"<title>ReachSight report</title><style>{CSS}</style></head><body><main>"]
    lg = logo_data()
    img = '<img alt="" src="' + lg + '">' if lg else ""
    out.append(f"<header>{img}<div><h1>ReachSight report</h1>"
               f"<div class='mute'>What the internet can really reach, checked gate by gate. "
               f"{e(datetime.date.today().isoformat())} · ReachSight {e(__version__)}</div></div></header>")
    if sources:
        out.append("<div class='mute'>Read from: " + ", ".join(e(s) for s in sources) + "</div>")
    sm = fnd.summary(topo, regions, fs)
    out.append(f"<p class='lead'>{e(fnd.summary_text(sm)).replace('-&gt;', '→')}</p>")
    out.append("<div class='tiles'>"
               f"<div class='tile'><b>{len(topo.public)}</b>public addresses checked</div>"
               f"<div class='tile'><b class='reachable'>{len({f.target for f in reach})}</b>servers reachable from the internet</div>"
               f"<div class='tile'><b class='ai'>{len({f.target for f in ai_reach})}</b>of them are AI assets</div>"
               f"<div class='tile'><b class='reachable'>{len(open_managed)}</b>managed AI services open to everyone</div>"
               f"<div class='tile'><b class='reachable'>{len(open_services)}</b>of {len(services)} cloud services (storage, "
               f"apps, databases) open to everyone</div>"
               f"<div class='tile'><b>{len(unknown)}</b>addresses ending at a gate we cannot see inside</div></div>")

    out.append(fix_first(reach, ai_reach, open_managed, open_services))
    out.append("<h2>Reachable from the internet</h2>")
    if not reach:
        out.append("<p class='mute'>Nothing. Every public address ends at a closed gate.</p>")
    for f in reach:
        tags = f"<span class='tag s {e(f.status)}'>{e(f.status.upper())}</span>"
        if f.ai:
            tags += f"<span class='tag ai'>AI · {e(ai.KINDS[f.ai])}</span>"
        out.append(f"<div class='f {e(f.status)}'>{tags}<b>{e(f.entry)}</b> <span class='mute'>({e(f.entry_name)})</span> → "
                   f"<b>{e(f.target_name)}</b>{f' <span class=mute>({e(f.asset)})</span>' if f.asset else ''}"
                   f"<div>Ports <b>{e(f.ports)}</b> ({e('/'.join(f.protocols))}) from <b>{e(f.sources)}</b></div>")
        if f.ai:
            out.append(f"<div class='mute'>Why AI ({e(f.ai_strength)} signal): {e('; '.join(f.ai_reasons))}</div>")
        out.append(chain(f.path))
        if getattr(f, "fix", None):
            out.append(f"<div class='fix'><b>Fix:</b> {e(fnd.fix_text(f.fix))}</div>")
        out.append("<details><summary>Every gate on the way, in order</summary><ol class='path'>"
                   + "".join(f"<li>{e(fnd.describe(p))}</li>" for p in f.path) + "</ol></details></div>")

    order = {"open": 0, "unknown": 1, "restricted": 2, "private": 3}
    for title, note, items in (("Managed AI services", "", managed),
                               ("Cloud services: storage, apps, databases, Key Vault",
                                "No server and no firewall path: each service's own network setting decides who can "
                                "reach it. Open means anyone on the internet can try to connect (sign-in may still be "
                                "needed); restricted means only the listed addresses.", services)):
        if not items:
            continue
        out.append(f"<h2>{e(title)}</h2>" + (f"<p class='mute'>{e(note)}</p>" if note else ""))
        for m in sorted(items, key=lambda m: (order.get(m.get("public"), 4), m.get("name"))):
            st = m.get("public")
            out.append(f"<div class='f {'' if st == 'open' else st if st in ('restricted', 'unknown') else 'private'}'>"
                       f"<span class='tag {e(st)}'>{e(str(st).upper())}</span><b>{e(m.get('name'))}</b> "
                       f"<span class='mute'>{e(m.get('service'))}</span><div>Reachable from: <b>{e(m.get('from'))}</b></div>"
                       + (f"<div class='mute'>{e('; '.join(m.get('reasons') or []))}</div>" if m.get("reasons") else "")
                       + "</div>")

    from . import egress
    eg = egress.get(topo, regions)
    ai_out = [x for x in eg if x.ai]
    if ai_out:
        out.append("<h2>Outbound: where AI workloads can send data</h2><p class='mute'>The agent escape routes: if an AI "
                   "workload is tricked (for example by prompt injection), this is where it could send your data.</p>")
        cls = {"anywhere": "", "named": "restricted", "limited": "restricted", "unknown": "unknown", "none": "private"}
        for x in ai_out:
            how = f" via {', '.join(x.how)}" if x.how else ""
            out.append(f"<div class='f {cls[x.word]}'><span class='tag'>{e(x.word.upper())}</span><b>{e(x.name)}</b> "
                       f"<span class='mute'>({e(x.ip)})</span><div>{e(x.text)}{e(how)}</div>"
                       + (f"<div class='mute'>{e(egress.sentence(x))}</div>" if x.word == "anywhere" else "")
                       + "".join(f"<div class='mute'>Firewall {e(n['firewall'])} also lets it reach these names on "
                                 f"{e(n['ports'])}: {e(', '.join(n['names'][:8]))}</div>" for n in x.named)
                       + "</div>")
    others = sorted({x.name for x in eg if not x.ai and x.word == "anywhere"})
    if others:
        out.append(f"<p class='mute'>{len(others)} other servers can reach any website: {e(', '.join(others[:20]))}</p>")
    skipped = sorted({x.name for x in eg if x.word == "skipped"})
    if skipped:
        out.append(f"<p class='mute'><b>{len(skipped)} other servers: outbound not checked</b> (the check stopped after "
                   f"{egress.LIMIT}s to keep the report quick; AI workloads were all checked). Run again with "
                   f"--full-outbound to check every server.</p>")

    if unknown:
        out.append("<h2>Cannot be decided from the export</h2><p class='mute'>These paths pass through something ReachSight "
                   "cannot see inside (a third-party firewall, a VPN, an appliance). They are not called safe.</p>")
        for f in unknown:
            out.append(f"<div class='f unknown'><span class='tag'>UNKNOWN</span><b>{e(f.entry)}</b> "
                       f"<span class='mute'>({e(f.entry_name)})</span><div class='path'>{e('; '.join(f.unknown))}</div></div>")

    if warnings:
        out.append("<h2>What could not be modelled exactly</h2><ul>" + "".join(f"<li>{e(w)}</li>" for w in warnings) + "</ul>")
    out.append("<h2>What this report cannot tell you</h2><ul>"
               "<li>Whether a service is actually listening on an open port. ReachSight reads configuration; it does not connect "
               "(unless you ran the opt-in <i>prove</i> check on your own addresses).</li>"
               "<li>Who can sign in. Identity, keys and passwords are not checked.</li>"
               "<li>Anything outside the export: on-premises firewalls, CDN rules, DNS, other accounts.</li></ul>")
    out.append("<footer class='mute'>Made offline by ReachSight. Nothing was sent anywhere. Treat this report as an internal "
               "document: it lists your public addresses and open ports.</footer></main></body></html>")
    return "\n".join(out)
