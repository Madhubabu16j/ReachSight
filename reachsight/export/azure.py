"""Read-only Azure export for ReachSight.

    az login
    reachsight export azure --out azure-export [--subscription <id> ...]

Uses only the Azure CLI's read calls (`az account list`, `az rest --method get`,
`az network list-service-tags`). Needs the Reader role. Changes nothing, sends nothing anywhere
except to Azure's own management API, and drops any property whose name looks like a secret.
The folder it writes is all ReachSight needs; analysis then runs offline.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time

API = {
    "Microsoft.Network/virtualNetworks": "2024-05-01",
    "Microsoft.Network/networkSecurityGroups": "2024-05-01",
    "Microsoft.Network/networkInterfaces": "2024-05-01",
    "Microsoft.Network/publicIPAddresses": "2024-05-01",
    "Microsoft.Network/routeTables": "2024-05-01",
    "Microsoft.Network/loadBalancers": "2024-05-01",
    "Microsoft.Network/applicationGateways": "2024-05-01",
    "Microsoft.Network/azureFirewalls": "2024-05-01",
    "Microsoft.Network/firewallPolicies": "2024-05-01",
    "Microsoft.Network/applicationSecurityGroups": "2024-05-01",
    "Microsoft.Network/ipGroups": "2024-05-01",
    "Microsoft.Network/privateEndpoints": "2024-05-01",
    "Microsoft.Network/virtualNetworkGateways": "2024-05-01",
    "Microsoft.Network/frontDoors": "2021-06-01",
    "Microsoft.Cdn/profiles": "2024-02-01",
    "Microsoft.Compute/virtualMachines": "2024-07-01",
    "Microsoft.CognitiveServices/accounts": "2024-10-01",
    "Microsoft.Search/searchServices": "2023-11-01",
    "Microsoft.MachineLearningServices/workspaces": "2024-10-01",
    "Microsoft.Storage/storageAccounts": "2023-05-01",
    # platform services (PaaS): no server and no firewall path, each one's own network setting decides who reaches it
    "Microsoft.Web/sites": "2023-12-01",
    "Microsoft.Sql/servers": "2021-11-01",
    "Microsoft.DocumentDB/databaseAccounts": "2024-05-15",
    "Microsoft.DBforPostgreSQL/flexibleServers": "2022-12-01",
    "Microsoft.DBforMySQL/flexibleServers": "2023-06-30",
    "Microsoft.KeyVault/vaults": "2023-07-01",
    "Microsoft.ServiceBus/namespaces": "2021-11-01",
    "Microsoft.EventHub/namespaces": "2024-01-01",
    "Microsoft.ContainerRegistry/registries": "2023-07-01",
}
# Settings that live under each resource, not in the list answer: (path under the resource, what to keep of it).
# Read once per resource, several at a time; only the network fields are kept.
EXTRA = {
    "Microsoft.Web/sites": ("/config/web", ("ipSecurityRestrictions", "ipSecurityRestrictionsDefaultAction")),
    "Microsoft.Sql/servers": ("/firewallRules", ("startIpAddress", "endIpAddress")),
    "Microsoft.DBforPostgreSQL/flexibleServers": ("/firewallRules", ("startIpAddress", "endIpAddress")),
    "Microsoft.DBforMySQL/flexibleServers": ("/firewallRules", ("startIpAddress", "endIpAddress")),
    "Microsoft.ServiceBus/namespaces": ("/networkRuleSets/default", ("defaultAction", "ipRules", "publicNetworkAccess")),
    "Microsoft.EventHub/namespaces": ("/networkRuleSets/default", ("defaultAction", "ipRules", "publicNetworkAccess")),
}
SECRET = re.compile(r"(password|secret|connectionstring|customdata|primarykey|secondarykey|accesskey|sastoken|"
                    r"privatekey|certificatepassword)", re.I)


CMD_SPECIAL = re.compile(r'[&|<>^%()!"\s]')


def az_command(args):
    """How to run az with these arguments. On Windows az is az.cmd, and cmd.exe reads '&' in an argument (every
    paged nextLink has '&$skiptoken=') as 'run another command'. So run the CLI's own python, as az.cmd does,
    without cmd.exe; if that python is not where the installer puts it, quote each argument for cmd.exe."""
    exe = shutil.which("az") or shutil.which("az.cmd")
    if not exe:
        sys.exit("Azure CLI (az) not found. Install it and run 'az login' first.")
    if os.name != "nt" or not exe.lower().endswith((".cmd", ".bat")):
        return [exe, *args], None
    py = os.path.join(os.path.dirname(os.path.dirname(exe)), "python.exe")
    if os.path.isfile(py):
        return [py, "-IBm", "azure.cli", *args], dict(os.environ, AZ_INSTALLER="MSI")
    quote = lambda s: f'"{s}"' if CMD_SPECIAL.search(s) else s  # noqa: E731
    return " ".join(quote(x) for x in [exe, *args]), None


AT_ONCE = threading.BoundedSemaphore(10)   # az processes running together, however the work is split


def az(*args):
    cmd, env = az_command([*args, "--output", "json"])
    with AT_ONCE:
        res = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip().splitlines()[-1] if res.stderr.strip() else "az failed")
    return json.loads(res.stdout or "null")


def took(seconds):
    s = int(round(seconds))
    return f"{s // 60}m {s % 60:02d}s" if s >= 60 else f"{s}s"


def scrub(x):
    if isinstance(x, dict):
        return {k: scrub(v) for k, v in x.items() if not SECRET.search(k)}
    if isinstance(x, list):
        return [scrub(v) for v in x]
    return x


def extra(rtype, ver, items, errs):
    """Attach each resource's network settings that the list call leaves out (as "_network")."""
    from concurrent.futures import ThreadPoolExecutor
    path, keep = EXTRA[rtype]

    def one(it):
        url = f"https://management.azure.com{it['id']}{path}?api-version={ver}"
        try:
            page = az("rest", "--method", "get", "--url", url) or {}
        except RuntimeError as e:
            errs.append(f"{it.get('name')} {path}: {e}")
            return None
        rows = page.get("value") if isinstance(page.get("value"), list) else [page]
        return [{k: (r.get("properties") or {}).get(k) for k in keep} for r in rows if isinstance(r, dict)]

    with ThreadPoolExecutor(PARALLEL) as pool:
        for it, got in zip(items, pool.map(one, items)):
            if got is not None:
                it["_network"] = got


def get_all(url):
    out = []
    while url:
        page = az("rest", "--method", "get", "--url", url)
        out += page.get("value", [])
        url = page.get("nextLink")
    return out


PARALLEL = 8   # az calls at once: each spends most of its time starting up and waiting, so 8 run in about the time of 1


def read_subscription(sub, types, found, problems, locations, names, began):
    """Every resource of these types in one subscription, several requests at a time."""
    from concurrent.futures import ThreadPoolExecutor

    def one(item):
        rtype, ver = item
        url = f"https://management.azure.com/subscriptions/{sub}/providers/{rtype}?api-version={ver}"
        try:
            items = get_all(url)
        except RuntimeError as e:
            return rtype, [], [f"{sub} {rtype}: {e}"]
        errs = []
        if rtype == "Microsoft.Network/firewallPolicies":
            for pol in list(items):
                try:
                    items += get_all(f"https://management.azure.com{pol['id']}/ruleCollectionGroups?api-version={ver}")
                except RuntimeError as e:
                    errs.append(f"{pol['id']} rule collection groups: {e}")
        if rtype in EXTRA and items:
            extra(rtype, ver, items, errs)
        if items:
            print(f"    {rtype.split('/')[-1]}: {len(items)}", flush=True)
        return rtype, items, errs

    with ThreadPoolExecutor(PARALLEL) as pool:
        for rtype, items, errs in pool.map(one, types.items()):   # results in a fixed order, however they finish
            problems.extend(errs)
            for it in items:
                locations.add(it.get("location"))
            found.setdefault(rtype, []).extend(scrub(items))
    print(f"  {names.get(sub, sub)}: done in {took(time.monotonic() - began)}", flush=True)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="reachsight export azure", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="folder to write")
    ap.add_argument("--subscription", action="append",
                    help="limit to these subscriptions, by id or name (repeatable); default: every one you can see")
    ap.add_argument("--no-follow", action="store_true",
                    help="do not also read the networks of subscriptions that the chosen ones peer with (a hub)")
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    for f in os.listdir(a.out):   # an earlier run's files must not mix into this one
        if f in ("serviceTags.json", "export-info.json") or (f.startswith("Microsoft.") and f.endswith(".json")):
            os.remove(os.path.join(a.out, f))
    enabled = [s for s in az("account", "list") if s.get("state") == "Enabled"]
    subs = [s["id"] for s in enabled]
    if a.subscription:
        # an id or a name, any case
        want = {x.strip().lower() for x in a.subscription}
        subs = [s["id"] for s in enabled if s["id"].lower() in want or str(s.get("name", "")).lower() in want]
        if not subs:
            names = sorted(str(s.get("name", "")) for s in enabled)
            print(f"no subscription matches {', '.join(a.subscription)}. Names you can use ({len(names)}):", file=sys.stderr)
            for n in names[:60]:
                print("  " + n, file=sys.stderr)
            return 2
    print(f"{len(subs)} subscription(s)", flush=True)
    names = {s["id"]: s.get("name") or s["id"] for s in enabled}
    found, problems, locations = {}, [], set()
    start = time.monotonic()
    for n, sub in enumerate(subs, 1):
        print(f"  reading {names.get(sub, sub)} ({n} of {len(subs)}) ...", flush=True)
        read_subscription(sub, API, found, problems, locations, names, time.monotonic())
    if not a.no_follow:
        # a spoke's internet traffic and its peered networks usually sit in a hub subscription; read the networks
        # of every subscription the read networks peer with, if this login can see it (one step, not the whole estate)
        visible = {s["id"].lower(): s["id"] for s in enabled}
        done = {s.lower() for s in subs}
        hubs = []
        for v in found.get("Microsoft.Network/virtualNetworks", []):
            for p in (v.get("properties") or {}).get("virtualNetworkPeerings") or []:
                rid = str(((p.get("properties") or {}).get("remoteVirtualNetwork") or {}).get("id") or "")
                sub = rid.split("/")[2].lower() if rid.count("/") > 2 else ""
                if sub in visible and sub not in done:
                    done.add(sub)
                    hubs.append(visible[sub])
        net = {k: v for k, v in API.items() if k.startswith("Microsoft.Network/")}
        for n, sub in enumerate(hubs, 1):
            print(f"  also reading the networks of {names.get(sub, sub)}, which your networks connect to "
                  f"({n} of {len(hubs)}) ...", flush=True)
            read_subscription(sub, net, found, problems, locations, names, time.monotonic())
        subs = subs + hubs
    for rtype, items in found.items():
        with open(os.path.join(a.out, rtype.replace("/", "_") + ".json"), "w", encoding="utf-8") as fh:
            json.dump(items, fh, indent=1)
    for loc in sorted(x for x in locations if x and x != "global")[:1]:
        try:  # service tag ranges are the same list in every region; one call is enough
            tags = az("network", "list-service-tags", "--location", loc)
            with open(os.path.join(a.out, "serviceTags.json"), "w", encoding="utf-8") as fh:
                json.dump(tags, fh)
        except RuntimeError as e:
            problems.append(f"service tags: {e}")
    with open(os.path.join(a.out, "export-info.json"), "w", encoding="utf-8") as fh:
        json.dump({"cloud": "azure", "subscriptions": subs, "problems": problems,
                   "counts": {k: len(v) for k, v in found.items()}}, fh, indent=1)
    print(f"wrote {sum(len(v) for v in found.values())} resources to {a.out} "
          f"(reading Azure took {took(time.monotonic() - start)})")
    for p in problems:
        print("  could not read:", p)


if __name__ == "__main__":
    main()
