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
}
SECRET = re.compile(r"(password|secret|connectionstring|customdata|primarykey|secondarykey|accesskey|sastoken|"
                    r"privatekey|certificatepassword)", re.I)


def az(*args):
    exe = shutil.which("az") or shutil.which("az.cmd")
    if not exe:
        sys.exit("Azure CLI (az) not found. Install it and run 'az login' first.")
    res = subprocess.run([exe, *args, "--output", "json"], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip().splitlines()[-1] if res.stderr.strip() else "az failed")
    return json.loads(res.stdout or "null")


def scrub(x):
    if isinstance(x, dict):
        return {k: scrub(v) for k, v in x.items() if not SECRET.search(k)}
    if isinstance(x, list):
        return [scrub(v) for v in x]
    return x


def get_all(url):
    out = []
    while url:
        page = az("rest", "--method", "get", "--url", url)
        out += page.get("value", [])
        url = page.get("nextLink")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="reachsight export azure", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="folder to write")
    ap.add_argument("--subscription", action="append", help="limit to these subscription ids (repeatable)")
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    subs = [s["id"] for s in az("account", "list") if s.get("state") == "Enabled"]
    if a.subscription:
        subs = [s for s in subs if s in a.subscription]
    print(f"{len(subs)} subscription(s)")
    found, problems, locations = {}, [], set()
    for sub in subs:
        for rtype, ver in API.items():
            url = f"https://management.azure.com/subscriptions/{sub}/providers/{rtype}?api-version={ver}"
            try:
                items = get_all(url)
            except RuntimeError as e:
                problems.append(f"{sub} {rtype}: {e}")
                continue
            if rtype == "Microsoft.Network/firewallPolicies":
                for pol in list(items):
                    try:
                        items += get_all(f"https://management.azure.com{pol['id']}/ruleCollectionGroups?api-version={ver}")
                    except RuntimeError as e:
                        problems.append(f"{pol['id']} rule collection groups: {e}")
            for it in items:
                locations.add(it.get("location"))
            found.setdefault(rtype, []).extend(scrub(items))
        print(f"  {sub}: done")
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
    print(f"wrote {sum(len(v) for v in found.values())} resources to {a.out}")
    for p in problems:
        print("  could not read:", p)


if __name__ == "__main__":
    main()
