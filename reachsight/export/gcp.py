"""Read-only Google Cloud export for ReachSight.

    gcloud auth login
    reachsight export gcp --out gcp-export --project my-host-project [--project ...] [--organization 1234]

Uses only `gcloud ... list` / `describe` calls. Needs Viewer or Compute Network Viewer (and, for
hierarchical firewall policies, Organization-level Firewall Policy Viewer). Changes nothing, sends nothing
anywhere except to Google's own API. Include the Shared VPC host project together with its service projects.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys

COMPUTE = {
    "networks": ["compute", "networks", "list"],
    "subnetworks": ["compute", "networks", "subnets", "list"],
    "instances": ["compute", "instances", "list"],
    "firewalls": ["compute", "firewall-rules", "list"],
    "routes": ["compute", "routes", "list"],
    "addresses": ["compute", "addresses", "list"],
    "forwarding_rules": ["compute", "forwarding-rules", "list"],
    "backend_services": ["compute", "backend-services", "list"],
    "target_pools": ["compute", "target-pools", "list"],
    "url_maps": ["compute", "url-maps", "list"],
    "target_http_proxies": ["compute", "target-http-proxies", "list"],
    "target_https_proxies": ["compute", "target-https-proxies", "list"],
    "target_tcp_proxies": ["compute", "target-tcp-proxies", "list"],
    "target_ssl_proxies": ["compute", "target-ssl-proxies", "list"],
    "instance_groups": ["compute", "instance-groups", "list"],
    "network_firewall_policies": ["compute", "network-firewall-policies", "list"],
    "routers": ["compute", "routers", "list"],  # Cloud NAT: which subnets can reach the internet without an external IP
}


def gcloud(args):
    exe = shutil.which("gcloud") or shutil.which("gcloud.cmd")
    if not exe:
        sys.exit("gcloud not found. Install the Google Cloud CLI and run 'gcloud auth login' first.")
    res = subprocess.run([exe, *args, "--format=json", "--quiet"], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError((res.stderr.strip().splitlines() or ["gcloud failed"])[-1])
    return json.loads(res.stdout or "[]")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="reachsight export gcp", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    ap.add_argument("--project", action="append", required=True)
    ap.add_argument("--organization", help="organization id, to read hierarchical firewall policies")
    ap.add_argument("--ai-region", action="append", default=[],
                    help="region to read Vertex AI endpoints from (repeat for more; none = Vertex not read)")
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    data, problems = {"projects": {}}, []
    for proj in a.project:
        p = {}
        for key, cmd in COMPUTE.items():
            try:
                p[key] = gcloud(cmd + ["--project", proj])
            except RuntimeError as e:
                problems.append(f"{proj} {' '.join(cmd[1:])}: {e}")
                p[key] = []
        for pol in p["network_firewall_policies"]:  # list does not always include the rules
            try:
                full = gcloud(["compute", "network-firewall-policies", "describe", pol["name"], "--global",
                               "--project", proj])
                pol.update(full)
            except RuntimeError as e:
                problems.append(f"{proj} policy {pol.get('name')}: {e}")
        for ig in p["instance_groups"]:
            loc = ["--zone", ig["zone"].rsplit("/", 1)[-1]] if ig.get("zone") else ["--region", ig["region"].rsplit("/", 1)[-1]]
            try:
                ig["instances"] = gcloud(["compute", "instance-groups", "list-instances", ig["name"], *loc,
                                          "--project", proj])
            except RuntimeError as e:
                problems.append(f"{proj} group {ig.get('name')}: {e}")
        if a.ai_region:
            p["vertex_endpoints"] = []
            for region in a.ai_region:
                try:
                    p["vertex_endpoints"] += gcloud(["ai", "endpoints", "list", "--region", region, "--project", proj])
                except RuntimeError as e:
                    problems.append(f"{proj} Vertex AI endpoints in {region}: {e}")
        data["projects"][proj] = p
        print(f"  {proj}: done")
    if a.organization:
        try:
            pols = gcloud(["compute", "firewall-policies", "list", "--organization", a.organization])
            for pol in pols:
                pol["rules"] = gcloud(["compute", "firewall-policies", "rules", "list", "--firewall-policy",
                                       pol["name"], "--organization", a.organization]) if not pol.get("rules") else pol["rules"]
                pol["associations"] = gcloud(["compute", "firewall-policies", "associations", "list",
                                              "--firewall-policy", pol["name"], "--organization", a.organization])
            data["hierarchical_policies"] = pols
        except RuntimeError as e:
            problems.append(f"hierarchical firewall policies: {e}")
    data["problems"] = problems
    with open(os.path.join(a.out, "gcp.json"), "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
    print(f"wrote {a.out}/gcp.json")
    for p in problems:
        print("  could not read:", p)


if __name__ == "__main__":
    main()
