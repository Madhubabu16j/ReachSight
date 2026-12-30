"""Read-only AWS export for ReachSight.

    aws sso login            (or any profile with ViewOnlyAccess / SecurityAudit)
    reachsight export aws --out aws-export --region eu-west-1 [--region ...] [--profile p]

Uses only AWS CLI `describe-*` / `get-*` / `search-*` calls. Changes nothing, sends nothing anywhere except
to AWS's own API. The folder it writes is all ReachSight needs; analysis then runs offline.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys

EC2 = {
    "vpcs": ("describe-vpcs", "Vpcs"),
    "subnets": ("describe-subnets", "Subnets"),
    "route_tables": ("describe-route-tables", "RouteTables"),
    "network_acls": ("describe-network-acls", "NetworkAcls"),
    "security_groups": ("describe-security-groups", "SecurityGroups"),
    "network_interfaces": ("describe-network-interfaces", "NetworkInterfaces"),
    "instances": ("describe-instances", "Reservations"),
    "addresses": ("describe-addresses", "Addresses"),
    "internet_gateways": ("describe-internet-gateways", "InternetGateways"),
    "nat_gateways": ("describe-nat-gateways", "NatGateways"),
    "peerings": ("describe-vpc-peering-connections", "VpcPeeringConnections"),
    "vpc_endpoints": ("describe-vpc-endpoints", "VpcEndpoints"),
    "prefix_lists": ("describe-managed-prefix-lists", "PrefixLists"),
    "tgw_attachments": ("describe-transit-gateway-attachments", "TransitGatewayAttachments"),
    "tgw_route_tables": ("describe-transit-gateway-route-tables", "TransitGatewayRouteTables"),
}


def aws(args, profile):
    exe = shutil.which("aws") or shutil.which("aws.cmd")
    if not exe:
        sys.exit("AWS CLI (aws) not found. Install it and log in first.")
    cmd = [exe, *args, "--output", "json"] + (["--profile", profile] if profile else [])
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError((res.stderr.strip().splitlines() or ["aws failed"])[-1])
    return json.loads(res.stdout or "{}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="reachsight export aws", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    ap.add_argument("--region", action="append", required=True)
    ap.add_argument("--profile")
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    data, problems = {"regions": {}}, []
    for region in a.region:
        r = {}
        call = lambda svc, op, *extra: aws([svc, op, "--region", region, *extra], a.profile)  # noqa: E731
        for key, (op, field) in EC2.items():
            try:
                r[key] = call("ec2", op).get(field, [])
            except RuntimeError as e:
                problems.append(f"{region} {op}: {e}")
        for pl in r.get("prefix_lists", []):
            try:
                pl["Entries"] = call("ec2", "get-managed-prefix-list-entries", "--prefix-list-id",
                                     pl["PrefixListId"]).get("Entries", [])
            except RuntimeError as e:
                problems.append(f"{region} prefix list {pl.get('PrefixListId')}: {e}")
        for rt in r.get("tgw_route_tables", []):
            try:
                rt["Routes"] = call("ec2", "search-transit-gateway-routes", "--transit-gateway-route-table-id",
                                    rt["TransitGatewayRouteTableId"], "--filters",
                                    "Name=state,Values=active,blackhole").get("Routes", [])
                rt["Associations"] = call("ec2", "get-transit-gateway-route-table-associations",
                                          "--transit-gateway-route-table-id",
                                          rt["TransitGatewayRouteTableId"]).get("Associations", [])
            except RuntimeError as e:
                problems.append(f"{region} TGW table {rt.get('TransitGatewayRouteTableId')}: {e}")
        try:
            lbs = call("elbv2", "describe-load-balancers").get("LoadBalancers", [])
            for lb in lbs:
                lb["Listeners"] = call("elbv2", "describe-listeners", "--load-balancer-arn",
                                       lb["LoadBalancerArn"]).get("Listeners", [])
                for ls in lb["Listeners"]:
                    ls["Rules"] = call("elbv2", "describe-rules", "--listener-arn", ls["ListenerArn"]).get("Rules", [])
            tgs = call("elbv2", "describe-target-groups").get("TargetGroups", [])
            for tg in tgs:
                arn = tg["TargetGroupArn"]
                tg["Targets"] = call("elbv2", "describe-target-health", "--target-group-arn", arn).get(
                    "TargetHealthDescriptions", [])
                tg["Attributes"] = call("elbv2", "describe-target-group-attributes", "--target-group-arn",
                                        arn).get("Attributes", [])
            r["load_balancers"], r["target_groups"] = lbs, tgs
        except RuntimeError as e:
            problems.append(f"{region} elbv2: {e}")
        try:
            r["network_firewalls"] = call("network-firewall", "list-firewalls").get("Firewalls", [])
        except RuntimeError as e:
            problems.append(f"{region} network-firewall: {e}")
        try:
            r["sagemaker_endpoints"] = call("sagemaker", "list-endpoints").get("Endpoints", [])
            r["sagemaker_notebooks"] = [call("sagemaker", "describe-notebook-instance", "--notebook-instance-name",
                                             n["NotebookInstanceName"])
                                        for n in call("sagemaker", "list-notebook-instances").get("NotebookInstances", [])]
            r["sagemaker_domains"] = [call("sagemaker", "describe-domain", "--domain-id", x["DomainId"])
                                      for x in call("sagemaker", "list-domains").get("Domains", [])]
        except RuntimeError as e:
            problems.append(f"{region} sagemaker: {e}")
        data["regions"][region] = r
        print(f"  {region}: done")
    data["problems"] = problems
    with open(os.path.join(a.out, "aws.json"), "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, default=str)
    print(f"wrote {a.out}/aws.json")
    for p in problems:
        print("  could not read:", p)


if __name__ == "__main__":
    main()
