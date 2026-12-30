"""AWS translator tests: a realistic VPC written as EC2 / ELBv2 describe output."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from reachsight import ir  # noqa: E402
from reachsight.collect import aws  # noqa: E402
from test_engine import OFFICE, ask  # noqa: E402

ALL_NACL = [{"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "Egress": e, "CidrBlock": "0.0.0.0/0"}
            for e in (False, True)] + [{"RuleNumber": 32767, "Protocol": "-1", "RuleAction": "deny", "Egress": e,
                                        "CidrBlock": "0.0.0.0/0"} for e in (False, True)]


def eni(eid, subnet, ip, groups, public=None, instance=None, desc="", itype="interface"):
    p = {"PrivateIpAddress": ip, "Primary": True}
    if public:
        p["Association"] = {"PublicIp": public}
    e = {"NetworkInterfaceId": eid, "SubnetId": subnet, "VpcId": "vpc-1", "PrivateIpAddress": ip,
         "PrivateIpAddresses": [p], "Groups": [{"GroupId": g} for g in groups], "Description": desc,
         "InterfaceType": itype}
    if instance:
        e["Attachment"] = {"InstanceId": instance, "DeviceIndex": 0}
    return e


def sg(gid, *perms):
    return {"GroupId": gid, "IpPermissions": list(perms),
            "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}


def tcp(port, cidrs=(), groups=()):
    return {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": c} for c in cidrs],
            "UserIdGroupPairs": [{"GroupId": g} for g in groups]}


def vpc(nacl=ALL_NACL, ssh_from=("0.0.0.0/0",), preserve=None):
    nlb_tg = {"TargetGroupArn": "tg-ollama", "TargetGroupName": "ollama", "TargetType": "instance", "Protocol": "TCP",
              "Port": 11434, "Targets": [{"Target": {"Id": "i-gpu", "Port": 11434}}], "Attributes": []}
    if preserve is not None:
        nlb_tg["Attributes"] = [{"Key": "preserve_client_ip.enabled", "Value": preserve}]
    return {"regions": {"eu-west-1": {
        "vpcs": [{"VpcId": "vpc-1", "CidrBlock": "10.5.0.0/16"}],
        "subnets": [{"SubnetId": "subnet-pub", "VpcId": "vpc-1", "CidrBlock": "10.5.1.0/24"},
                    {"SubnetId": "subnet-priv", "VpcId": "vpc-1", "CidrBlock": "10.5.2.0/24"}],
        "route_tables": [
            {"RouteTableId": "rtb-main", "VpcId": "vpc-1", "Associations": [{"Main": True}],
             "Routes": [{"DestinationCidrBlock": "10.5.0.0/16", "GatewayId": "local"},
                        {"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-1"}]},
            {"RouteTableId": "rtb-pub", "VpcId": "vpc-1", "Associations": [{"SubnetId": "subnet-pub"}],
             "Routes": [{"DestinationCidrBlock": "10.5.0.0/16", "GatewayId": "local"},
                        {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1"}]}],
        "network_acls": [{"NetworkAclId": "acl-1", "Entries": nacl,
                          "Associations": [{"SubnetId": "subnet-pub"}, {"SubnetId": "subnet-priv"}]}],
        "security_groups": [sg("sg-web", tcp(22, ssh_from)), sg("sg-alb", tcp(443, ["0.0.0.0/0"])),
                            sg("sg-app", tcp(8080, groups=["sg-alb"])), sg("sg-gpu", tcp(11434, ["0.0.0.0/0"])),
                            sg("sg-db", tcp(5432, ["0.0.0.0/0"]))],
        "network_interfaces": [
            eni("eni-web", "subnet-pub", "10.5.1.10", ["sg-web"], public="54.1.1.1", instance="i-web"),
            eni("eni-app", "subnet-priv", "10.5.2.20", ["sg-app"], instance="i-app"),
            eni("eni-gpu", "subnet-priv", "10.5.2.30", ["sg-gpu"], instance="i-gpu"),
            eni("eni-db", "subnet-priv", "10.5.2.40", ["sg-db"], public="54.4.4.4", instance="i-db"),
            eni("eni-alb", "subnet-pub", "10.5.1.50", ["sg-alb"], public="54.2.2.2", desc="ELB app/web-alb/abc"),
            eni("eni-nlb", "subnet-pub", "10.5.1.60", [], public="54.3.3.3", desc="ELB net/ollama-nlb/def",
                itype="network_load_balancer")],
        "load_balancers": [
            {"LoadBalancerArn": "arn:aws:elasticloadbalancing:eu-west-1:1:loadbalancer/app/web-alb/abc",
             "LoadBalancerName": "web-alb", "Type": "application", "Scheme": "internet-facing", "VpcId": "vpc-1",
             "SecurityGroups": ["sg-alb"],
             "Listeners": [{"Port": 443, "Protocol": "HTTPS",
                            "DefaultActions": [{"Type": "forward", "TargetGroupArn": "tg-app"}]}]},
            {"LoadBalancerArn": "arn:aws:elasticloadbalancing:eu-west-1:1:loadbalancer/net/ollama-nlb/def",
             "LoadBalancerName": "ollama-nlb", "Type": "network", "Scheme": "internet-facing", "VpcId": "vpc-1",
             "Listeners": [{"Port": 11434, "Protocol": "TCP",
                            "DefaultActions": [{"Type": "forward", "TargetGroupArn": "tg-ollama"}]}]}],
        "target_groups": [{"TargetGroupArn": "tg-app", "TargetGroupName": "app", "TargetType": "instance",
                           "Protocol": "HTTP", "Port": 8080, "Targets": [{"Target": {"Id": "i-app", "Port": 8080}}]},
                          nlb_tg],
    }}}


class AwsVpc(unittest.TestCase):
    def test_loads_cleanly(self):
        out, warnings = aws.convert(vpc())
        ir.load(out)
        self.assertEqual(warnings, [])

    def test_ssh_on_public_subnet(self):
        out, _ = aws.convert(vpc())
        self.assertEqual(ask(out, "54.1.1.1"), [("reach", "reach")])
        out, _ = aws.convert(vpc(ssh_from=[OFFICE + "/32"]))
        self.assertEqual(ask(out, "54.1.1.1"), [("blocked", "filter:sg:eni:eni-web#in:default")])
        self.assertEqual(ask(out, "54.1.1.1", src=OFFICE), [("reach", "reach")])

    def test_public_ip_in_private_subnet_does_not_work(self):
        out, _ = aws.convert(vpc())
        self.assertEqual(ask(out, "54.4.4.4", dport=5432), [("blocked", "return:rtb-main:0.0.0.0/0->nat-1")])

    def test_alb_reaches_app_through_security_group_reference(self):
        out, _ = aws.convert(vpc())
        self.assertEqual(ask(out, "54.2.2.2", dport=443), [("reach", "reach")])
        self.assertEqual(ask(out, "54.2.2.2", dport=22), [("blocked", "filter:sg:lb:web-alb#in:default")])

    def test_nlb_to_ollama_in_private_subnet(self):
        """NLB keeps the client address, and AWS returns the reply through the NLB even though the
        private subnet's default route goes to a NAT gateway."""
        out, _ = aws.convert(vpc())
        self.assertEqual(ask(out, "54.3.3.3", dport=11434), [("reach", "reach")])

    def test_stateless_nacl_reply(self):
        nacl = [{"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "Egress": False, "CidrBlock": "0.0.0.0/0"},
                {"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "Egress": True, "CidrBlock": "0.0.0.0/0",
                 "PortRange": {"From": 443, "To": 443}},
                {"RuleNumber": 32767, "Protocol": "-1", "RuleAction": "deny", "Egress": False, "CidrBlock": "0.0.0.0/0"},
                {"RuleNumber": 32767, "Protocol": "-1", "RuleAction": "deny", "Egress": True, "CidrBlock": "0.0.0.0/0"}]
        out, _ = aws.convert(vpc(nacl=nacl))
        self.assertEqual(ask(out, "54.1.1.1", sport=50000), [("blocked", "reply:acl-1#out:32767")])


if __name__ == "__main__":
    unittest.main()
