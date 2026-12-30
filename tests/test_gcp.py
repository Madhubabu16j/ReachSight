"""Google Cloud translator tests: a realistic project written as gcloud list output."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from reachsight import ir  # noqa: E402
from reachsight.collect import gcp  # noqa: E402
from test_engine import ask  # noqa: E402

API = "https://www.googleapis.com/compute/v1/projects/p1"
NET = f"{API}/global/networks/vpc"
SUBNET = f"{API}/regions/europe-west1/subnetworks/sub-a"


def vm(name, ip, tags=(), external=None, gpu=False):
    nic = {"network": NET, "subnetwork": SUBNET, "networkIP": ip}
    if external:
        nic["accessConfigs"] = [{"name": "External NAT", "natIP": external}]
    i = {"name": name, "selfLink": f"{API}/zones/europe-west1-b/instances/{name}", "networkInterfaces": [nic],
         "tags": {"items": list(tags)}, "serviceAccounts": [{"email": "sa@p1.iam.gserviceaccount.com"}],
         "machineType": f"{API}/zones/europe-west1-b/machineTypes/" + ("a2-highgpu-1g" if gpu else "e2-medium")}
    if gpu:
        i["guestAccelerators"] = [{"acceleratorType": "nvidia-tesla-a100", "acceleratorCount": 1}]
    return i


def fw(name, prio, ports, src, tags=None, action="allowed"):
    f = {"name": name, "network": NET, "direction": "INGRESS", "priority": prio, "sourceRanges": src,
         action: [{"IPProtocol": "tcp", "ports": ports}]}
    if tags:
        f["targetTags"] = tags
    return f


def project(extra_fw=()):
    return {"projects": {"p1": {
        "networks": [{"name": "vpc", "selfLink": NET}],
        "subnetworks": [{"name": "sub-a", "selfLink": SUBNET, "network": NET, "region": f"{API}/regions/europe-west1",
                         "ipCidrRange": "10.10.0.0/24"}],
        "instances": [vm("jupyter", "10.10.0.2", ["notebook"], external="34.1.1.1"),
                      vm("gpu", "10.10.0.3", ["gpu"], gpu=True),
                      vm("db", "10.10.0.4", ["db"], external="34.3.3.3"),
                      vm("iso", "10.10.0.5", ["isolated", "notebook"], external="34.4.4.4")],
        "firewalls": [fw("default-allow-ssh", 65534, ["22"], ["0.0.0.0/0"]),
                      fw("allow-jupyter", 1000, ["8888"], ["0.0.0.0/0"], ["notebook"]),
                      fw("allow-gfe", 1000, ["8000"], ["130.211.0.0/22", "35.191.0.0/16"], ["gpu"]),
                      fw("allow-db", 900, ["5432"], ["0.0.0.0/0"], ["db"]),
                      fw("deny-db", 900, ["5432"], ["0.0.0.0/0"], ["db"], action="denied")] + list(extra_fw),
        "routes": [{"name": "default-route-internet", "network": NET, "destRange": "0.0.0.0/0", "priority": 1000,
                    "nextHopGateway": f"{API}/global/gateways/default-internet-gateway"},
                   {"name": "isolated-via-appliance", "network": NET, "destRange": "0.0.0.0/0", "priority": 100,
                    "tags": ["isolated"], "nextHopIp": "10.10.0.99"}],
        "instance_groups": [{"name": "ig-gpu", "selfLink": f"{API}/zones/europe-west1-b/instanceGroups/ig-gpu",
                             "namedPorts": [{"name": "http", "port": 8000}],
                             "instances": [{"instance": f"{API}/zones/europe-west1-b/instances/gpu"}]}],
        "backend_services": [{"name": "be-gpu", "selfLink": f"{API}/global/backendServices/be-gpu", "portName": "http",
                              "backends": [{"group": f"{API}/zones/europe-west1-b/instanceGroups/ig-gpu"}]}],
        "url_maps": [{"name": "um", "selfLink": f"{API}/global/urlMaps/um",
                      "defaultService": f"{API}/global/backendServices/be-gpu"}],
        "target_http_proxies": [{"name": "px", "selfLink": f"{API}/global/targetHttpProxies/px",
                                 "urlMap": f"{API}/global/urlMaps/um"}],
        "forwarding_rules": [{"name": "fr-gpu", "selfLink": f"{API}/global/forwardingRules/fr-gpu",
                              "IPAddress": "34.2.2.2", "IPProtocol": "TCP", "portRange": "80-80",
                              "loadBalancingScheme": "EXTERNAL_MANAGED", "target": f"{API}/global/targetHttpProxies/px"}],
    }}}


class GcpProject(unittest.TestCase):
    def test_loads(self):
        out, warnings = gcp.convert(project())
        ir.load(out)
        self.assertTrue(any("10.10.0.99" in w for w in warnings))  # the appliance is not in the export

    def test_notebook_open_to_internet(self):
        out, _ = gcp.convert(project())
        self.assertEqual(ask(out, "34.1.1.1", dport=8888), [("reach", "reach")])
        self.assertEqual(ask(out, "34.1.1.1", dport=22), [("reach", "reach")])  # default-allow-ssh
        self.assertEqual(ask(out, "34.1.1.1", dport=3389), [("blocked", "filter:fw:vm:p1/europe-west1-b/jupyter/nic0#in:default")])

    def test_gpu_behind_google_front_end(self):
        out, _ = gcp.convert(project())
        self.assertEqual(ask(out, "34.2.2.2", dport=80), [("reach", "reach")])

    def test_deny_wins_tie(self):
        out, _ = gcp.convert(project())
        self.assertEqual(ask(out, "34.3.3.3", dport=5432),
                         [("blocked", "filter:fw:vm:p1/europe-west1-b/db/nic0#in:deny-db")])

    def test_tagged_route_breaks_external_ip(self):
        """The 'isolated' VM's replies go to an appliance, not the internet gateway: its external IP is dead."""
        out, _ = gcp.convert(project())
        self.assertEqual(ask(out, "34.4.4.4", dport=8888), [("blocked", "return:rt@p1/europe-west1/sub-a#routes1:isolated-via-appliance")])

    def test_hierarchical_policy_denies_first(self):
        data = project()
        data["hierarchical_policies"] = [{"name": "org-pol", "associations": [{"attachmentTarget": "organizations/1"}],
                                          "rules": [{"priority": 10, "direction": "INGRESS", "action": "deny",
                                                     "match": {"srcIpRanges": ["0.0.0.0/0"],
                                                               "layer4Configs": [{"ipProtocol": "tcp", "ports": ["8888"]}]}},
                                                    {"priority": 20, "direction": "INGRESS", "action": "goto_next",
                                                     "match": {"srcIpRanges": ["0.0.0.0/0"]}}]}]
        out, _ = gcp.convert(data)
        self.assertEqual(ask(out, "34.1.1.1", dport=8888),
                         [("blocked", "filter:fw:vm:p1/europe-west1-b/jupyter/nic0#in/stage0:10")])
        self.assertEqual(ask(out, "34.1.1.1", dport=22), [("reach", "reach")])


if __name__ == "__main__":
    unittest.main()
