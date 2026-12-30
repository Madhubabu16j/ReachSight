"""AI labelling: right when it should fire, silent when it should not, and always with reasons."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from reachsight import ai, engine, findings, ir  # noqa: E402
from reachsight.collect import azure  # noqa: E402
import test_azure  # noqa: E402


class Classify(unittest.TestCase):
    def test_strong_signals(self):
        self.assertEqual(ai.classify("x", {"size": "Standard_NC24ads_A100_v4"})[0::2], ("gpu", "strong"))
        self.assertEqual(ai.classify("x", {"size": "p4d.24xlarge"})[0::2], ("gpu", "strong"))
        self.assertEqual(ai.classify("x", {"size": "a3-highgpu-8g"})[0::2], ("gpu", "strong"))
        self.assertEqual(ai.classify("box", {}, [11434])[0::2], ("model", "strong"))
        self.assertEqual(ai.classify("box", {}, [8265])[0::2], ("tool", "strong"))
        self.assertEqual(ai.classify("box", {"image": {"offer": "ubuntu-hpc", "sku": "dsvm-2204"}})[0::2], ("tool", "strong"))

    def test_quiet_when_nothing_points_to_ai(self):
        for name, asset, ports in [("web01", {"size": "Standard_D2s_v5"}, [80, 443, 8080]),
                                   ("mail", {}, [25]), ("domain-ctrl", {}, [389]), ("api", {}, [8000]),
                                   ("maintenance", {"tags": {"owner": "rail"}}, [22])]:
            self.assertEqual(ai.classify(name, asset, ports), (None, [], None), name)

    def test_generic_port_counts_only_with_another_signal(self):
        kind, why, strength = ai.classify("llm-api", {}, [8000])
        self.assertEqual((kind, strength), ("model", "weak"))
        self.assertTrue(any("8000" in w for w in why) and any("llm" in w for w in why))

    def test_every_label_has_reasons(self):
        for args in [("ollama", {}, []), ("x", {"gpus": [{"type": "t4", "count": 1}]}, []), ("x", {}, [6333])]:
            kind, why, _ = ai.classify(*args)
            self.assertTrue(kind and why)


def cog(name, kind="OpenAI", **props):
    return {"id": f"/subscriptions/s/resourceGroups/ai/providers/Microsoft.CognitiveServices/accounts/{name}",
            "name": name, "type": "Microsoft.CognitiveServices/accounts", "kind": kind, "properties": props}


class ManagedGate(unittest.TestCase):
    def states(self, *res):
        out, _ = azure.convert(list(res))
        return {m["name"]: (m["public"], m["from"]) for m in out["managed"]}

    def test_states(self):
        s = self.states(
            cog("aoai-open"),
            cog("aoai-office", networkAcls={"defaultAction": "Deny", "ipRules": [{"value": "203.0.113.0/24"}]}),
            cog("aoai-private", publicNetworkAccess="Disabled"),
            cog("aoai-deny-all", networkAcls={"defaultAction": "Deny", "bypass": "AzureServices"}),
            cog("speech", kind="SpeechServices"),
            {"id": "/subscriptions/s/resourceGroups/ai/providers/Microsoft.Search/searchServices/srch", "name": "srch",
             "type": "Microsoft.Search/searchServices", "properties": {"networkRuleSet": {"ipRules": [{"value": "198.51.100.7"}]}}},
            {"id": "/subscriptions/s/resourceGroups/ai/providers/Microsoft.MachineLearningServices/workspaces/ws",
             "name": "ws", "type": "Microsoft.MachineLearningServices/workspaces", "properties": {}})
        self.assertEqual(s["aoai-open"], ("open", "anyone on the internet"))
        self.assertEqual(s["aoai-office"], ("restricted", "203.0.113.0/24"))
        self.assertEqual(s["aoai-private"][0], "private")
        self.assertEqual(s["aoai-deny-all"][0], "private")
        self.assertIn("trusted Azure services", s["aoai-deny-all"][1])
        self.assertNotIn("speech", s)
        self.assertEqual(s["srch"], ("restricted", "198.51.100.7"))
        self.assertEqual(s["ws"][0], "open")

    def test_report_ranks_ai_first_and_lists_managed(self):
        res = test_azure.estate() + [cog("aoai-open")]
        out, warnings = azure.convert(res)
        topo = ir.load(out)
        fs = [f for f in findings.build(topo, engine.analyse(topo)) if f.status != "blocked"]
        self.assertEqual(fs[0].ai, "model")
        text = findings.text(topo, engine.analyse(topo), warnings)
        self.assertIn("Managed AI services (1 open to the internet)", text)
        self.assertIn("[OPEN] aoai-open", text)


if __name__ == "__main__":
    unittest.main()
