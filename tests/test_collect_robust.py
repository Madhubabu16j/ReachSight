"""Damaged exports: every translator must return a model or raise CollectError, never crash."""
import json
import os
import random
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from reachsight import engine, ir  # noqa: E402
from reachsight.collect import CollectError, aws, azure, gcp  # noqa: E402
import test_aws  # noqa: E402
import test_azure  # noqa: E402
import test_gcp  # noqa: E402

JUNK = [None, 0, -1, 99999, "", "x", "*", [], {}, [1, 2], {"id": 1}, "10.0.0.0/33", "::1/129", True, "0.0.0.0/0"]


def paths(x, path=()):
    if isinstance(x, dict):
        for k, v in x.items():
            yield path + (k,)
            yield from paths(v, path + (k,))
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield path + (i,)
            yield from paths(v, path + (i,))


class Robust(unittest.TestCase):
    def damage(self, convert, sample, rounds=1500, seed=3):
        rnd = random.Random(seed)
        all_paths = list(paths(sample))
        for _ in range(rounds):
            trial = json.loads(json.dumps(sample))
            for _ in range(rnd.randint(1, 3)):
                path = rnd.choice(all_paths)
                parent = trial
                try:
                    for k in path[:-1]:
                        parent = parent[k]
                    parent[path[-1]] = rnd.choice(JUNK)
                except (KeyError, IndexError, TypeError):
                    continue
            try:
                out, _ = convert(trial)
            except CollectError:
                continue
            try:
                engine.analyse(ir.load(out))
            except ir.IRError:
                pass

    def test_azure(self):
        self.damage(azure.convert, test_azure.estate())

    def test_aws(self):
        self.damage(aws.convert, test_aws.vpc())

    def test_gcp(self):
        self.damage(gcp.convert, test_gcp.project())


if __name__ == "__main__":
    unittest.main()
