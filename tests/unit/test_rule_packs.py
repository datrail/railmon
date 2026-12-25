"""DR-367: what a rule pack bump owes the baselines locked before it.

RailDash compares a baseline from an older pack when the bundle's
`rule_pack_compatible_from` allows it, and takes a name only the newer bundle
carries as the pack's. That holds while every bundle carries every name of the
packs it says it compares with, which fixtures/rule-packs.json pins.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from test_evidence_bundle import HOST_PAIR, build_args, docker_context, evidence_bundle, identity, self_context

PACKS = {int(pack): entry for pack, entry in json.loads(
    (Path(__file__).parent / "fixtures" / "rule-packs.json").read_text())["packs"].items()}


def bundle_from(mode: str) -> dict:
    context = docker_context() if mode == "docker" else self_context()
    return evidence_bundle.build_verified_bundle(build_args(), context, dict(HOST_PAIR), identity())


class RulePackTest(unittest.TestCase):
    def test_the_pack_is_pinned_with_the_oldest_it_compares_with(self):
        self.assertEqual(max(PACKS), evidence_bundle.RULE_PACK_VERSION, "add the new pack to fixtures/rule-packs.json")
        self.assertEqual(PACKS[evidence_bundle.RULE_PACK_VERSION]["compatible_from"],
                         evidence_bundle.RULE_PACK_COMPATIBLE_FROM)
        self.assertLessEqual(evidence_bundle.RULE_PACK_COMPATIBLE_FROM, evidence_bundle.RULE_PACK_VERSION)

    def test_a_bundle_carries_every_name_of_the_packs_it_compares_with(self):
        for mode in ("docker", "self"):
            bundle = bundle_from(mode)
            self.assertEqual(bundle["rule_pack_compatible_from"], evidence_bundle.RULE_PACK_COMPATIBLE_FROM)
            for pack in range(evidence_bundle.RULE_PACK_COMPATIBLE_FROM, evidence_bundle.RULE_PACK_VERSION + 1):
                with self.subTest(mode=mode, pack=pack):
                    self.assertLessEqual(set(PACKS[pack]["sources"]), set(bundle["inputs_attempted"]))
                    self.assertLessEqual(set(PACKS[pack]["attributes"]), set(bundle["attributes"]))

    def test_a_name_the_pack_adds_is_pinned_with_it(self):
        bundle, pinned = bundle_from("docker"), PACKS[evidence_bundle.RULE_PACK_VERSION]
        self.assertEqual(sorted(bundle["attributes"]), pinned["attributes"])
        self.assertEqual(sorted(bundle["inputs_attempted"]), pinned["sources"])


if __name__ == "__main__":
    unittest.main()
