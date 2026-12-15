# Copyright Mondoo, Inc. 2024, 2026
# SPDX-License-Identifier: BUSL-1.1

import unittest
from unittest import mock

import provider_ci


class ProviderCITest(unittest.TestCase):
    def test_expensive_providers_start_in_separate_shards(self):
        # Synthetic: deliberately uneven work; no target showed these weights.
        plan = provider_ci.partition(
            ["big", "medium", "small", "tiny"], ["big", "small"],
            {"big": 12, "medium": 10, "small": 2, "tiny": 1}, max_shards=2,
        )
        self.assertEqual(plan, {"include": [
            {"shard": 1, "providers": "big tiny", "tests": "big"},
            {"shard": 2, "providers": "medium small", "tests": "small"},
        ]})

    def test_no_providers_means_no_jobs(self):
        # Synthetic: core-only change with no affected provider.
        self.assertEqual(provider_ci.partition([], []), {"include": []})

    def test_no_empty_jobs_and_no_provider_lost_or_duplicated(self):
        # Synthetic: exercise both sides of the four-job concurrency bound.
        for count in (1, 3, 4, 17):
            with self.subTest(count=count):
                providers = [f"p{i}" for i in range(count)]
                shards = provider_ci.partition(providers, providers)["include"]
                self.assertEqual(len(shards), min(count, 4))
                flattened = [p for shard in shards for p in shard["providers"].split()]
                self.assertEqual(sorted(flattened), sorted(providers))
                self.assertTrue(all(shard["providers"] for shard in shards))

    def test_selection_order_and_duplicates_do_not_change_plan(self):
        # Synthetic: callers can encounter providers in any diff order.
        first = provider_ci.partition(["c", "a", "b", "a"], ["a"])
        second = provider_ci.partition(["b", "c", "a"], ["a"])
        self.assertEqual(first, second)

    def test_invalid_provider_names_and_test_subset_are_rejected(self):
        # Synthetic: malformed workflow input must not become a Make target.
        for name in ("../aws", "--help", "a/b", "$(shell touch x)", "aws;id"):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    provider_ci.names(name)
        with self.assertRaises(ValueError):
            provider_ci.partition(["aws"], ["gcp"])
        with self.assertRaises(ValueError):
            provider_ci.partition(["aws"], ["aws"], max_shards=0)

    def test_tested_and_compile_only_providers_have_distinct_targets(self):
        # Synthetic: one provider has tests; the other must retain compilation.
        self.assertEqual(provider_ci.targets("aws newprovider", "aws"), [
            "providers/test-unit/aws", "providers/compile-check/newprovider",
        ])
        with self.assertRaises(ValueError):
            provider_ci.targets("aws", "gcp")

    @mock.patch("provider_ci.subprocess.run")
    def test_inventory_preserves_builtin_and_test_only_providers(self, run):
        # Synthetic: Makefile inventory includes builtin and test-only entries.
        run.return_value.stdout = "build iac\nbuild aws\ntest core\ntest aws\n"
        self.assertEqual(provider_ci.inventory(), (["aws", "core", "iac"], ["aws", "core"]))

    @mock.patch("provider_ci.subprocess.run")
    def test_inventory_ignores_blank_lines(self, run):
        # Synthetic: harmless Make output spacing; no CI run showed this.
        for output in ("\nbuild aws\ntest aws\n", "build aws\n  \t\ntest aws\n",
                       "build aws\ntest aws\n\n"):
            with self.subTest(output=output):
                run.return_value.stdout = output
                self.assertEqual(provider_ci.inventory(), (["aws"], ["aws"]))

    @mock.patch("provider_ci.subprocess.run")
    def test_inventory_still_rejects_malformed_records(self, run):
        # Synthetic: ignoring blank lines must not hide actual inventory errors.
        for output in ("build\n", "build aws extra\n", "unknown aws\n"):
            with self.subTest(output=output):
                run.return_value.stdout = output
                with self.assertRaises(ValueError):
                    provider_ci.inventory()


if __name__ == "__main__":
    unittest.main()
