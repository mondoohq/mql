# Copyright Mondoo, Inc. 2024, 2026
# SPDX-License-Identifier: BUSL-1.1

"""Synthetic repositories exercise CI selection without cloud or network access."""

from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import changed_providers as selector


class ChangedProvidersTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        previous = Path.cwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, previous)
        selector.git("init", "-q")
        for name in ("alpha", "beta", "gamma", "alphabet"):
            self.write(f"providers/{name}/resources/{name}.lr", name + " {}\n")
        self.commit()

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)

    def commit(self):
        selector.git("add", ".")
        selector.git("-c", "user.name=CI Test", "-c", "user.email=ci@example.invalid",
                     "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
                     "commit", "-qm", "synthetic selection fixture", "--allow-empty")
        return selector.git("rev-parse", "HEAD").strip()

    def test_shared_implementations_require_all(self):
        # Synthetic: shared packages, builtin/test-harness providers and embeds.
        for path in ("llx/runtime.go", "mqlc/compiler.go", "utils/convert/a.go",
                     "providers/runtime.go", "providers-sdk/v1/testutils/data.json",
                     "providers/core/resources/core.lr", "providers/os/resources/a.go",
                     "providers/network/a.go", "providers/iac/a.go", "go.sum", "Makefile",
                     "sbom/spdx_license_ids.txt", "scripts/provider_ci.py"):
            with self.subTest(path=path):
                self.assertEqual(selector.select_providers(self.root, [path]), (True, []))

    def test_root_tests_and_fixtures_do_not_select_providers(self):
        # Synthetic: root tests still run, provider code and fixtures are unchanged.
        self.assertEqual(selector.select_providers(self.root, [
            "sbom/testdata/input.json", "test/commands/cli_test.go", "docs/guide.md"
        ]), (False, []))

    def test_provider_workflows_require_all(self):
        # Synthetic: changing how providers are checked must exercise all of them.
        for path in (".github/workflows/pr-test-generated-files.yaml",
                     ".github/workflows/pr-test-lint.yml",
                     ".github/workflows/pr-extended-linting.yml",
                     ".github/workflows/reusable-lint-providers.yml"):
            with self.subTest(path=path):
                self.assertEqual(selector.select_providers(self.root, [path]), (True, []))

    def test_unrelated_workflows_preserve_empty_and_scoped_selections(self):
        # Synthetic: a provider edit accompanied by a Windows/release workflow
        # edit should not expand the provider scope to the whole inventory.
        for path in (".github/workflows/pr-test-windows.yml",
                     ".github/workflows/goreleaser.yml",
                     ".github/workflows/test-scripts.yml"):
            with self.subTest(path=path):
                self.assertEqual(selector.select_providers(self.root, [path]), (False, []))
                self.assertEqual(selector.select_providers(self.root, [
                    path, "providers/alpha/resources/alpha.go"
                ]), (False, ["alpha"]))

    def test_provider_change_is_scoped(self):
        self.assertEqual(selector.select_providers(self.root, [
            "providers/alpha/resources/alpha.go"
        ]), (False, ["alpha"]))

    def test_transitive_requires_and_platform_test_imports(self):
        # Synthetic: beta requires alpha and gamma imports beta only in a test.
        self.write("providers/beta/config/config.go", 'const dep = "go.mondoo.com/mql/providers/alpha"\n')
        self.write("providers/gamma/windows_test.go", 'import "go.mondoo.com/mql/providers/beta/resources"\n')
        # A cycle must terminate; unrelated alphabet must stay excluded.
        self.write("providers/alpha/deps.go", 'import "go.mondoo.com/mql/providers/gamma/provider"\n')
        self.commit()
        self.assertEqual(selector.select_providers(self.root, [
            "providers/alpha/resources/alpha.go"
        ]), (False, ["alpha", "beta", "gamma"]))

    def test_dependency_names_require_a_boundary(self):
        self.write("providers/beta/deps.go", 'import "go.mondoo.com/mql/providers/alphabet/resources"\n')
        self.commit()
        self.assertEqual(selector.select_providers(self.root, [
            "providers/alpha/resources/alpha.go"
        ]), (False, ["alpha"]))

    def test_removed_and_renamed_providers_fail_closed(self):
        # Synthetic: the former alpha schema is gone but consumers may remain.
        (self.root / "providers/alpha/resources/alpha.lr").unlink()
        self.assertEqual(selector.select_providers(self.root, [
            "providers/alpha/resources/alpha.lr", "providers/beta/resources/beta.lr"
        ]), (True, []))

    def test_push_covers_every_commit_between_endpoints(self):
        base = selector.git("rev-parse", "HEAD").strip()
        self.write("providers/alpha/new.go", "package alpha\n")
        self.commit()
        self.write("providers/beta/new.go", "package beta\n")
        self.commit()
        self.assertEqual(set(selector.changed_paths(base, "direct")), {
            "providers/alpha/new.go", "providers/beta/new.go"
        })

    def test_pr_uses_merge_base_to_exclude_base_branch_changes(self):
        base = selector.git("rev-parse", "HEAD").strip()
        self.write("providers/alpha/new.go", "package alpha\n")
        head = self.commit()
        selector.git("checkout", "-qb", "synthetic-base", base)
        self.write("providers/beta/new.go", "package beta\n")
        advanced_base = self.commit()
        selector.git("checkout", "-q", "--detach", head)
        self.assertEqual(selector.changed_paths(advanced_base, "merge-base"), [
            "providers/alpha/new.go"
        ])

    def test_rename_checks_both_provider_paths(self):
        base = selector.git("rev-parse", "HEAD").strip()
        selector.git("mv", "providers/alpha/resources/alpha.lr", "providers/beta/resources/moved.lr")
        self.commit()
        self.assertEqual(set(selector.changed_paths(base, "direct")), {
            "providers/alpha/resources/alpha.lr", "providers/beta/resources/moved.lr"
        })

    def test_unknown_history_selects_all_and_emits_outputs(self):
        output = self.root / "output"
        with patch.dict(os.environ, {"BASE_SHA": "0" * 40, "FORCE_ALL": "false",
                                     "GITHUB_OUTPUT": str(output)}), redirect_stdout(io.StringIO()):
            selector.main()
        self.assertEqual(output.read_text(), "all=true\nproviders=\n")

    def test_empty_diff_is_none_and_manual_run_is_all(self):
        for force, expected in (("false", "false"), ("true", "true")):
            with self.subTest(force=force), patch.dict(os.environ, {
                "BASE_SHA": "HEAD", "FORCE_ALL": force, "GITHUB_OUTPUT": "",
                "DIFF_MODE": "direct"
            }), redirect_stdout(io.StringIO()) as output:
                selector.main()
                self.assertEqual(output.getvalue(), f"all={expected}\nproviders=\n")


if __name__ == "__main__":
    unittest.main()
