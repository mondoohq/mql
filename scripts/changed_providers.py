#!/usr/bin/env python3
# Copyright Mondoo, Inc. 2024, 2026
# SPDX-License-Identifier: BUSL-1.1

"""Select changed providers and their transitive consumers without compiling Go."""

import os
from pathlib import Path
import re
import subprocess
import sys


PROVIDER_WORKFLOWS = {
    ".github/workflows/pr-test-generated-files.yaml",
    ".github/workflows/pr-test-lint.yml",
    ".github/workflows/pr-extended-linting.yml",
    ".github/workflows/reusable-lint-providers.yml",
}


def git(*args):
    return subprocess.run(
        ["git", *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ).stdout.decode()


def available_providers(root):
    return {
        path.name
        for path in (root / "providers").iterdir()
        if (path / "resources" / (path.name + ".lr")).is_file()
    }


def shared_change(path):
    # os/network are imported by the SDK test harness used by provider tests;
    # core and iac are builtin. Their consumers extend beyond declared peers.
    if path.startswith(("providers-sdk/", "providers/core/", "providers/os/",
                        "providers/network/", "providers/iac/")):
        return True
    if path in PROVIDER_WORKFLOWS:
        return True
    if path in {"Makefile", "providers.yaml", "go.mod", "go.sum", ".github/env",
                ".golangci.yaml", "sbom/cyclonedx_license_ids.txt",
                "sbom/spdx_license_ids.txt", "sbom/spdx_exception_ids.txt"}:
        return True
    if path.startswith(("scripts/changed", "scripts/provider_ci",
                        ".github/actions/")):
        return True
    # Root module packages (llx, mqlc, exec, utils, etc.) are shared too.
    # A test file or its fixture cannot change an imported implementation.
    return (not path.startswith("providers/") or path.count("/") == 1) and (
        path.endswith((".proto", ".lr")) or
        (path.endswith(".go") and not path.endswith("_test.go"))
    )


def select_providers(root, paths):
    if any(shared_change(path) for path in paths):
        return True, []
    available = available_providers(root)
    # A removed or renamed provider still has consumers. Do not lose that
    # dependency edge merely because its schema no longer exists on HEAD.
    if any(path.startswith("providers/") and path.count("/") >= 2
           and path.split("/")[1] not in available for path in paths):
        return True, []
    selected = {
        path.split("/")[1]
        for path in paths
        if path.startswith("providers/") and path.count("/") >= 2
        and path.split("/")[1] in available
    }
    # Config Requires entries cover MQL peer references; Go source and go.mod
    # also cover direct imports, including test-only and platform-specific ones.
    # Match conservatively: a reference in a comment can add work, never hide it.
    pending = set(selected)
    while pending:
        pattern = r"go\.mondoo\.com/mql/providers/(" + "|".join(
            re.escape(name) for name in sorted(pending)
        ) + r')([/"`[:space:]]|$)'
        result = subprocess.run(
            ["git", "grep", "-l", "-I", "-E", pattern, "--", "providers/**/*.go",
             "providers/**/go.mod", "providers/**/*.lr"],
            cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if result.returncode not in (0, 1):
            raise RuntimeError(result.stderr.decode())
        consumers = {
            path.split("/")[1]
            for path in result.stdout.decode().splitlines()
            if path.count("/") >= 2 and path.split("/")[1] in available
        }
        pending = consumers - selected
        selected.update(pending)
    return False, sorted(selected)


def changed_paths(base, mode):
    if not base or not base.strip("0"):
        raise ValueError("no comparison commit")
    try:
        git("cat-file", "-e", base + "^{commit}")
    except subprocess.CalledProcessError:
        git("fetch", "--no-tags", "--depth=1", "origin", base)
    if mode == "direct":
        comparison = [base, "HEAD"]
    elif mode == "merge-base":
        comparison = [base + "...HEAD"]
    else:
        raise ValueError("DIFF_MODE must be direct or merge-base")
    # --no-renames includes both the old and new paths when files move.
    return git("diff", "--name-only", "--no-renames", "-z", *comparison).split("\0")[:-1]


def main():
    root = Path(git("rev-parse", "--show-toplevel").strip())
    os.chdir(root)
    try:
        if os.environ.get("FORCE_ALL") == "true":
            all_providers, providers = True, []
            emit(all_providers, providers)
            return
        base = os.environ.get("BASE_SHA")
        if base is None or base == "":
            base = git("merge-base", "HEAD", "origin/main").strip()
        paths = changed_paths(base, os.environ.get("DIFF_MODE", "merge-base"))
        all_providers, providers = select_providers(root, paths)
    except (subprocess.CalledProcessError, ValueError, RuntimeError) as error:
        print("warn: cannot safely scope provider changes; selecting all: " + str(error),
              file=sys.stderr)
        all_providers, providers = True, []
    emit(all_providers, providers)


def emit(all_providers, providers):
    output = "all=" + str(all_providers).lower() + "\nproviders=" + " ".join(providers) + "\n"
    print(output, end="")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as target:
            target.write(output)


if __name__ == "__main__":
    main()
