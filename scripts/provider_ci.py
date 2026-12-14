#!/usr/bin/env python3
# Copyright Mondoo, Inc. 2024, 2026
# SPDX-License-Identifier: BUSL-1.1

"""Plan at most four balanced provider jobs and run one job's Make targets."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys


# Measured: generation/build + test elapsed seconds, Code Test run 49144862659,
# 2026-12-13. These are scheduling hints, never selection criteria. New and
# smaller providers use a five-second estimate until measured otherwise.
WEIGHTS = {
    "aws": 203,
    "os": 79,
    "azure": 69,
    "gcp": 51,
    "ms365": 46,
    "gitlab": 43,
    "k8s": 36,
    "oci": 29,
    "grafana": 18,
    "cloudflare": 16,
    "alicloud": 13,
    "network": 12,
    "snowflake": 10,
}
PROVIDER_NAME = re.compile(r"[a-z][a-z0-9_-]*\Z")


def names(value):
    """Reject names that could become paths, options, or Make expressions."""
    result = value.split()
    for name in result:
        if not PROVIDER_NAME.fullmatch(name):
            raise ValueError(f"invalid provider name: {name!r}")
    return sorted(set(result))


def inventory():
    result = subprocess.run(
        ["make", "--no-print-directory", "-s", "providers/ci-list"],
        check=True, capture_output=True, text=True,
    )
    builds, tests = [], []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        kind, name = line.split()
        names(name)
        if kind == "build":
            builds.append(name)
        elif kind == "test":
            tests.append(name)
        else:
            raise ValueError(f"unknown provider inventory kind: {kind!r}")
    return sorted(set(builds) | set(tests)), sorted(set(tests))


def partition(providers, tests, weights=None, max_shards=4):
    """Place expensive providers first in the least-loaded shard."""
    if max_shards < 1:
        raise ValueError("max_shards must be positive")
    providers = names(" ".join(providers))
    tests = set(names(" ".join(tests)))
    if not tests.issubset(providers):
        raise ValueError("test providers must be included in build providers")
    if not providers:
        return {"include": []}
    weights = WEIGHTS if weights is None else weights
    shards = [{"providers": [], "tests": [], "weight": 0} for _ in range(min(max_shards, len(providers)))]
    for provider in sorted(providers, key=lambda p: (-weights.get(p, 5), p)):
        shard = min(shards, key=lambda s: s["weight"])
        shard["providers"].append(provider)
        if provider in tests:
            shard["tests"].append(provider)
        shard["weight"] += weights.get(provider, 5)
    return {"include": [
        {"shard": i + 1, "providers": " ".join(s["providers"]), "tests": " ".join(s["tests"])}
        for i, s in enumerate(shards)
    ]}


def targets(providers, tests):
    providers = names(providers)
    tests = set(names(tests))
    if not tests.issubset(providers):
        raise ValueError("test providers must be included in build providers")
    return [f"providers/{'test-unit' if p in tests else 'compile-check'}/{p}" for p in providers]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["plan", "run"])
    parser.add_argument("--providers", default=os.environ.get("PROVIDERS", ""))
    parser.add_argument("--tests", default=os.environ.get("TEST_PROVIDERS", ""))
    args = parser.parse_args()
    if args.command == "run":
        selected = targets(args.providers, args.tests)
        if not selected:
            return 0
        # One Make invocation shares the generator build and continues after a
        # failed provider. -k does not run a test when its generation failed.
        return subprocess.run(["make", "-k", *selected]).returncode

    builds, tests = inventory()
    if os.environ.get("ALL", "false") == "true":
        selected, tested = builds, tests
    else:
        selected = names(args.providers)
        for provider in selected:
            schema = Path("providers") / provider / "resources" / f"{provider}.lr"
            if not schema.is_file():
                raise ValueError(f"provider has no schema: {provider}")
        # Scoped runs have always tested every selected provider, including a
        # new provider not yet present in the full-run TEST_PROVIDERS list.
        tested = selected
    matrix = json.dumps(partition(selected, tested), separators=(",", ":"))
    print(matrix)
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write(f"matrix={matrix}\n")
            output.write(f"has-providers={'true' if selected else 'false'}\n")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, subprocess.CalledProcessError) as error:
        print(f"provider CI: {error}", file=sys.stderr)
        sys.exit(1)
