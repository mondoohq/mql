#!/usr/bin/env python3
# Copyright Mondoo, Inc. 2024, 2026
# SPDX-License-Identifier: BUSL-1.1
"""discover.py: everything new that an SDK upgrade exposes, for Phase 6.

    python3 probe.py --provider=azure --json > /tmp/probe.json
    python3 discover.py /tmp/probe.json > /tmp/discover.md

Reads probe.py's --json rows and, for every UP row, diffs the old and new module and
reports, per module:

  * NEW OPERATIONS: exported methods that appeared on any *Client type. A new list/get
    operation is a Tier B candidate (a new resource or a new field from a new call).
  * CHANGED TYPES: every struct that gained, lost or retyped a field, NOT filtered to
    the types our provider names. The provider reaches most response types through a
    value (`resp.Items[i].Foo`) and never spells the type name, so `structdiff.py
    --types-from` hides exactly the fields we want (lambda LayersListItem.State was
    missed this way). Request, input, option, paginator and patch types are dropped.
  * Schema status per gained field: whether the provider's .lr already has a field with
    that name. "not in .lr" includes values that only reach a dict: a dict key is not a
    typed field and is still a candidate.
  * NEW TYPES (count, first names) and, for modules that crossed a major, the
    "Features Added" section of the release notes (changelog.py --full).

Nothing here is a verdict. Every line is a candidate for the Phase 6 list; drop one
only with a stated reason (see references/proposal-format.md).
"""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from structdiff import parse  # noqa: E402

SKIP_TYPE = re.compile(r"(Input|Request|Options|Paginator|Waiter|Params|Patch|Mock|Call|Builder|Middleware|Serializer|Deserializer)$")
OP_RE = re.compile(r"^func \(\w+ \*([A-Z]\w*Client)\) ([A-Z]\w*)\(", re.M)
SKIP_OP = re.compile(r"^(?:New|Begin|Options|Close|Get[A-Z]\w*Pager|\w*WithContext|\w*WithOptions)$")


def fetch(path, ver):
    out = subprocess.run([os.path.join(HERE, "modfetch.sh"), path, ver], capture_output=True, text=True)
    if out.returncode != 0:
        return None
    return out.stdout.strip().splitlines()[-1]


def ops(d):
    found = set()
    for root, dirs, files in os.walk(d):
        # internal/ packages cannot be imported from outside the module, so a provider
        # can never call a client method declared there.
        dirs[:] = [x for x in dirs if x not in ("vendor", "testdata", "examples", "internal")]
        for f in files:
            if f.endswith(".go") and not f.endswith("_test.go"):
                try:
                    with open(os.path.join(root, f), encoding="utf-8", errors="replace") as fh:
                        src = fh.read()
                except OSError:
                    continue
                found.update(f"{c}.{m}" for c, m in OP_RE.findall(src) if not SKIP_OP.search(m))
    return found


def lr_fields(provider):
    names = set()
    rd = os.path.join("providers", provider, "resources")
    if not os.path.isdir(rd):
        return names
    for f in os.listdir(rd):
        if f.endswith(".lr"):
            with open(os.path.join(rd, f), encoding="utf-8") as fh:
                for line in fh:
                    m = re.match(r"^\s+([a-zA-Z][A-Za-z0-9]*)\b", line)
                    if m and not line.strip().startswith("//"):
                        names.add(m.group(1).lower())
    return names


def features_added(path, old, new):
    out = subprocess.run([sys.executable, os.path.join(HERE, "changelog.py"), "--full", path, old, new],
                         capture_output=True, text=True)
    txt, keep, lines = out.stdout, False, []
    for line in txt.splitlines():
        if line.startswith("### Features Added"):
            keep = True
            continue
        if keep and (line.startswith("### ") or line.startswith("=====")):
            keep = False
        if keep and line.strip():
            lines.append(line)
    return lines


def main():
    if len(sys.argv) != 2 or sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        sys.exit(2)
    with open(sys.argv[1]) as fh:
        rows = json.load(fh)
    lr_cache = {}
    for r in rows:
        if r.get("status") != "UP":
            continue
        provider = os.path.basename(os.path.dirname(r["goMod"]))
        lr = lr_cache.setdefault(provider, lr_fields(provider))
        old_p, old_v = r["path"], r["version"]
        new_p, new_v = r["newPath"] or old_p, r["newVersion"]
        o, n = fetch(old_p, old_v), fetch(new_p, new_v)
        if not o or not n:
            print(f"## {provider} {new_p} {old_v} -> {new_v}\n\nFETCH FAILED: rerun modfetch.sh by hand (large modules need the proxy CDN host allowed).\n")
            continue
        new_ops = sorted(ops(n) - ops(o))
        old_t, new_t = parse(o), parse(n)
        changed, added = [], []
        for t, nf in sorted(new_t.items()):
            if SKIP_TYPE.search(t):
                continue
            of = old_t.get(t)
            if of is None:
                added.append(t)
                continue
            gained = sorted(set(nf) - set(of))
            lost = sorted(set(of) - set(nf))
            retyped = sorted(f for f in set(nf) & set(of) if nf[f] != of[f])
            if gained or lost or retyped:
                changed.append((t, gained, lost, retyped, nf, of))
        notes = features_added(new_p, old_v, new_v) if r.get("majorChange") else []
        if not (new_ops or changed or added or notes):
            continue
        print(f"## {provider} {new_p} {old_v} -> {new_v}\n")
        if notes:
            print("### Release notes: Features Added")
            print("\n".join(notes) + "\n")
        if new_ops:
            print("### NEW OPERATIONS (Tier B candidates)")
            for op in new_ops:
                print(f"- {op}")
            print()
        if changed:
            print("### CHANGED TYPES")
            for t, gained, lost, retyped, nf, of in changed:
                print(f"- **{t}**")
                for g in gained:
                    status = "in .lr (check it is this resource)" if g.lower() in lr else "not in .lr"
                    print(f"  - + {g}: {nf[g]}  [{status}]")
                for l in lost:
                    print(f"  - - REMOVED {l}  [breaking: does a shipped field read it?]")
                for f in retyped:
                    print(f"  - ~ RETYPED {f}: {of[f]} -> {nf[f]}  [breaking: does a shipped field read it?]")
            print()
        if added:
            print(f"### NEW TYPES ({len(added)})")
            print(", ".join(added[:60]) + (" ..." if len(added) > 60 else ""))
            print()


if __name__ == "__main__":
    main()
