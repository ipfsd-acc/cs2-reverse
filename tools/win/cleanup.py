#!/usr/bin/env python3
"""Remove the inherited and generated junk from this fork.

    python tools\\win\\cleanup.py                     # dry run, safe set only
    python tools\\win\\cleanup.py --apply             # do it
    python tools\\win\\cleanup.py --tests --sdk --apply
    python tools\\win\\cleanup.py --branch clean --apply

Categories, each behind its own flag so nothing surprising disappears:

    always        generated site data and API dumps
                  docs/api/, docs/portal-data.js, docs/docs-data.js,
                  docs/llms.txt, docs/llms-full.txt, docs/index.html, docs/assets/
    always        import scratch files
                  data/external_sigs.json, data/signature_candidates.json
    --tests       tests/          (inherited from the upstream this repo came from)
    --sdk         sdk/            (inherited)
    --docs        docs/*.md except docs/particle_feature_conditionals.md
    --versions    versions/profiles/, versions/diffs/
    --game        game/ except game/particles/

Dry run prints what would go, with sizes, and touches nothing. Works on tracked
files with `git rm -r --cached` plus a filesystem delete, and on untracked files
with a plain delete.
"""

import argparse
import os
import shutil
import subprocess
import sys

KEEP_DOCS = {"particle_feature_conditionals.md"}
KEEP_GAME = ("game/particles/",)


def git(*args):
    return subprocess.run(["git"] + list(args), capture_output=True, text=True)


def tracked(path):
    result = git("ls-files", "--error-unmatch", path)
    return result.returncode == 0


def size_of(path):
    if os.path.isfile(path):
        return os.path.getsize(path)
    total = 0
    for root, _, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return total


def count_of(path):
    if os.path.isfile(path):
        return 1
    return sum(len(files) for _, _, files in os.walk(path))


def collect(args):
    plan = []

    for path in ["docs/api", "docs/portal-data.js", "docs/docs-data.js",
                 "docs/llms.txt", "docs/llms-full.txt", "docs/index.html", "docs/assets"]:
        plan.append(("generated", path))

    for path in ["data/external_sigs.json", "data/signature_candidates.json"]:
        plan.append(("scratch", path))

    if args.tests:
        plan.append(("inherited-tests", "tests"))
    if args.sdk:
        plan.append(("inherited-sdk", "sdk"))
    if args.versions:
        plan.append(("profiles", "versions/profiles"))
        plan.append(("diffs", "versions/diffs"))
    if args.game:
        for name in sorted(os.listdir("game")) if os.path.isdir("game") else []:
            path = "game/" + name
            if os.path.isdir(path) and not any(path.startswith(k) or path == k.rstrip("/")
                                              for k in KEEP_GAME):
                plan.append(("inherited-game", path))
        for name in sorted(os.listdir("game")) if os.path.isdir("game") else []:
            path = "game/" + name
            if os.path.isfile(path):
                plan.append(("inherited-game", path))
    if args.docs:
        for name in sorted(os.listdir("docs")) if os.path.isdir("docs") else []:
            if name.endswith(".md") and name not in KEEP_DOCS:
                plan.append(("flat-docs", "docs/" + name))

    seen, unique = set(), []
    for category, path in plan:
        if path in seen or not os.path.exists(path):
            continue
        seen.add(path)
        unique.append((category, path))
    return unique


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="actually delete")
    parser.add_argument("--branch", help="create and switch to this branch first")
    parser.add_argument("--tests", action="store_true")
    parser.add_argument("--sdk", action="store_true")
    parser.add_argument("--docs", action="store_true")
    parser.add_argument("--versions", action="store_true")
    parser.add_argument("--game", action="store_true")
    args = parser.parse_args()

    if not os.path.isdir(".git"):
        print("not a repository root: %s" % os.getcwd(), file=sys.stderr)
        return 1

    if args.branch and args.apply:
        if git("checkout", "-b", args.branch).returncode != 0:
            print("could not create branch %s (already exists?)" % args.branch, file=sys.stderr)
            return 1
        print("switched to new branch: %s\n" % args.branch)

    plan = collect(args)
    if not plan:
        print("nothing to remove")
        return 0

    total_bytes = 0
    total_files = 0
    by_category = {}
    for category, path in plan:
        size = size_of(path)
        files = count_of(path)
        total_bytes += size
        total_files += files
        by_category.setdefault(category, [0, 0])
        by_category[category][0] += files
        by_category[category][1] += size
        print("  %-16s %6d file(s) %8.1f MB  %s" % (category, files, size / 1048576, path))

    print()
    print("total: %d file(s), %.1f MB" % (total_files, total_bytes / 1048576))

    if not args.apply:
        print("\ndry run -- nothing removed. add --apply to delete.")
        return 0

    removed = 0
    for _, path in plan:
        if tracked(path):
            if git("rm", "-r", "-q", "--cached", path).returncode != 0:
                print("git rm failed: %s" % path, file=sys.stderr)
                continue
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
        elif os.path.exists(path):
            os.remove(path)
        removed += 1

    print("\nremoved %d path(s)." % removed)
    print("next: git add -A && git commit -m 'chore: drop inherited and generated files'")
    return 0


if __name__ == "__main__":
    sys.exit(main())
