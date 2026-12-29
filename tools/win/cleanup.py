#!/usr/bin/env python3
"""Strip this fork down to the reverse-engineering work.

    python tools\\win\\cleanup.py            # dry run, everything below
    python tools\\win\\cleanup.py --apply    # do it

Default is the full clean -- the fork is a reverse-engineering project, not a
dump of somebody else's portal and SDK. What survives:

    game/particles/                      our feature-conditional engine
    game/client/usercmd_wire.*           our wire format
    game/networksystem/demo_reader.cpp   our demo reader
    docs/particle_feature_conditionals.md
    docs/simulators/                     README + our simulators and build scripts
    tools/ida/ tools/win/                our tooling
    site/build_site.py                   our site generator
    data/function_signatures.json        the signature database

Everything else goes: generated portal/API dumps, import scratch, inherited
tests and SDK, version profiles and diffs, inherited game sources, flat docs,
extra simulators, root-level build output.

    --safe    only generated + scratch + build output (the old, narrow set)
    --keep-inherited   do not touch tests/ sdk/ versions/ game/
"""

import argparse
import os
import shutil
import subprocess
import sys

# ---------------------------------------------------------------- keep lists
KEEP_DOCS = {"particle_feature_conditionals.md"}
KEEP_SIMS = ("cs2_particle_feature_conditional_sim.cpp",
             "cs2_demo_replay_sim.cpp",
             "build_all_sims.bat",
             "build_feature_conditional_sim.bat",
             "build_demo_replay_sim.bat",
             "README.md")
KEEP_GAME_FILES = ("game/client/usercmd_wire.cpp",
                   "game/client/usercmd_wire.h",
                   "game/networksystem/demo_reader.cpp",
                   "game/networksystem/demo_reader.h")
KEEP_GAME_DIRS = ("game/particles",)
KEEP_DATA = {"data/function_signatures.json"}
KEEP_TOOLS = ("tools/ida", "tools/win")
KEEP_ROOT = {"README.md", "LICENSE", "LICENSE.md", ".gitignore", ".gitattributes",
             "site/build_site.py", "site/README.md"}

GENERATED = ["docs/api", "docs/portal-data.js", "docs/docs-data.js", "docs/llms.txt",
             "docs/llms-full.txt", "docs/index.html", "docs/assets",
             "site/dist", "site/data", "site/preview", "site/__pycache__"]
SCRATCH = ["data/external_sigs.json", "data/signature_candidates.json",
           "data/extracted_schemas", "data/protobuf", "tools/interfaces.json",
           "tools/interfaces_windows.json"]
INHERITED = ["tests", "sdk", "versions/profiles", "versions/diffs",
             "docs/tools", "docs/visualizers", "docs/simulators.html",
             ".agents", ".claude", ".cursor"]


def git(*args):
    return subprocess.run(["git"] + list(args), capture_output=True, text=True)


def tracked(path):
    return git("ls-files", "--error-unmatch", path).returncode == 0


def size_of(path):
    if os.path.isfile(path):
        try:
            return os.path.getsize(path)
        except OSError:
            return 0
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


def listdir(path):
    return sorted(os.listdir(path)) if os.path.isdir(path) else []


def collect(args):
    plan = []

    def add(category, path):
        plan.append((category, path))

    for path in GENERATED:
        add("generated", path)
    for path in SCRATCH:
        add("scratch", path)

    if args.safe or args.keep_inherited:
        return dedupe(plan)

    for path in INHERITED:
        add("inherited", path)

    for name in listdir("game"):
        path = "game/" + name
        if path in KEEP_GAME_DIRS or path in KEEP_GAME_FILES:
            continue
        keep_inside = [f for f in KEEP_GAME_FILES if f.startswith(path + "/")]
        if os.path.isdir(path) and keep_inside:
            for dirpath, _, filenames in os.walk(path):
                for filename in sorted(filenames):
                    full = os.path.join(dirpath, filename).replace(os.sep, "/")
                    if full not in KEEP_GAME_FILES:
                        add("inherited-game", full)
        else:
            add("inherited-game", path)

    for name in listdir("docs"):
        path = "docs/" + name
        if name in KEEP_DOCS or name in ("simulators",):
            continue
        if path in ("docs/api", "docs/assets", "docs/tools", "docs/visualizers"):
            continue
        add("flat-docs", path)

    for name in listdir("docs/simulators"):
        if name in KEEP_SIMS:
            continue
        add("extra-sims", "docs/simulators/" + name)

    for name in listdir("data"):
        path = "data/" + name
        if path in KEEP_DATA:
            continue
        add("data", path)

    for name in listdir("tools"):
        path = "tools/" + name
        if path in KEEP_TOOLS or path in ("tools/interfaces.json",
                                          "tools/interfaces_windows.json"):
            continue
        add("tools", path)

    for name in listdir("site"):
        path = "site/" + name
        if path in ("site/build_site.py", "site/README.md"):
            continue
        add("site", path)

    for root, dirs, _ in os.walk("."):
        if "/.git" in root or root.startswith("./.git"):
            dirs[:] = []
            continue
        for name in list(dirs):
            if name == "__pycache__":
                add("pycache", os.path.join(root, name).replace("./", "", 1))
                dirs.remove(name)

    for name in listdir("."):
        path = name
        if name in KEEP_ROOT or name.startswith("."):
            continue
        if os.path.isdir(path):
            continue        # top-level dirs are handled above
        add("root", path)

    return dedupe(plan)


def dedupe(plan):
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
    parser.add_argument("--safe", action="store_true", help="old narrow set")
    parser.add_argument("--keep-inherited", action="store_true",
                        help="generated + scratch only, keep tests/sdk/game")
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

    total_bytes = total_files = 0
    for category, path in plan:
        size, files = size_of(path), count_of(path)
        total_bytes += size
        total_files += files
        print("  %-16s %6d file(s) %8.1f MB  %s" % (category, files, size / 1048576, path))
    print("\ntotal: %d file(s), %.1f MB" % (total_files, total_bytes / 1048576))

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
    return 0


if __name__ == "__main__":
    sys.exit(main())
