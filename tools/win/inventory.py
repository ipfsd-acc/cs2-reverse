"""Report everything this working branch added or changed since a base commit.

    python tools\\win\\inventory.py                    # auto-detect base
    python tools\\win\\inventory.py --base 9f877f7      # explicit base
    python tools\\win\\inventory.py --base main --with-untracked

Prints three groups per area (added / modified / deleted) with size and line
count, then a summary.  Read-only: no git state is touched.

Why it exists: the repository was cloned from a different upstream than the one
the pull request targets, so "what did we actually add" cannot be answered from
memory.  The base is the commit the work started from; everything below is diff
plus untracked files that are not ignored.
"""

import argparse
import fnmatch
import os
import subprocess
import sys

BASE_CANDIDATES = [
    "hanzkii/main",
    "upstream/main",
    "origin/hanzkii-main",
    "origin/main",
]

AREAS = [
    ("game", "game/"),
    ("docs/particles", "docs/particle"),
    ("docs/simulators", "docs/simulators/"),
    ("docs (generated)", "docs/"),
    ("tools/ida", "tools/ida/"),
    ("tools/win", "tools/win/"),
    ("data", "data/"),
    ("tests", "tests/"),
]


def git(*args, check=True):
    result = subprocess.run(["git"] + list(args), capture_output=True, text=True)
    if check and result.returncode != 0:
        return ""
    return result.stdout


def has_ref(ref):
    return bool(git("rev-parse", "--verify", "--quiet", ref + "^{commit}", check=False).strip())


def pick_base(explicit):
    if explicit:
        return explicit
    for ref in BASE_CANDIDATES:
        if has_ref(ref):
            return ref
    root = git("rev-list", "--max-parents=0", "HEAD").strip().splitlines()
    return root[-1] if root else "HEAD"


def head_name():
    return git("rev-parse", "--abbrev-ref", "HEAD").strip()


def changed_files(base, with_untracked):
    """[(status, path)] where status is A/M/D."""
    out = []
    name_status = git("diff", "--name-status", base, "HEAD")
    for line in name_status.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            out.append((parts[0][:1], parts[-1]))
    if with_untracked:
        for line in git("ls-files", "--others", "--exclude-standard").splitlines():
            if line.strip():
                out.append(("A", line.strip()))
    return out


def area_of(path):
    for label, prefix in AREAS:
        if path.startswith(prefix):
            return label
    return "other"


def size_of(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def lines_of(path):
    try:
        with open(path, "rb") as handle:
            return handle.read().count(b"\n")
    except OSError:
        return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", help="commit or ref the work started from")
    parser.add_argument("--with-untracked", action="store_true",
                        help="include untracked, non-ignored files")
    parser.add_argument("--no-lines", action="store_true", help="skip line counting")
    args = parser.parse_args()

    base = pick_base(args.base)
    branch = head_name()
    entries = changed_files(base, args.with_untracked)
    if not entries:
        print("no differences between %s and HEAD (%s)" % (base, branch))
        return

    groups = {}
    for status, path in entries:
        groups.setdefault(area_of(path), []).append((status, path))

    print("=" * 86)
    print("inventory: %s since %s" % (branch, base))
    print("=" * 86)
    total_files = 0
    total_lines = 0
    for area in sorted(groups):
        rows = sorted(groups[area], key=lambda item: item[1])
        area_lines = 0
        print()
        print("[%s] %d file(s)" % (area, len(rows)))
        for status, path in rows:
            line_count = 0 if args.no_lines else lines_of(path)
            area_lines += line_count
            print("  %s  %8d B  %6d L  %s" % (
                {"A": "new ", "M": "mod ", "D": "del "}.get(status, status + "   "),
                size_of(path), line_count, path))
        print("  %s total: %d lines" % (area, area_lines))
        total_files += len(rows)
        total_lines += area_lines

    print()
    print("-" * 86)
    print("total: %d file(s), %d line(s)  (base %s)" % (total_files, total_lines, base))
    print("untracked included: %s" % ("yes" if args.with_untracked else "no"))


if __name__ == "__main__":
    sys.exit(main())
