#!/usr/bin/env python3
"""Replace the hand-written progress estimates and the stale badges in README.md
with numbers this repository can prove.

    python tools\\win\\readme_stats.py             # measure, write data/stats.json, patch README
    python tools\\win\\readme_stats.py --dry-run   # print what would change
    python tools\\win\\readme_stats.py --checks-file sim_run.txt   # pick up "Checks passed: 74 / 74"

What it does:

    1. measures the repository: signatures and binaries in data/function_signatures.json,
       architecture reports in docs/*.md, simulators in docs/simulators/*.cpp
    2. writes data/stats.json -- the file shields.io reads for the dynamic badges
    3. replaces the badge line `simulators-10 Live Suites` with a dynamic badge block
       between <!-- BADGES_START --> and <!-- BADGES_END -->
    4. deletes the "Estimated Reverse-Engineering Progress" section (the percentage
       matrix is guesswork) and puts a measured table between <!-- STATS_START -->
       and <!-- STATS_END --> instead

Both blocks are self-replacing, so re-running after a CS2 update only refreshes the
numbers. Everything outside the markers is left alone.
"""

import argparse
import json
import os
import re
import sys
import time
from urllib.parse import quote

BADGES_START, BADGES_END = "<!-- BADGES_START -->", "<!-- BADGES_END -->"
STATS_START, STATS_END = "<!-- STATS_START -->", "<!-- STATS_END -->"
DEFAULT_RAW = "https://raw.githubusercontent.com/ipfsd-acc/cs2-reverse/main/data/stats.json"
ESTIMATE_HEADING = re.compile(r"^##\s+.*Estimated Reverse-Engineering Progress.*$", re.M)
NEXT_HEADING = re.compile(r"^##\s+", re.M)
METRICS_HEADING = re.compile(r"^##\s+Repository Metrics\s*$", re.M)
CHECKS_PATTERN = re.compile(r"Checks passed:\s*(\d+)\s*/\s*(\d+)")
SUITES_PATTERN = re.compile(r"ALL\s+(\d+)\s*/\s*(\d+)\s+\w+.*?PASSED", re.S)


def count_signatures(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    rows = data
    if isinstance(data, dict):
        for key in ("signatures", "functions", "entries"):
            if key in data:
                rows = data[key]
                break
    if not isinstance(rows, list):
        return 0, 0
    rows = [row for row in rows if isinstance(row, dict)]
    binaries = {str(row.get("binary") or row.get("module") or "unknown") for row in rows}
    return len(rows), len(binaries)


def count_lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return sum(1 for _ in handle)
    except OSError:
        return 0


def measure(args):
    signatures = binaries = 0
    if os.path.exists(args.data):
        signatures, binaries = count_signatures(args.data)
    docs = [name for name in os.listdir(args.docs) if name.endswith(".md")] \
        if os.path.isdir(args.docs) else []
    sims = sorted(name for name in os.listdir(args.sims) if name.endswith(".cpp")) \
        if os.path.isdir(args.sims) else []
    checks = None
    suites = None
    if args.checks_file and os.path.exists(args.checks_file):
        text = open(args.checks_file, encoding="utf-8", errors="replace").read()
        # the runner prints a "Checks passed: N / M" line per suite and the total
        # last, so the summary is the last match, not the first one
        found = CHECKS_PATTERN.findall(text)
        if found:
            passed, total = found[-1]
            checks = {"passed": int(passed), "total": int(total)}
        match = SUITES_PATTERN.search(text)
        if match:
            suites = {"passed": int(match.group(1)), "total": int(match.group(2))}
    return {
        "generated": time.strftime("%Y-%m-%d"),
        "signatures": signatures,
        "binaries": binaries,
        "docs": len(docs),
        "simulators": len(sims),
        "simulator_lines": sum(count_lines(os.path.join(args.sims, name)) for name in sims),
        "checks_passed": (checks or {}).get("passed"),
        "checks_total": (checks or {}).get("total"),
        "suites_passed": (suites or {}).get("passed"),
        "suites_total": (suites or {}).get("total"),
    }


def badge(label, query, color, raw, href="#"):
    url = "https://img.shields.io/badge/dynamic/json?url=%s&query=%s&label=%s&color=%s" % (
        quote(raw, safe=""), quote(query, safe="$."), quote(label, safe=""), color)
    return "[![%s](%s)](%s)" % (label, url, href)


def badges_block(stats, raw):
    lines = [badges_line for badges_line in [
        badge("signatures", "$.signatures", "blue", raw, "data/function_signatures.json"),
        badge("binaries", "$.binaries", "informational", raw, "data/function_signatures.json"),
        badge("reports", "$.docs", "success", raw, "docs"),
        badge("simulators", "$.simulators", "brightgreen", raw, "docs/simulators"),
    ]]
    if stats["checks_passed"]:
        lines.append(badge("checks", "$.checks_passed", "green", raw, "docs/simulators"))
    return "%s\n%s\n%s" % (BADGES_START, "\n".join(lines), BADGES_END)


def stats_block(stats):
    rows = [
        ("Function signatures", "%d across %d binaries" % (stats["signatures"], stats["binaries"])),
        ("Architecture reports", "%d documents in `docs/`" % stats["docs"]),
        ("Simulators", "%d standalone suites, %d lines" % (stats["simulators"], stats["simulator_lines"])),
    ]
    if stats["checks_passed"]:
        value = "%d / %d passing" % (stats["checks_passed"], stats["checks_total"])
        if stats.get("suites_passed"):
            value += " in %d / %d suites" % (stats["suites_passed"], stats["suites_total"])
        rows.append(("Simulator checks", value))
    rows.append(("Measured", stats["generated"]))
    table = ["| Metric | Measured value |", "| :--- | :--- |"]
    table += ["| %s | %s |" % (name, value) for name, value in rows]
    return "%s\n%s\n\nNumbers above are counted from the repository by `tools/win/readme_stats.py`; \
re-run it after a CS2 update instead of editing percentages by hand.\n%s" % (
        STATS_START, "\n".join(table), STATS_END)


def patch_badges(text, block):
    if BADGES_START in text:
        pattern = re.compile(re.escape(BADGES_START) + r".*?" + re.escape(BADGES_END), re.S)
        return pattern.sub(lambda _: block, text, count=1)
    stale = re.compile(r"^\[!\[Simulators\]\(https://img\.shields\.io/badge/simulators-[^\n]*$", re.M)
    if stale.search(text):
        return stale.sub(lambda _: block, text, count=1)
    anchor = re.search(r"^\[!\[Compiler\][^\n]*$", re.M)
    if anchor:
        return text[:anchor.end()] + "\n" + block + text[anchor.end():]
    return text


def patch_stats(text, block):
    if STATS_START in text:
        pattern = re.compile(re.escape(STATS_START) + r".*?" + re.escape(STATS_END), re.S)
        return pattern.sub(lambda _: block, text, count=1)
    heading = ESTIMATE_HEADING.search(text)
    if heading:
        rest = text[heading.end():]
        following = NEXT_HEADING.search(rest)
        cut = heading.end() + (following.start() if following else len(rest))
        replacement = "## Repository Metrics\n\n%s\n\n---\n\n" % block
        return text[:heading.start()] + replacement + text[cut:]
    # A README that already has the heading but lost the markers (a hand edit) must not
    # end up with the section twice: fill the heading that is already there.
    metrics = METRICS_HEADING.search(text)
    if metrics:
        rest = text[metrics.end():]
        following = NEXT_HEADING.search(rest)
        cut = metrics.end() + (following.start() if following else len(rest))
        return text[:metrics.end()] + "\n%s\n\n---\n\n" % block + text[cut:]
    anchor = re.search(r"^## About This Project.*$", text, re.M)
    if anchor:
        return text[:anchor.start()] + "## Repository Metrics\n\n%s\n\n---\n\n" % block + text[anchor.start():]
    return text + "\n## Repository Metrics\n\n%s\n" % block


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--readme", default="README.md")
    parser.add_argument("--data", default="data/function_signatures.json")
    parser.add_argument("--stats", default="data/stats.json")
    parser.add_argument("--docs", default="docs")
    parser.add_argument("--sims", default="docs/simulators")
    parser.add_argument("--raw", default=DEFAULT_RAW, help="where shields.io reads stats.json")
    parser.add_argument("--checks-file", help="file with 'Checks passed: N / M'")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if not os.path.isdir(".git"):
        print("not a repository root: %s" % os.getcwd(), file=sys.stderr)
        return 1

    stats = measure(args)
    patched = patch_badges(open(args.readme, encoding="utf-8").read(), badges_block(stats, args.raw)) \
        if os.path.exists(args.readme) else ""
    patched = patch_stats(patched, stats_block(stats)) if patched else ""

    print("signatures : %d" % stats["signatures"])
    print("binaries   : %d" % stats["binaries"])
    print("docs       : %d" % stats["docs"])
    print("simulators : %d (%d lines)" % (stats["simulators"], stats["simulator_lines"]))
    print("checks     : %s" % ("%d / %d" % (stats["checks_passed"], stats["checks_total"])
                               if stats["checks_passed"] else "not provided"))
    if stats.get("suites_passed"):
        print("suites     : %d / %d" % (stats["suites_passed"], stats["suites_total"]))
    if args.dry_run:
        print("\ndry run -- nothing written")
        return 0

    os.makedirs(os.path.dirname(args.stats) or ".", exist_ok=True)
    with open(args.stats, "w", encoding="utf-8") as handle:
        json.dump(stats, handle, ensure_ascii=False, separators=(",", ":"))
    with open(args.readme, "w", encoding="utf-8") as handle:
        handle.write(patched)
    print("\nwrote %s and %s" % (args.stats, args.readme))
    return 0


if __name__ == "__main__":
    sys.exit(main())
