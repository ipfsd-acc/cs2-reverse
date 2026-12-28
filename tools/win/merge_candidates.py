#!/usr/bin/env python3
"""
merge_candidates.py - validate harvested signatures on the real bytes, then merge.

Workflow this closes:

    IDA  tools/ida/harvest_signature.py   ->  data/signature_candidates.json
    here                                  ->  data/function_signatures.json

A pattern harvested inside IDA is checked against *mapped* segments, while the CI
checker (tools/scan_signatures.py, tools/win/cs2_env.py scan) walks the raw file.
This script re-verifies every candidate on the raw archive bytes and only merges
the ones that match exactly once, so `cs2_env.py scan` stays at 0 broken / 0 ambiguous.

Usage
    python tools/win/merge_candidates.py                 # report only (dry run)
    python tools/win/merge_candidates.py --apply         # merge the OK ones
    python tools/win/merge_candidates.py --dir versions/archive/<build>
    python tools/win/merge_candidates.py --candidates data/signature_candidates.json
"""

import argparse
import json
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, REPO_ROOT)
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))

DEFAULT_CANDIDATES = os.path.join(REPO_ROOT, "data", "signature_candidates.json")
DEFAULT_DB = os.path.join(REPO_ROOT, "data", "function_signatures.json")


def _load(path, default):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def _save(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
        fh.write("\n")
    os.replace(tmp, path)


def validate(candidates, archive_dir, db_path):
    from tools.cs2_patch_diff import PEBinary
    from tools.scan_signatures import pattern_to_regex

    known = {(r.get("id"), (r.get("binary") or "").lower()) for r in _load(db_path, [])}
    by_binary = {}
    for cand in candidates:
        by_binary.setdefault((cand.get("binary") or "").lower(), []).append(cand)

    build = os.path.basename(os.path.normpath(archive_dir))
    results, ok_rows = [], []
    for binary, rows in sorted(by_binary.items()):
        path = os.path.join(archive_dir, binary)
        if not os.path.isfile(path):
            for cand in rows:
                results.append((cand, "NO_BINARY", "not in %s" % archive_dir, None))
            continue
        try:
            pe = PEBinary(path)
        except Exception as exc:
            for cand in rows:
                results.append((cand, "PE_ERROR", str(exc), None))
            continue

        for cand in rows:
            pattern = cand.get("pattern") or ""
            try:
                regex = pattern_to_regex(pattern)
            except Exception as exc:
                results.append((cand, "PATTERN_ERROR", str(exc), None))
                continue
            hits = [m.start() for m in regex.finditer(pe.data)]
            if len(hits) != 1:
                state = "BROKEN" if not hits else "AMBIGUOUS"
                results.append((cand, state, "%d match(es) in %s" % (len(hits), binary), None))
                continue

            va = pe.off_to_va(hits[0])
            if va is None:
                results.append((cand, "OFFSET_ERROR", "file offset not mapped", None))
                continue
            rva = va - pe.image_base
            row = dict(cand)
            row.pop("_matches", None)
            row.pop("_length", None)
            row["binary"] = binary
            row["baseline_rva"] = "0x%08x" % rva
            row["baseline_va"] = "0x%x" % va
            row["current_rva"] = "0x%08x" % rva
            row["current_va"] = "0x%x" % va
            row["delta_bytes"] = 0
            row["delta_str"] = "+0"
            row["last_verified_build"] = build
            row["status"] = "OK"
            note = "already in DB, will update" if (row.get("id"), binary) in known else "new"
            results.append((cand, "OK", note, row))
            ok_rows.append(row)
    return results, ok_rows


def apply(ok_rows, db_path):
    db = _load(db_path, [])
    index = {(r.get("id"), (r.get("binary") or "").lower()): i for i, r in enumerate(db)}
    added = updated = 0
    for row in ok_rows:
        key = (row.get("id"), (row.get("binary") or "").lower())
        if key in index:
            db[index[key]] = row
            updated += 1
        else:
            index[key] = len(db)
            db.append(row)
            added += 1
    _save(db_path, db)
    return added, updated, len(db)


def main():
    ap = argparse.ArgumentParser(description="Validate + merge harvested signature candidates")
    ap.add_argument("--candidates", default=DEFAULT_CANDIDATES)
    ap.add_argument("--db", default=DEFAULT_DB)
    ap.add_argument("--dir", help="archive folder with the DLLs (default: newest)")
    ap.add_argument("--apply", action="store_true", help="write the validated rows into the DB")
    args = ap.parse_args()

    candidates = _load(args.candidates, [])
    if not candidates:
        print("[i] no candidates in %s" % args.candidates)
        return 0

    archive = args.dir
    if not archive:
        try:
            from tools.scan_signatures import get_latest_archive_dir
            archive = get_latest_archive_dir()
        except Exception:
            archive = None
    if not archive or not os.path.isdir(archive):
        print("[!] no archive folder - run: python tools\\win\\cs2_env.py archive")
        return 1

    print("=" * 78)
    print("cs2-reverse :: candidate validation")
    print("  candidates : %d" % len(candidates))
    print("  archive    : %s" % archive)
    print("=" * 78)

    results, ok_rows = validate(candidates, archive, args.db)
    counters = {}
    for cand, state, note, _row in results:
        counters[state] = counters.get(state, 0) + 1
        print("[%-13s] %-46s %s" % (state, (cand.get("name") or "?")[:46], note))

    print("-" * 78)
    print("  ".join("%s=%d" % kv for kv in sorted(counters.items())))
    if not args.apply:
        print("dry run - re-run with --apply to merge %d validated row(s)" % len(ok_rows))
        return 0 if counters.get("OK") else 1

    added, updated, total = apply(ok_rows, args.db)
    print("[+] merged: %d new, %d updated, db now has %d signatures" % (added, updated, total))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
