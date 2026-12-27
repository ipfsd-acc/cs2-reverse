"""Merge an external signature database into data/function_signatures.json.

Entries are validated, de-duplicated by id and by (binary, pattern) so that a
pattern can never resolve to two symbols, and merged without overwriting ids
that already exist. Nothing is fetched from the network: pass a local file.

With --verify-dir the merged result is scanned against a directory of binaries
and only entries matching exactly once survive; survivors are then stamped with
the RVAs of that build. The database is written only after verification, so a
failed run never leaves unverified patterns behind.
"""
import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DB_PATH = REPO_ROOT / "data" / "function_signatures.json"
PATTERN_RE = re.compile(r"^[0-9A-F?]{2}(?: [0-9A-F?]{2})*$", re.I)
REQUIRED = ("id", "name", "binary", "baseline_rva", "pattern")
CARRY = ("id", "name", "binary", "category", "baseline_rva", "baseline_va",
         "pattern", "pattern_type", "description", "explanation", "code_snippet",
         "reconstructed_file", "last_verified_build")
VALID_STATUS = ("UNCHANGED", "SHIFTED")


def load_entries(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = data.get("signatures", [])
    if not isinstance(data, list):
        raise SystemExit("[FATAL] %s: expected a list of signature entries" % path)
    return data


def entry_problem(entry, min_bytes):
    for key in REQUIRED:
        if not isinstance(entry.get(key), str) or not entry[key].strip():
            return "missing %s" % key
    pattern = entry["pattern"].strip()
    if not PATTERN_RE.match(pattern):
        return "malformed pattern"
    if len(pattern.split()) < min_bytes:
        return "pattern shorter than %d bytes" % min_bytes
    return ""


def trimmed(entry):
    out = {}
    for key in CARRY:
        value = entry.get(key)
        if value not in (None, ""):
            out[key] = value
    return out


def dump(entries, path):
    path.write_text(json.dumps(entries, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")


def verify(merged, source_dir):
    """Scan merged entries against source_dir; keep those matching exactly once."""
    sys.path.insert(0, str(REPO_ROOT / "tools"))
    from scan_signatures import scan_directory

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False,
                                     dir=str(REPO_ROOT / "data"),
                                     encoding="utf-8") as handle:
        json.dump(merged, handle, ensure_ascii=False)
        probe_path = handle.name
    try:
        print("")
        print("verifying %d entries against %s" % (len(merged), source_dir))
        report = scan_directory(source_dir, probe_path)
    finally:
        Path(probe_path).unlink(missing_ok=True)

    keep, dropped = set(), {}
    for row in report["signatures"]:
        status = row.get("status", "UNKNOWN")
        if status in VALID_STATUS:
            keep.add(row["id"])
        else:
            dropped[status] = dropped.get(status, 0) + 1
    print("  kept: %d" % len(keep))
    for status in sorted(dropped):
        print("  dropped %-13s %d" % (status, dropped[status]))
    survivors = [entry for entry in merged if entry["id"] in keep]
    return survivors, report


def stamp(survivors, db_path, source_dir, report):
    """Write the RVAs of the scanned build into the surviving entries."""
    sys.path.insert(0, str(REPO_ROOT / "tools"))
    from scan_signatures import update_signatures_db

    dump(survivors, db_path)
    updated, _ = update_signatures_db(source_dir, str(db_path), report)
    return updated


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--source", required=True, help="external JSON database")
    ap.add_argument("--apply", action="store_true", help="write the merged database")
    ap.add_argument("--binary", action="append", default=[],
                    help="only import this binary (repeatable)")
    ap.add_argument("--min-bytes", type=int, default=5,
                    help="reject patterns shorter than this many bytes (default 5)")
    ap.add_argument("--db", default=str(DB_PATH),
                    help="database to merge into (default: data/function_signatures.json)")
    ap.add_argument("--verify-dir", default="",
                    help="after merging, keep only entries matching exactly once "
                         "in this directory of binaries")
    ap.add_argument("--strip-prose", action="store_true",
                    help="drop explanation/code_snippet to keep the file small")
    args = ap.parse_args()

    db_path = Path(args.db)
    current = load_entries(db_path)
    by_id = {entry["id"]: entry for entry in current}
    seen_patterns = {(entry["binary"].lower(), entry["pattern"].lower())
                     for entry in current}

    incoming = load_entries(args.source)
    wanted = {name.lower() for name in args.binary}

    stats = {}
    added = []
    for entry in incoming:
        binary = (entry.get("binary") or "?").lower()
        if wanted and binary not in wanted:
            continue
        row = stats.setdefault(binary, {"add": 0, "dup_id": 0, "dup_pattern": 0,
                                        "invalid": 0})
        problem = entry_problem(entry, args.min_bytes)
        if problem:
            row["invalid"] += 1
            continue
        if entry["id"] in by_id:
            row["dup_id"] += 1
            continue
        key = (binary, entry["pattern"].lower())
        if key in seen_patterns:
            row["dup_pattern"] += 1
            continue
        seen_patterns.add(key)
        record = trimmed(entry)
        if args.strip_prose:
            record.pop("explanation", None)
            record.pop("code_snippet", None)
        by_id[record["id"]] = record
        added.append(record)
        row["add"] += 1

    print("%-32s %6s %6s %8s %11s %8s"
          % ("binary", "have", "add", "dup id", "dup pattern", "invalid"))
    print("-" * 76)
    total_have = total_add = 0
    for binary in sorted(stats):
        have = sum(1 for entry in current if entry["binary"].lower() == binary)
        row = stats[binary]
        total_have += have
        total_add += row["add"]
        print("%-32s %6d %6d %8d %11d %8d"
              % (binary, have, row["add"], row["dup_id"], row["dup_pattern"],
                 row["invalid"]))
    print("-" * 76)
    print("%-32s %6d %6d" % ("total", total_have, total_add))

    merged = sorted(current + added, key=lambda e: (e["binary"].lower(), e["id"]))

    if not args.apply:
        print("")
        print("dry run: nothing written, pass --apply to merge")
        return 0

    report = None
    if args.verify_dir:
        merged, report = verify(merged, args.verify_dir)
        if not merged:
            print("")
            print("[FATAL] every entry failed verification, database left untouched")
            return 1

    if not added and not args.verify_dir:
        print("")
        print("nothing to merge")
        return 0

    if report is not None:
        stamped = stamp(merged, db_path, args.verify_dir, report)
        print("")
        print("database: %d -> %d entries (%s)"
              % (len(current), len(merged), db_path))
        print("stamped with build RVAs: %d" % stamped)
    else:
        dump(merged, db_path)
        print("")
        print("database: %d -> %d entries (%s)"
              % (len(current), len(merged), db_path))
    print("next: python tools/win/cs2_env.py scan")
    return 0


if __name__ == "__main__":
    sys.exit(main())
