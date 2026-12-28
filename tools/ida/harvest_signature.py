#!/usr/bin/env python3
"""
cs2-reverse :: harvest_signature.py  (IDA Pro 7.x - 9.x)
=========================================================
Authoring side of the signature pipeline: turn the function under the cursor into a
ready-to-commit entry for data/function_signatures.json. apply_signatures.py consumes
patterns, this script produces them from live bytes.

What it does
------------
  1. takes the function (or address) at the cursor
  2. slices bytes from the function start and turns the volatile operands into `??`:
        E8/E9 rel32          -> call/jmp targets change every build
        0F 8x rel32          -> conditional branches
        modrm (b & 0xC7)==05 -> RIP-relative disp32 (string / global refs)
        4-byte value that lands inside a segment -> absolute VA (vtables, jumptables)
  3. grows the slice (24 -> 96 bytes) until the pattern matches EXACTLY ONCE in the
     image (the project invariant), or reports the best effort
  4. writes a DB entry: id / name / binary / category / baseline_rva / pattern / ...
  5. appends it to data/signature_candidates.json (default) or, with --db, straight
     into data/function_signatures.json (duplicates by id are replaced, not doubled)

Usage
-----
    File > Script file... -> tools/ida/harvest_signature.py      (function under cursor)

    MODE = "cursor"   one function at the cursor
    MODE = "bulk"     every named function in the image (skips sub_/nullsub_/thunk_)

"""

import importlib
import json
import os
import re
import sys
import time

import ida_bytes
import ida_kernwin
import ida_nalt
import idautils

try:
    import ida_ida
    BADADDR = getattr(ida_ida, "BADADDR", 0xFFFFFFFFFFFFFFFF)
except ImportError:
    import ida_idaapi
    BADADDR = ida_idaapi.BADADDR

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apply_signatures as scanner  # reuses _resolve/_seg_bounds/find_all/compile_pattern

# ----------------------------------------------------------------------------- CONFIG
MODE = "cursor"            # "cursor" | "bulk"
WRITE_TO_DB = False        # False -> data/signature_candidates.json (review first)
BUILD_TAG = ""             # e.g. "2026-12-17_27459479"; empty -> auto from versions/archive
CATEGORY = "Harvested"     # category shown in the IDA comment / portal
PATTERN_LENGTHS = (24, 32, 40, 48, 64, 80, 96)  # grow until unique
MIN_LENGTH = 24            # never pattern shorter than this
SKIP_PREFIXES = ("sub_", "nullsub_", "j_", "thunk_", "unknown_", "loc_", "def_")
BULK_LIMIT = 0             # 0 = no limit (useful for a smoke test)
ASK_FOR_NAME = True        # cursor mode: prompt for a name when IDA only has sub_*
# ---------------------------------------------------------------------------- /CONFIG

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DB_PATH = os.path.join(REPO, "data", "function_signatures.json")
CAND_PATH = os.path.join(REPO, "data", "signature_candidates.json")


# --------------------------------------------------------------------------- helpers
def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def save_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1)
        fh.write("\n")


def guess_build():
    """Newest folder name under versions/archive, used as last_verified_build."""
    if BUILD_TAG:
        return BUILD_TAG
    arch = os.path.join(REPO, "versions", "archive")
    try:
        names = [n for n in os.listdir(arch) if os.path.isdir(os.path.join(arch, n))]
    except OSError:
        return ""
    return sorted(names)[-1] if names else ""


def segments():
    """[(start, end)] for every loaded segment (API differs between 7.x and 9.x)."""
    out = []
    for seg_ea in idautils.Segments():
        bounds = scanner._seg_bounds(seg_ea)
        if bounds and bounds[1] > bounds[0]:
            out.append(bounds)
    return out


_SEGS = None


def _in_any_segment(value):
    global _SEGS
    if _SEGS is None:
        _SEGS = segments()
    for start, end in _SEGS:
        if start <= value < end:
            return True
    return False


def _looks_like_va(chunk, i, imagebase):
    """4 bytes at chunk[i:] form an absolute VA (or imagebase-relative pointer)?"""
    if i + 4 > len(chunk):
        return False
    val = int.from_bytes(chunk[i:i + 4], "little")
    if val < 0x10000:
        return False
    return _in_any_segment(val) or _in_any_segment(imagebase + val)


def build_pattern(chunk, imagebase, length):
    """IDA-style byte pattern with the volatile operands wildcarded."""
    tokens = []
    i = 0
    while i < length and i < len(chunk):
        b = chunk[i]
        if b in (0xE8, 0xE9):                      # call/jmp rel32
            tokens.append("%02X" % b)
            tokens.extend(["??"] * 4)
            i += 5
            continue
        if b == 0x0F and i + 1 < len(chunk) and 0x80 <= chunk[i + 1] <= 0x8F:
            tokens.append("0F")                    # jcc rel32
            tokens.append("%02X" % chunk[i + 1])
            tokens.extend(["??"] * 4)
            i += 6
            continue
        if (b & 0xC7) == 0x05 and i + 5 <= len(chunk):
            tokens.append("%02X" % b)              # modrm RIP-relative disp32
            tokens.extend(["??"] * 4)
            i += 5
            continue
        if _looks_like_va(chunk, i, imagebase):
            tokens.extend(["??"] * 4)              # embedded VA (vtable / jumptable)
            i += 4
            continue
        tokens.append("%02X" % b)
        i += 1
    return " ".join(tokens)


def harvest(func_start, imagebase):
    """Best unique pattern for the function at func_start -> (pattern, matches, length)."""
    chunk = ida_bytes.get_bytes(func_start, max(PATTERN_LENGTHS))
    if not chunk:
        return None, 0, 0
    best = (None, 1 << 30, 0)
    for length in PATTERN_LENGTHS:
        if length > len(chunk):
            break
        pattern = build_pattern(chunk, imagebase, length)
        if len(pattern.split()) < MIN_LENGTH:
            continue
        hits = scanner.find_all(pattern, limit=64)
        if len(hits) == 1:
            return pattern, 1, length
        if len(hits) < best[1] and hits:
            best = (pattern, len(hits), length)
    return best[0], best[1], best[2]


def slug(name):
    return re.sub(r"[^A-Za-z0-9_]+", "_", name).strip("_")


def func_name(ea):
    """Function name for an EA. ida_name.get_func_name is gone in IDA 9.x."""
    for mod_name, attr in (("ida_funcs", "get_func_name"),
                           ("ida_name", "get_func_name"),
                           ("ida_name", "get_name")):
        mod = sys.modules.get(mod_name)
        if mod is None:
            try:
                mod = importlib.import_module(mod_name)
            except Exception:
                continue
            sys.modules[mod_name] = mod
        fn = getattr(mod, attr, None)
        if not callable(fn):
            continue
        try:
            name = fn(ea)
        except Exception:
            continue
        if name:
            return name
    return ""


def is_junk_name(name):
    return (not name) or name.lower().startswith(SKIP_PREFIXES)


def ask_name(default=""):
    """Ask the analyst for a name when the IDB has only sub_/nullsub_ names."""
    ask = getattr(ida_kernwin, "ask_str", None)
    if ask is None:
        return default
    try:
        answer = ask(default, 0, "Signature name (e.g. CMyClass::MyMethod)")
    except Exception:
        return default
    return (answer or "").strip() or default


def make_entry(func_start, imagebase, binary, build, name=None):
    if not name:
        name = func_name(func_start)
    if not name:
        return None, "no function name"
    pattern, matches, length = harvest(func_start, imagebase)
    if not pattern:
        return None, "not enough bytes"
    rva = func_start - imagebase
    entry = {
        "id": slug(name),
        "name": name,
        "binary": binary,
        "category": CATEGORY,
        "baseline_rva": "0x%08x" % rva,
        "baseline_va": "0x%x" % func_start,
        "pattern": pattern,
        "pattern_type": "harvested",
        "description": "Harvested in IDA from %s, %d literals + wildcards." % (binary, length),
        "explanation": "Wildcards cover call/jmp rel32, jcc, RIP-relative disp32 and embedded VAs.",
        "code_snippet": "",
        "reconstructed_file": "",
        "current_rva": "0x%08x" % rva,
        "current_va": "0x%x" % func_start,
        "delta_bytes": 0,
        "delta_str": "+0",
        "last_verified_build": build,
        "status": "OK" if matches == 1 else "AMBIGUOUS",
        "_matches": matches,
        "_length": length,
    }
    return entry, ("" if matches == 1 else "%d matches (extend by hand)" % matches)


def cross_check(entry):
    """Compare a fresh harvest with the curated DB row (self-test of the harvester)."""
    db = load_json(DB_PATH, [])
    rows = [r for r in db
            if r.get("name") == entry["name"]
            and (r.get("binary", "").lower() == entry["binary"])]
    if not rows:
        return "not in DB yet -> this would be a NEW signature"
    old_pattern = rows[0].get("pattern", "")
    old = old_pattern.split()
    new = entry["pattern"].split()
    literals = sum(1 for t in old if t != "??")
    same = sum(1 for a, b in zip(old, new) if a == b and a != "??")
    overlap = (100.0 * same / literals) if literals else 0.0
    try:
        hits = len(scanner.find_all(old_pattern, limit=8))
    except Exception:
        hits = -1
    verdict = "MATCH" if hits == 1 else "PROBLEM"
    return ("in DB already: %d literals, %d match(es) now, literal overlap %.0f%%  [%s]"
            % (literals, hits, overlap, verdict))


def current_binary():
    return (ida_nalt.get_root_filename() or "").lower()


# ----------------------------------------------------------------------------- modes
def run_cursor():
    ea = ida_kernwin.get_screen_ea()
    start = scanner._func_start(ea)
    if start is None:
        print("[!] the cursor is not inside a function (EA 0x%X)" % ea)
        return 1
    imagebase = ida_nalt.get_imagebase()
    binary, build = current_binary(), guess_build()
    ida_name_str = func_name(start)
    name = ida_name_str
    if ASK_FOR_NAME and is_junk_name(ida_name_str):
        name = ask_name("")
        if is_junk_name(name):
            print("[i] no usable name (IDA has '%s'); keeping it as-is - rename the function first"
                  % ida_name_str)
            name = ida_name_str
    entry, note = make_entry(start, imagebase, binary, build, name)
    if entry is None:
        print("[!] could not harvest 0x%X: %s" % (start, note))
        return 1

    print("=" * 78)
    print("cs2-reverse :: signature harvester")
    print("  binary : %s   build: %s" % (binary, build or "?"))
    print("  func   : 0x%X  %s" % (start, entry["name"]))
    print("  pattern: %s" % entry["pattern"])
    print("  literal bytes: %d of %d   matches: %d"
          % (sum(1 for t in entry["pattern"].split() if t != "??"),
             entry["_length"], entry["_matches"]))
    if note:
        print("  [!] %s" % note)
    print("  db         : %s" % cross_check(entry))
    print("=" * 78)

    path = DB_PATH if WRITE_TO_DB else CAND_PATH
    rows = load_json(path, [])
    rows = [r for r in rows if r.get("id") != entry["id"] or r.get("binary") != entry["binary"]]
    rows.append(entry)
    save_json(path, rows)
    print("[+] %s -> %s (%d entries)" % (
        "appended to the DB" if WRITE_TO_DB else "candidate written", path, len(rows)))
    return 0


def run_bulk():
    imagebase = ida_nalt.get_imagebase()
    binary, build = current_binary(), guess_build()
    rows, skipped, ambiguous = [], 0, 0
    for ea in idautils.Functions():
        name = func_name(ea)
        if not name or name.lower().startswith(SKIP_PREFIXES):
            skipped += 1
            continue
        entry, note = make_entry(ea, imagebase, binary, build)
        if entry is None:
            skipped += 1
            continue
        if entry["_matches"] != 1:
            ambiguous += 1
        rows.append(entry)
        if BULK_LIMIT and len(rows) >= BULK_LIMIT:
            break

    path = DB_PATH if WRITE_TO_DB else CAND_PATH
    existing = load_json(path, [])
    key = {(r.get("id"), r.get("binary")) for r in rows}
    merged = [r for r in existing if (r.get("id"), r.get("binary")) not in key] + rows
    save_json(path, merged)

    print("=" * 78)
    print("cs2-reverse :: bulk harvest of %s (build %s)" % (binary, build or "?"))
    print("  harvested : %d  (unique %d / ambiguous %d)" % (
        len(rows), len(rows) - ambiguous, ambiguous))
    print("  skipped   : %d (unnamed / runtime helpers / not enough bytes)" % skipped)
    print("  output    : %s (%d entries)" % (path, len(merged)))
    print("=" * 78)
    return 0


def main():
    t0 = time.time()
    rc = run_bulk() if MODE == "bulk" else run_cursor()
    print("done in %.2fs" % (time.time() - t0))
    return rc


if __name__ == "__main__":
    main()
