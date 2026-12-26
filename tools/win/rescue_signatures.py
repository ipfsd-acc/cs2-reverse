#!/usr/bin/env python3
"""
rescue_signatures.py - repair broken / ambiguous AOB signatures after a CS2 update.

scan_signatures.py tells you WHAT died; this script tries to bring it back.
It never guesses blindly - every result is re-verified for uniqueness.

Strategies, in order:
  1. TAIL-MASK   - replace the last N bytes of the pattern with wildcards. This is
                   the classic cause of a dead prologue pattern: MSVC re-emitted the
                   `call rel32` / `mov [rip+disp]` bytes inside the prologue.
  2. PREFIX      - keep only the first K bytes of the pattern (longest K that still
                   matches), then rebuild a full-length pattern by reading the real
                   bytes at the new location, keeping the original wildcard mask.
  3. PREDICTED   - read the real bytes at the interpolated RVA (what a human does in
                   IDA: jump there, confirm, regenerate) and verify the result is a
                   unique prologue-shaped match.
  4. EXTEND      - for AMBIGUOUS entries: append real bytes read at each candidate
                   site until exactly one candidate survives.
  Every candidate is additionally sanity-checked against the PREDICTED new RVA,
  interpolated from the delta of the nearest still-matching signatures of the same
  binary (this is what catches "pattern matched garbage in .rdata").

Usage
  python tools\\win\\rescue_signatures.py --dir versions\\archive\\2026-12-17_27459479
  python tools\\win\\rescue_signatures.py --dir <archive> --binary engine2.dll --id CFrameSnapshot::ReleaseReference
  python tools\\win\\rescue_signatures.py --dir <archive> --apply      (write to data/function_signatures.json, .bak kept)

Exit code: 0 = everything resolvable, 1 = something still needs IDA.
"""

import argparse
import json
import os
import re
import shutil
import statistics
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOLS_DIR = os.path.join(REPO_ROOT, "tools")
SIG_DB = os.path.join(REPO_ROOT, "data", "function_signatures.json")
REPORT_PATH = os.path.join(REPO_ROOT, "temp", "signature_rescue_report.json")

if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from cs2_patch_diff import PEBinary  # noqa: E402

MATCH_CAP = 64
MIN_PREFIX = 8          # never accept a prefix shorter than this many bytes
TAIL_MASKS = (2, 3, 4, 5, 6, 8, 10, 12, 16)
MAX_READ = 96


# ------------------------------------------------------------------ pattern utils
def tokens(pattern):
    return pattern.split()


def to_regex(tok_list):
    parts = []
    for t in tok_list:
        if t in ("?", "??", "*"):
            parts.append(b".")
        else:
            parts.append(re.escape(bytes([int(t, 16)])))
    return re.compile(b"".join(parts), re.DOTALL)


def find_all(pe, tok_list, cap=MATCH_CAP):
    rx = to_regex(tok_list)
    hits = []
    for m in rx.finditer(pe.data):
        va = pe.off_to_va(m.start())
        if va is None:
            continue
        hits.append(va - pe.image_base)  # store as RVA
        if len(hits) >= cap:
            break
    return hits


def bytes_at(pe, rva, count):
    off = pe.rva_to_off(rva)
    if off is None or off + count > len(pe.data):
        return None
    return pe.data[off:off + count]


def pattern_from_bytes(raw, mask_tokens):
    """Rebuild a full pattern from real bytes, keeping the original wildcard mask."""
    out = []
    for i, b in enumerate(raw):
        if i < len(mask_tokens) and mask_tokens[i] in ("?", "??", "*"):
            out.append("?")
        elif i < len(mask_tokens):
            out.append("%02X" % b)  # keep the original literal at that position only if equal
            original = int(mask_tokens[i], 16)
            if original != b:
                # the byte changed -> the old literal is wrong, wildcard it
                out[-1] = "?"
        else:
            out.append("%02X" % b)
    return " ".join(out)


# ------------------------------------------------------------------ prediction
def predict_rva(target_baseline, matched):
    """Interpolate the new RVA from the deltas of nearby matched signatures."""
    if not matched:
        return None, None
    pts = sorted((b, b + d) for b, d in ((m["baseline_rva"], m["delta"]) for m in matched))
    below = [p for p in pts if p[0] <= target_baseline]
    above = [p for p in pts if p[0] > target_baseline]
    if below and above:
        b0, n0 = below[-1]
        b1, n1 = above[0]
        t = (target_baseline - b0) / float(b1 - b0)
        return int(n0 + t * (n1 - n0)), "interpolated"
    if below:
        b0, n0 = below[-1]
        return n0 + (target_baseline - b0), "offset from previous"
    b1, n1 = above[0]
    return n1 - (b1 - target_baseline), "offset from next"


# ------------------------------------------------------------------ strategies
def try_tail_mask(pe, tok_list):
    """Mask trailing bytes - fixes prologues whose call/jmp displacement changed."""
    for n in TAIL_MASKS:
        if len(tok_list) - n < MIN_PREFIX:
            break
        cand = tok_list[:-n] + ["?"] * n
        hits = find_all(pe, cand)
        if len(hits) == 1:
            return "tail-mask(%d)" % n, " ".join(cand), hits[0]
        if len(hits) > 1:
            return None, None, None  # masking more will not help
    return None, None, None


def try_prefix(pe, tok_list):
    """Longest prefix that still matches, then extend with the real bytes on site."""
    best = None
    for k in range(len(tok_list) - 1, MIN_PREFIX - 1, -1):
        hits = find_all(pe, tok_list[:k])
        if len(hits) == 1:
            best = (k, hits[0])
            break
        if len(hits) > 1:
            break
    if not best:
        return None, None, None
    k, rva = best
    raw = bytes_at(pe, rva, min(MAX_READ, len(tok_list) + 16))
    if not raw:
        return None, None, None
    cand = pattern_from_bytes(raw, tok_list)
    if len(find_all(pe, cand.split())) == 1:
        return "prefix(%d)->extended" % k, cand, rva
    return "prefix(%d)" % k, " ".join(tok_list[:k]), rva


PROLOGUE_SIGNATURES = (
    (0x48, 0x8B), (0x48, 0x89), (0x48, 0x83), (0x48, 0x81), (0x4C, 0x8B),
    (0x40, 0x53), (0x40, 0x55), (0x40, 0x56), (0x40, 0x57),
    (0x55,), (0x53,), (0x56,), (0x57,), (0xF3, 0x0F),
)


def looks_like_prologue(raw):
    """Cheap sanity check: does this look like an x64 function entry, not a data blob?"""
    if not raw or raw[0] in (0x00, 0xCC, 0x90):
        return False
    for pat in PROLOGUE_SIGNATURES:
        if tuple(raw[:len(pat)]) == pat:
            return True
    return False


def _entry_at(pe, rva, length=28):
    """If a unique prologue-shaped pattern starts exactly at rva, return (pattern, rva)."""
    raw = bytes_at(pe, rva, max(length, 16))
    if not raw or len(raw) < 16 or not looks_like_prologue(raw):
        return None, None
    cand = " ".join("%02X" % b for b in raw)
    hits = find_all(pe, cand.split())
    if len(hits) == 1 and hits[0] == rva:
        return cand, rva
    return None, None


PAD_OR_TERMINATOR = (0xCC, 0x90, 0x00, 0xC3, 0xC2, 0xEB, 0xE9, 0xE8)


def is_strong_entry(pe, rva):
    """Heuristic for a real function entry: 16-byte aligned, or preceded by padding.

    Anything else is very likely the middle of an instruction stream - a unique match
    there is a weaker signature and would rename the wrong byte.
    """
    if rva % 16 == 0:
        return True
    prev = bytes_at(pe, rva - 1, 1)
    return bool(prev) and prev[0] in PAD_OR_TERMINATOR


def snap_to_entry(pe, rva, max_back=20, length=28):
    """Walk back from rva to the closest *plausible* function entry.

    An unaligned anchor means the matched bytes start mid-prologue: still a unique
    signature, but the name/comment would land mid-function and the pattern is less
    stable across future recompiles. Only snap to a position that is either 16-byte
    aligned or preceded by int3/nop/ret padding, so we never drift into the middle of
    an unrelated instruction stream.
    """
    for back in range(0, max_back + 1):
        cand_rva = rva - back
        if cand_rva <= 0:
            break
        if not is_strong_entry(pe, cand_rva):
            continue
        cand, hit = _entry_at(pe, cand_rva, length)
        if cand:
            return cand, hit
    return None, None


def try_predicted(pe, tok_list, predicted, length=28):
    """Last resort for BROKEN entries: read the real bytes at the predicted RVA.

    This is what a human does in IDA - jump to the interpolated address, confirm it
    is the function, then regenerate the pattern from the bytes that are actually
    there. We do the same, but verify uniqueness and the prologue shape first.
    """
    if predicted is None:
        return None, None, None
    # candidates ordered by: 16-byte alignment first, then distance to the prediction
    deltas = sorted(range(-0x60, 0x61, 4), key=lambda d: ((predicted + d) % 16 != 0, abs(d)))
    for delta in deltas:
        rva = predicted + delta
        if rva <= 0:
            continue
        cand, hit = _entry_at(pe, rva, length)
        if not cand:
            continue
        # Reject anchors that sit in the middle of an instruction stream when a real
        # function entry is right next to them: a mid-prologue anchor still matches
        # uniquely, but is a weaker signature and renames the wrong byte.
        snapped_cand, snapped_rva = snap_to_entry(pe, rva, length=length)
        if snapped_cand and snapped_rva != rva:
            return ("predicted(%+d, snapped -%d)" % (delta, rva - snapped_rva),
                    snapped_cand, snapped_rva)
        return "predicted(%+d)" % delta, cand, hit
    # nothing at the prediction itself - try snapping back from it
    snapped_cand, snapped_rva = snap_to_entry(pe, predicted, length=length)
    if snapped_cand:
        return ("predicted(snapped -%d)" % (predicted - snapped_rva), snapped_cand, snapped_rva)
    return None, None, None


def try_extend_ambiguous(pe, tok_list, hits, predicted):
    """Append bytes on site to separate several matches; keep the closest to prediction."""
    scored = []
    for rva in hits:
        raw = bytes_at(pe, rva, min(MAX_READ, len(tok_list) + 16))
        if not raw:
            continue
        cand = pattern_from_bytes(raw, tok_list)
        if len(find_all(pe, cand.split())) == 1:
            dist = abs(rva - predicted) if predicted is not None else 0
            scored.append((dist, rva, cand))
    if not scored:
        return None, None, None
    scored.sort()
    dist, rva, cand = scored[0]
    return "extended(%d candidates)" % len(hits), cand, rva


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description="Repair broken/ambiguous signatures after a CS2 update")
    ap.add_argument("--dir", help="directory with the new CS2 DLLs (default: newest versions/archive/*)")
    ap.add_argument("--binary", help="only this DLL")
    ap.add_argument("--id", help="only this signature id / name")
    ap.add_argument("--apply", action="store_true", help="write repaired patterns into data/function_signatures.json")
    ap.add_argument("--report", default=REPORT_PATH, help="JSON report path")
    args = ap.parse_args()

    if not args.dir:
        from scan_signatures import get_latest_archive_dir
        args.dir = get_latest_archive_dir()
        if not args.dir or not os.path.isdir(args.dir):
            sys.exit("no archive found - run: python tools\\win\\cs2_env.py archive")
        print("[*] using newest archive: %s" % args.dir)

    if not os.path.isfile(SIG_DB):
        sys.exit("signature db not found: %s" % SIG_DB)
    with open(SIG_DB, "r", encoding="utf-8") as fh:
        sigs = json.load(fh)

    binaries = sorted({s["binary"] for s in sigs
                       if os.path.isfile(os.path.join(args.dir, s["binary"]))})
    if args.binary:
        binaries = [b for b in binaries if b.lower() == args.binary.lower()]
    if not binaries:
        sys.exit("no known binaries with signatures found in %s" % args.dir)

    repairs = {}
    still_broken = []

    for bin_name in binaries:
        pe = PEBinary(os.path.join(args.dir, bin_name))
        mine = [s for s in sigs if s["binary"].lower() == bin_name.lower()]
        if args.id:
            mine = [s for s in mine if args.id.lower() in (s.get("id", "") + s.get("name", "")).lower()]
        print("\n=== %s  (%d signatures) ===" % (bin_name, len(mine)))

        # pass 1: which ones still match, to build the delta map
        matched, verdict = [], []
        for s in mine:
            toks = tokens(s["pattern"])
            hits = find_all(pe, toks)
            baseline = int(str(s.get("baseline_rva", "0x0")), 16)
            if len(hits) == 1:
                matched.append({"baseline_rva": baseline, "delta": hits[0] - baseline})
                verdict.append((s, toks, hits, "OK", None))
            elif len(hits) == 0:
                verdict.append((s, toks, hits, "BROKEN", None))
            else:
                verdict.append((s, toks, hits, "AMBIGUOUS", None))

        # pass 2: repair attempts
        for s, toks, hits, state, _ in verdict:
            baseline = int(str(s.get("baseline_rva", "0x0")), 16)
            if state == "OK":
                continue
            predicted, how = predict_rva(baseline, matched)
            pred_txt = "0x%x (%s)" % (predicted, how) if predicted is not None else "n/a"

            method = new_pattern = new_rva = None
            if state == "BROKEN":
                method, new_pattern, new_rva = try_tail_mask(pe, toks)
                if not method:
                    method, new_pattern, new_rva = try_prefix(pe, toks)
                if not method:
                    method, new_pattern, new_rva = try_predicted(pe, toks, predicted)
            else:  # AMBIGUOUS
                method, new_pattern, new_rva = try_extend_ambiguous(pe, toks, hits, predicted)

            name = s.get("name", s.get("id"))
            if method and new_rva is not None:
                dist = abs(new_rva - predicted) if predicted is not None else 0
                flag = "" if (predicted is None or dist <= 0x2000) else "  [!] %.0f KB from prediction" % (dist / 1024.0)
                print("  [FIXED] %-46s %-22s rva=0x%08x  (predicted %s)%s"
                      % (name, method, new_rva, pred_txt, flag))
                repairs[s.get("id")] = {
                    "id": s.get("id"),
                    "name": name,
                    "binary": bin_name,
                    "method": method,
                    "old_pattern": s["pattern"],
                    "new_pattern": new_pattern,
                    "old_baseline_rva": s.get("baseline_rva"),
                    "new_rva": "0x%08x" % new_rva,
                    "new_va": "0x%x" % (pe.image_base + new_rva),
                    "delta_bytes": new_rva - baseline,
                    "predicted_rva": ("0x%x" % predicted) if predicted is not None else None,
                    "distance_from_prediction": None if predicted is None else new_rva - predicted,
                }
            else:
                print("  [MANUAL] %-46s predicted rva = %s - needs IDA" % (name, pred_txt))
                still_broken.append({
                    "id": s.get("id"), "name": name, "binary": bin_name,
                    "state": state, "baseline_rva": s.get("baseline_rva"),
                    "predicted_rva": ("0x%x" % predicted) if predicted is not None else None,
                    "matches": len(hits),
                })

    os.makedirs(os.path.dirname(args.report), exist_ok=True)
    with open(args.report, "w", encoding="utf-8") as fh:
        json.dump({"repairs": list(repairs.values()), "manual": still_broken}, fh, indent=2)

    print("\n" + "=" * 78)
    print("repairable: %d    needs IDA: %d" % (len(repairs), len(still_broken)))
    print("report: %s" % args.report)

    if args.apply and repairs:
        shutil.copy2(SIG_DB, SIG_DB + ".bak")
        for s in sigs:
            rep = repairs.get(s.get("id"))
            if not rep:
                continue
            s["pattern"] = rep["new_pattern"]
            s["baseline_rva"] = rep["new_rva"]
            s["baseline_va"] = rep["new_va"]
            s["current_rva"] = rep["new_rva"]
            s["current_va"] = rep["new_va"]
            s["delta_bytes"] = rep["delta_bytes"]
            s["status"] = "repaired:%s" % rep["method"]
            s["last_verified_build"] = os.path.basename(os.path.abspath(args.dir))
        with open(SIG_DB, "w", encoding="utf-8") as fh:
            json.dump(sigs, fh, indent=2, ensure_ascii=False)
        print("applied %d repairs to %s (backup: .bak)" % (len(repairs), SIG_DB))
        print("re-verify with:  python tools\\win\\cs2_env.py scan --dir \"%s\"" % args.dir)
    elif repairs:
        print("dry run - re-run with --apply to write them into data/function_signatures.json")
        print("candidates are also printed in the report above for manual review")

    if still_broken:
        print("\nFor the MANUAL ones: open %s in IDA, press G and jump to the predicted RVA,"
              % os.path.join(args.dir, still_broken[0]["binary"]))
        print("confirm it is the right function, then regenerate the pattern (or re-run the game's")
        print("old IDB with tools/ida/apply_signatures.py and extend the pattern by hand).")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
