#!/usr/bin/env python3
"""
cs2-reverse :: apply_signatures.py  (IDA Pro 7.x - 9.x)
=======================================================
Apply data/function_signatures.json to the binary that is currently open in IDA:
rename the function, add a repeatable comment (name / category / baseline RVA /
description) and optionally colour it. Writes a JSON report to temp/.

Usage
-----
  1. File > Open: a binary from versions\\archive\\<build>\\  (let auto-analysis finish)
  2. File > Script file...  ->  tools/ida/apply_signatures.py
  3. Report: <repo>\\temp\\ida_signatures_<binary>_<stamp>.json
  4. Ctrl+S to persist renames/comments

API compatibility
-----------------
IDA 9.0 renamed / moved a lot of the flat `ida_*` API surface, and 9.4 removed the
old names outright. Everything that churned is resolved at runtime here:

    wanted                     IDA 9.x                          IDA <= 8.x
    -------------------------  -------------------------------  ---------------------
    segment bounds             ida_segment.get_segment_info()   ida_segment.getseg()
    function containing an EA  ida_funcs.get_func_start()       ida_funcs.get_func()
    function comment           ida_funcs.set_func_cmt_ea()      ida_funcs.set_func_cmt()
    item colour                ida_nalt.set_color()             ida_bytes.set_color()
    min/max EA                 (not needed at all)              ida_idaapi.inf_get_min_ea

Pattern search is done in plain Python over the bytes of every segment, so it never
touches ida_search.find_binary() (deprecated, semantics changed across releases) and
never needs inf_get_min_ea / inf_get_max_ea. Works the same on 7.x, 8.x, 9.0-9.4.
"""

import importlib
import json
import os
import re
import sys
import time
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)

import ida_bytes
import ida_kernwin
import ida_name
import ida_nalt
import ida_segment
import idautils

try:  # IDA 9.x
    import ida_ida
    BADADDR = getattr(ida_ida, "BADADDR", 0xFFFFFFFFFFFFFFFF)
except ImportError:  # IDA <= 8.x
    import ida_idaapi
    BADADDR = ida_idaapi.BADADDR

# ----------------------------------------------------------------------------- CONFIG
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DB_PATH = os.path.join(REPO, "data", "function_signatures.json")
REPORT_DIR = os.path.join(REPO, "temp")

RENAME_FUNCS = True        # set_name() on the match
ADD_COMMENTS = True        # repeatable comment: name + category + baseline + description
SET_COLOR = True           # highlight the matched address (skipped silently if unsupported)
SNAP_TO_FUNC_START = True  # if the match is inside a function, name the function, not the byte
ABORT_ON_AMBIGUOUS = False # skip (>1 match) signatures instead of taking the baseline-closest one
MAX_MATCHES = 16           # hard cap while enumerating hits
COLOR = 0x00FFE8C8         # IDA colours are 0xBBGGRR
NAME_PREFIX = ""           # e.g. "cs2_" if you want a namespace in the name list
# ---------------------------------------------------------------------------- /CONFIG

_BLOBS = None       # [(segment_start_ea, bytes)] read once per database
_COLOR_OK = None    # None = untested, True/False after the first attempt


# ------------------------------------------------------------------ api resolution
def _resolve(*candidates):
    """First callable among ("module", "attr") pairs; None if the API is gone."""
    for mod_name, attr in candidates:
        mod = sys.modules.get(mod_name)
        if mod is None:
            try:
                mod = importlib.import_module(mod_name)
            except Exception:
                continue
            sys.modules[mod_name] = mod
        fn = getattr(mod, attr, None)
        if callable(fn):
            return fn
    return None


def _const(names, default):
    """Numeric constant looked up across modules (SN_* / CIC_* flags)."""
    for mod_name, attr in names:
        mod = sys.modules.get(mod_name)
        if mod is None:
            try:
                mod = importlib.import_module(mod_name)
            except Exception:
                continue
        val = getattr(mod, attr, None)
        if isinstance(val, int):
            return val
    return default


def _bounds_of(seg, fallback_start=None):
    """(start_ea, end_ea) from a segment_t-like object, or None."""
    if seg is None:
        return None
    try:
        start = int(getattr(seg, "start_ea", 0) or 0)
        if start == 0 and fallback_start:
            start = int(fallback_start)
        end = int(getattr(seg, "end_ea", 0) or 0)
        if end > start:
            return start, end
        size = getattr(seg, "size", None)
        if callable(size) and int(size()) > 0:
            return start, start + int(size())
    except Exception:
        pass
    return None


def _seg_bounds(seg_ea):
    """(start_ea, end_ea) of the segment containing seg_ea, or None."""
    get_segment_info = _resolve(("ida_segment", "get_segment_info"))
    if get_segment_info is not None:
        try:
            info = ida_segment.segment_t()
            get_segment_info(seg_ea, info)
            bounds = _bounds_of(info)
            if bounds:
                return bounds
        except Exception:
            pass
    getseg = _resolve(("ida_segment", "getseg"))
    if getseg is not None:
        try:
            bounds = _bounds_of(getseg(seg_ea), seg_ea)
            if bounds:
                return bounds
        except Exception:
            pass
    return None


def _func_start(ea):
    """Start EA of the function containing ea, or None."""
    get_func_start = _resolve(("ida_funcs", "get_func_start"))
    if get_func_start is not None:
        try:
            start = get_func_start(ea)
            if start not in (None, 0, BADADDR):
                return int(start)
        except Exception:
            pass
    get_func = _resolve(("ida_funcs", "get_func"))
    if get_func is not None:
        try:
            fn = get_func(ea)
            if fn is not None:
                return int(fn.start_ea)
        except Exception:
            pass
    return None


def _set_func_comment(ea, comment):
    """Repeatable function comment; falls back to an item comment."""
    set_func_cmt_ea = _resolve(("ida_funcs", "set_func_cmt_ea"))
    if set_func_cmt_ea is not None:
        try:
            if set_func_cmt_ea(ea, comment, True):
                return True
        except Exception:
            pass
    set_func_cmt = _resolve(("ida_funcs", "set_func_cmt"))
    start = _func_start(ea)
    if set_func_cmt is not None and start is not None:
        try:
            if set_func_cmt(start, comment, True):
                return True
        except Exception:
            pass
    set_cmt = _resolve(("ida_bytes", "set_cmt"), ("ida_nalt", "set_cmt"))
    if set_cmt is not None:
        try:
            return bool(set_cmt(ea, comment, True))
        except Exception:
            pass
    return False


def _set_color(ea, color):
    """Colour one item/function; never fatal (it moved to ida_nalt in 9.x)."""
    global _COLOR_OK
    if _COLOR_OK is False:
        return False
    what = _const(
        (("ida_bytes", "CIC_FUNC"), ("ida_nalt", "CIC_FUNC"), ("ida_ida", "CIC_FUNC")),
        2,  # CIC_FUNC in the SDK enum (CIC_ITEM=1, CIC_FUNC=2, CIC_SEGM=3)
    )
    set_color = _resolve(
        ("ida_nalt", "set_color"),
        ("ida_bytes", "set_color"),
        ("ida_ida", "set_color"),
        ("idaapi", "set_color"),
    )
    if set_color is not None:
        try:
            set_color(ea, what, color)
            _COLOR_OK = True
            return True
        except Exception:
            pass
    if _COLOR_OK is None:
        print("[i] colouring unavailable in this IDA build; skipped.")
    _COLOR_OK = False
    return False


# --------------------------------------------------------------------- scanning
def _segment_blobs():
    """Every loaded segment as one bytes object, read once and cached."""
    global _BLOBS
    if _BLOBS is not None:
        return _BLOBS
    _BLOBS = []
    for seg_ea in idautils.Segments():
        bounds = _seg_bounds(seg_ea)
        if bounds is None:
            continue
        start, end = bounds
        if end <= start:
            continue
        data = _read_segment(start, end - start)
        if data:
            _BLOBS.append((start, data))
    return _BLOBS


def _read_segment(seg_ea, size, chunk=0x400000):
    """Read a whole segment in chunks so huge .text/.rdata never fails in one go."""
    parts = []
    off = 0
    while off < size:
        n = min(chunk, size - off)
        try:
            part = ida_bytes.get_bytes(seg_ea + off, n)
        except Exception:
            part = None
        if part is None:
            part = b"\x00" * n  # keep offsets aligned even if a page is unreadable
        parts.append(part)
        off += n
    return b"".join(parts)


def _token_fragment(tok):
    """One IDA binary-pattern token -> regex fragment (bytes)."""
    tok = tok.upper()
    if set(tok) <= {"?", "*"}:
        return b"."
    if len(tok) == 1:
        tok = tok + "?"
    if len(tok) != 2:
        return None
    hi, lo = tok[0], tok[1]
    if hi != "?" and lo != "?":
        return re.escape(bytes([int(tok, 16)]))
    if lo == "?" and hi != "?":  # "4?" -> 0x40..0x4F
        base = int(hi, 16) * 16
        return b"[" + re.escape(bytes([base])) + b"-" + re.escape(bytes([base + 15])) + b"]"
    if hi == "?" and lo != "?":  # "?5" -> 0x05,0x15,...,0xF5
        low = int(lo, 16)
        return b"(?:" + b"|".join(re.escape(bytes([low + 16 * i])) for i in range(16)) + b")"
    return b"."


def compile_pattern(pattern_str):
    fragments = []
    for tok in pattern_str.replace(",", " ").split():
        frag = _token_fragment(tok)
        if frag is None:
            return None
        fragments.append(frag)
    if not fragments:
        return None
    return re.compile(b"".join(fragments), re.DOTALL)


def find_all(pattern_str, limit=MAX_MATCHES):
    """All EAs matching an IDA-style byte pattern over every loaded segment."""
    rx = compile_pattern(pattern_str)
    if rx is None:
        return []
    hits = []
    for seg_ea, blob in _segment_blobs():
        for match in rx.finditer(blob):
            hits.append(seg_ea + match.start())
            if len(hits) >= limit:
                return hits
    return hits


# ---------------------------------------------------------------------- applying
def apply_signature(sig, match_ea):
    """Name + comment + colour one match. Returns the address that was annotated."""
    target = match_ea
    if SNAP_TO_FUNC_START:
        start = _func_start(match_ea)
        if start is not None:
            target = start

    name = NAME_PREFIX + (sig.get("name") or sig.get("id") or "cs2_sig")
    if RENAME_FUNCS:
        flags = 0
        for attr in ("SN_NOWARN", "SN_FORCE", "SN_NOCHECK"):
            flags |= _const((("ida_name", attr), ("ida_ida", attr)), 0)
        try:
            ida_name.set_name(target, name, flags)
        except Exception as exc:
            print("[!] set_name(0x%X, %s) failed: %s" % (target, name, exc))

    if ADD_COMMENTS:
        lines = [
            "%s  [%s]" % (sig.get("name", sig.get("id", "?")), sig.get("category", "n/a")),
            "binary: %s   baseline_rva: %s" % (sig.get("binary", "?"), sig.get("baseline_rva", "?")),
        ]
        if sig.get("description"):
            lines.append(sig["description"])
        if sig.get("reconstructed_file"):
            lines.append("reconstruction: %s" % sig["reconstructed_file"])
        _set_func_comment(target, "\n".join(lines))

    if SET_COLOR:
        _set_color(target, COLOR)

    return target


def load_db(path):
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict):  # tolerate {"signatures": [...]} style wrappers
        data = data.get("signatures", [])
    return data


def main():
    if not os.path.isfile(DB_PATH):
        print("[!] signature db not found: %s" % DB_PATH)
        return

    current = (ida_nalt.get_root_filename() or "").lower()
    if not current:
        print("[!] could not determine the input file name; is a binary loaded?")
        return

    imagebase = ida_nalt.get_imagebase()
    signatures = load_db(DB_PATH)
    mine = [s for s in signatures if s.get("binary", "").lower() == current]

    print("=" * 78)
    print("cs2-reverse :: IDA signature applier")
    print("  input        : %s" % current)
    print("  imagebase    : 0x%X" % imagebase)
    print("  db entries   : %d total / %d for this binary" % (len(signatures), len(mine)))
    print("  ida api      : segments via %s, comments via %s" % (
        "get_segment_info" if _resolve(("ida_segment", "get_segment_info")) else "getseg",
        "set_func_cmt_ea" if _resolve(("ida_funcs", "set_func_cmt_ea")) else "set_func_cmt",
    ))
    print("=" * 78)

    if not mine:
        print("[i] no registered signatures for this module.")
        return

    results = []
    ok = ambiguous = broken = errors = 0
    t0 = time.time()

    ida_kernwin.show_wait_box("cs2-reverse: scanning %d signatures..." % len(mine))
    try:
        for sig in mine:
            ida_kernwin.replace_wait_box("cs2-reverse: %s" % (sig.get("name") or sig.get("id")))
            entry = {
                "id": sig.get("id"),
                "name": sig.get("name"),
                "category": sig.get("category"),
                "baseline_rva": sig.get("baseline_rva"),
                "pattern": sig.get("pattern"),
                "matches": 0,
            }
            base = int(str(sig.get("baseline_rva", "0x0")), 16)

            try:
                hits = find_all(sig.get("pattern", ""))
            except Exception as exc:
                entry["status"] = "ERROR"
                entry["error"] = "%s: %s" % (type(exc).__name__, exc)
                errors += 1
                results.append(entry)
                print("[ERR]  %-46s %s" % (sig.get("name", "?"), entry["error"]))
                continue

            entry["matches"] = len(hits)

            if len(hits) == 1:
                try:
                    target = apply_signature(sig, hits[0])
                except Exception as exc:
                    entry["status"] = "ERROR"
                    entry["error"] = "%s: %s" % (type(exc).__name__, exc)
                    errors += 1
                    results.append(entry)
                    print("[ERR]  %-46s apply failed: %s" % (sig.get("name", "?"), entry["error"]))
                    continue
                entry["status"] = "OK"
                entry["current_va"] = "0x%x" % target
                entry["current_rva"] = "0x%x" % (target - imagebase)
                entry["delta_bytes"] = (target - imagebase) - base
                ok += 1
                print("[OK]   %-46s rva=%s (delta %+d)" % (
                    sig.get("name", "?"), entry["current_rva"], entry["delta_bytes"]))
            elif len(hits) > 1:
                if ABORT_ON_AMBIGUOUS:
                    entry["status"] = "AMBIGUOUS"
                    ambiguous += 1
                    print("[AMBI] %-46s %d matches, skipped (ABORT_ON_AMBIGUOUS)" % (
                        sig.get("name", "?"), len(hits)))
                else:
                    best = min(hits, key=lambda ea: abs((ea - imagebase) - base))
                    try:
                        target = apply_signature(sig, best)
                    except Exception as exc:
                        entry["status"] = "ERROR"
                        entry["error"] = "%s: %s" % (type(exc).__name__, exc)
                        errors += 1
                        results.append(entry)
                        print("[ERR]  %-46s apply failed: %s" % (sig.get("name", "?"), entry["error"]))
                        continue
                    entry["status"] = "AMBIGUOUS"
                    entry["current_va"] = "0x%x" % target
                    entry["current_rva"] = "0x%x" % (target - imagebase)
                    entry["candidates"] = ["0x%x" % h for h in hits]
                    ambiguous += 1
                    print("[AMBI] %-46s %d matches, picked rva=%s (nearest to baseline)" % (
                        sig.get("name", "?"), len(hits), entry["current_rva"]))
            else:
                entry["status"] = "BROKEN"
                broken += 1
                print("[MISS] %-46s pattern not found (game updated? pattern too tight?)"
                      % sig.get("name", "?"))
            results.append(entry)
    finally:
        ida_kernwin.hide_wait_box()

    elapsed = time.time() - t0
    print("-" * 78)
    print("unique(OK)=%d  ambiguous=%d  broken=%d  errors=%d   (%.2fs)"
          % (ok, ambiguous, broken, errors, elapsed))
    if errors:
        print("[i] failed signatures are reported above; the remaining ones were applied.")

    try:
        os.makedirs(REPORT_DIR, exist_ok=True)
        stamp = time.strftime("%Y-%m-%d_%H%M%S")
        out = os.path.join(REPORT_DIR, "ida_signatures_%s_%s.json" % (
            os.path.splitext(current)[0], stamp))
        with open(out, "w", encoding="utf-8") as fh:
            json.dump({
                "binary": current,
                "imagebase": "0x%x" % imagebase,
                "ida_api": {
                    "segments": "get_segment_info" if _resolve(
                        ("ida_segment", "get_segment_info")) else "getseg",
                    "comments": "set_func_cmt_ea" if _resolve(
                        ("ida_funcs", "set_func_cmt_ea")) else "set_func_cmt",
                    "color": bool(_COLOR_OK),
                },
                "summary": {"ok": ok, "ambiguous": ambiguous, "broken": broken, "errors": errors},
                "results": results,
            }, fh, indent=1)
        print("report -> %s" % out)
    except Exception as exc:
        print("[!] could not write report: %s" % exc)

    print("Save the database with Ctrl+S to keep renames/comments.")


if __name__ == "__main__":
    main()
