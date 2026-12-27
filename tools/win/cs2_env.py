#!/usr/bin/env python3
"""
cs2_env.py - Windows 10/11 helper for cs2-reverse.

Finds your Steam / Counter-Strike 2 installation, derives the version tag
(<YYYY-MM-DD>_<BUILDID>) straight from Steam's appmanifest, stages the DLLs that
the project actually needs into versions/archive/<tag>/ (flat layout, gitignored),
profiles them, and runs the signature scan.

Commands
  detect                      Show Steam, CS2 install path, build id, tag, and the
                              exact commands to run next.
  archive                     Stage + profile the current build into
                              versions/archive/<tag>/ and versions/profiles/<tag>/.
                                --only-signed   copy just the DLLs referenced by
                                                data/function_signatures.json (default)
                                --all-binaries  copy all CORE_BINARIES (slow, ~0.5 GB)
  python tools/win/cs2_env.py coverage      # which of the 35 modules have signatures
                                --update-db     also rewrite baseline RVA/VA in
                                                data/function_signatures.json
                                --tag TAG       override the derived tag
  scan                        Scan the newest archive against the signature db
                              (read-only; nothing is written to data/).
                                --dir DIR       scan a specific directory instead

Examples
  python tools\\win\\cs2_env.py detect
  python tools\\win\\cs2_env.py archive
  python tools\\win\\cs2_env.py scan
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOLS_DIR = os.path.join(REPO_ROOT, "tools")
ARCHIVE_ROOT = os.path.join(REPO_ROOT, "versions", "archive")
PROFILES_ROOT = os.path.join(REPO_ROOT, "versions", "profiles")
SIG_DB = os.path.join(REPO_ROOT, "data", "function_signatures.json")

STEAM_APP_ID = "730"  # Counter-Strike 2
CS2_INSTALL_HINTS = [
    os.path.join("game", "bin", "win64"),
    os.path.join("game", "csgo", "bin", "win64"),
]

if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)


# --------------------------------------------------------------------------- steam
def _dedupe(paths):
    seen, out = set(), []
    for p in paths:
        if not p:
            continue
        p = os.path.normpath(p)
        key = p.lower()
        if key not in seen and os.path.isdir(p):
            seen.add(key)
            out.append(p)
    return out


def _drive_letters():
    """Existing fixed drive letters (A-Z) on Windows; empty list elsewhere."""
    try:
        import ctypes

        mask = ctypes.windll.kernel32.GetLogicalDrives()
        return [chr(ord("A") + i) for i in range(26) if mask & (1 << i)]
    except Exception:
        return []


def steam_roots():
    """Steam install dirs: registry first, then the usual default locations."""
    cands = []
    try:
        import winreg  # Windows only

        lookups = [
            (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", ("SteamPath",)),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", ("InstallPath",)),
        ]
        for hive, key, names in lookups:
            try:
                with winreg.OpenKey(hive, key) as k:
                    for name in names:
                        try:
                            cands.append(str(winreg.QueryValueEx(k, name)[0]))
                        except OSError:
                            pass
            except OSError:
                pass
    except ImportError:
        pass

    cands += [
        os.path.expandvars(r"%ProgramFiles(x86)%\Steam"),
        os.path.expandvars(r"%ProgramFiles%\Steam"),
    ]
    # Secondary libraries on any fixed drive: <DRIVE>:\SteamLibrary, <DRIVE>:\Steam,
    # <DRIVE>:\Games\Steam. Drives are enumerated at runtime so no machine-specific
    # drive letters are hard-coded (see AGENTS.md, path sanitization rule).
    for letter in _drive_letters():
        root = letter + ":\\"
        for name in ("SteamLibrary", "Steam", os.path.join("Games", "Steam")):
            cands.append(os.path.join(root, name))
    return _dedupe(cands)


def library_folders(steam_root):
    """All Steam library roots from libraryfolders.vdf (new + legacy formats)."""
    libs = [steam_root]
    for rel in (("steamapps", "libraryfolders.vdf"), ("config", "libraryfolders.vdf")):
        vdf = os.path.join(steam_root, *rel)
        if not os.path.isfile(vdf):
            continue
        try:
            text = open(vdf, "r", encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        for m in re.finditer(r'"path"\s*"([^"]+)"', text):
            libs.append(m.group(1).replace("\\\\", "\\"))
        for m in re.finditer(r'^\s*"\d+"\s*"([A-Za-z]:[^"]+)"', text, re.M):
            libs.append(m.group(1).replace("\\\\", "\\"))
    return _dedupe(libs)


def read_acf(path):
    """Parse Steam's appmanifest_730.acf (VDF-ish key/value file)."""
    info = {}
    try:
        text = open(path, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return info
    for key in ("buildid", "installdir", "name", "LastUpdated", "StateFlags", "SizeOnDisk"):
        m = re.search(r'"%s"\s*"([^"]*)"' % key, text)
        if m:
            info[key] = m.group(1)
    return info


def find_cs2():
    """Return dict with installdir / buildid / date / tag, or None."""
    for steam in steam_roots():
        for lib in library_folders(steam):
            acf = os.path.join(lib, "steamapps", "appmanifest_%s.acf" % STEAM_APP_ID)
            if not os.path.isfile(acf):
                continue
            info = read_acf(acf)
            installdir = info.get("installdir") or "Counter-Strike Global Offensive"
            game_root = os.path.join(lib, "steamapps", "common", installdir)
            if not os.path.isdir(game_root):
                continue

            build_id = info.get("buildid", "")
            date = ""
            if info.get("LastUpdated", "").isdigit():
                date = datetime.fromtimestamp(int(info["LastUpdated"])).strftime("%Y-%m-%d")
            if not date:
                date = datetime.now().strftime("%Y-%m-%d")

            return {
                "steam_root": steam,
                "library": lib,
                "manifest": acf,
                "game_root": game_root,
                "build_id": build_id,
                "date": date,
                "tag": "%s_%s" % (date, build_id or "unknown"),
                "client_dll": _first_existing(
                    [os.path.join(game_root, h, "client.dll") for h in CS2_INSTALL_HINTS]
                    + [os.path.join(game_root, h, "server.dll") for h in CS2_INSTALL_HINTS]
                ),
            }
    return None


def _first_existing(paths):
    for p in paths:
        if os.path.isfile(p):
            return p
    return ""


def signed_binary_names():
    """DLL names referenced by the signature registry."""
    try:
        with open(SIG_DB, "r", encoding="utf-8") as fh:
            sigs = json.load(fh)
    except (OSError, ValueError):
        return []
    names = sorted({s.get("binary", "").lower() for s in sigs if s.get("binary")})
    return [n for n in names if n.endswith((".dll", ".exe"))]


def collect_binaries(game_root, wanted):
    """Find every wanted binary anywhere under the CS2 install (flat result)."""
    wanted = {w.lower() for w in wanted}
    found = {}
    for dirpath, _dirnames, filenames in os.walk(game_root):
        for fname in filenames:
            fl = fname.lower()
            if fl in wanted and fl not in found:
                found[fl] = os.path.join(dirpath, fname)
    return found


# --------------------------------------------------------------------------- cmds
def cmd_detect(_args):
    print("=" * 74)
    print("cs2-reverse :: environment detection")
    print("=" * 74)

    roots = steam_roots()
    print("Steam roots found : %s" % (", ".join(roots) if roots else "(none)"))
    cs2 = find_cs2()
    if not cs2:
        print("\n[!] Counter-Strike 2 (appid 730) not located automatically.")
        print("    Pass the folder manually, e.g.:")
        print(r'    python tools\win\cs2_env.py archive --game-dir "D:\Games\Counter-Strike Global Offensive"')
        return 1

    print("\nGame root         : %s" % cs2["game_root"])
    print("Manifest          : %s" % cs2["manifest"])
    print("Build id          : %s" % (cs2["build_id"] or "unknown"))
    print("Last updated      : %s" % cs2["date"])
    print("Version tag       : %s" % cs2["tag"])
    print("client.dll        : %s" % (cs2["client_dll"] or "NOT FOUND (!)"))

    vcvars = _guess_vcvars()
    print("\nVCVARS64: %s" % (vcvars or "not found"))
    print("repo root: %s" % REPO_ROOT)
    return 0


def _guess_vcvars():
    vswhere = os.path.join(
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        "Microsoft Visual Studio", "Installer", "vswhere.exe")
    if os.path.isfile(vswhere):
        try:
            out = subprocess.run(
                [vswhere, "-latest", "-products", "*",
                 "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                 "-property", "installationPath"],
                capture_output=True, text=True, timeout=30).stdout.strip()
            if out:
                p = os.path.join(out.splitlines()[0].strip(),
                                 "VC", "Auxiliary", "Build", "vcvars64.bat")
                if os.path.isfile(p):
                    return p
        except (OSError, subprocess.SubprocessError):
            pass
    # Fallback when vswhere is missing: any installed Visual Studio / Build Tools.
    for root in (r"C:\Program Files\Microsoft Visual Studio",
                 r"C:\Program Files (x86)\Microsoft Visual Studio"):
        if not os.path.isdir(root):
            continue
        for version in sorted(os.listdir(root), reverse=True):
            for edition in ("Community", "Professional", "Enterprise",
                            "Insiders", "BuildTools"):
                p = os.path.join(root, version, edition,
                                 "VC", "Auxiliary", "Build", "vcvars64.bat")
                if os.path.isfile(p):
                    return p
    return ""


def cmd_archive(args):
    from cs2_patch_diff import create_profile, CORE_BINARIES

    game_root = args.game_dir
    build_id, date, tag = "", "", args.tag
    if not game_root:
        cs2 = find_cs2()
        if not cs2:
            print("[!] CS2 not found; pass --game-dir")
            return 1
        game_root, build_id, date, tag = cs2["game_root"], cs2["build_id"], cs2["date"], tag or cs2["tag"]
    tag = tag or datetime.now().strftime("%Y-%m-%d_%H%M%S")

    wanted = CORE_BINARIES if args.all_binaries else (signed_binary_names() or CORE_BINARIES)
    print("[*] Scanning %s for %d binaries..." % (game_root, len(wanted)))
    found = collect_binaries(game_root, wanted)

    archive_dir = os.path.join(ARCHIVE_ROOT, tag)
    profile_dir = os.path.join(PROFILES_ROOT, tag)
    os.makedirs(archive_dir, exist_ok=True)

    copied = 0
    for name, src in sorted(found.items()):
        dst = os.path.join(archive_dir, name)
        if not os.path.exists(dst):
            shutil.copy2(src, dst)
            copied += 1
    print("[+] Staged %d/%d binaries -> %s" % (copied, len(wanted), archive_dir))
    missing = sorted(set(w.lower() for w in wanted) - set(found))
    if missing:
        print("    not present in this install: %s" % ", ".join(missing))

    print("[*] Profiling (this parses every DLL fully; ~10-60 s)...")
    create_profile(archive_dir, profile_dir, tag, build_id, date, update_db=args.update_db)

    return 0


def cmd_scan(args):
    from scan_signatures import scan_directory, print_scan_report, get_latest_archive_dir

    src = args.dir or get_latest_archive_dir()
    if not src or not os.path.isdir(src):
        print("[!] no archive found - run: python tools\\win\\cs2_env.py archive")
        return 1
    print("[*] Scanning %s" % src)
    report = scan_directory(src, SIG_DB)

    # Summary metrics always describe the full scan; the filters only narrow
    # the listing so a 20k-entry database stays readable.
    statuses = {value.upper() for value in args.status}
    binaries = {value.lower() for value in args.binary}
    rows = report["signatures"]
    shown = [row for row in rows
             if (not statuses or row.get("status", "").upper() in statuses)
             and (not binaries or row.get("binary", "").lower() in binaries)]
    if len(shown) != len(rows):
        print("[*] filter: %d of %d rows" % (len(shown), len(rows)))
        if args.limit and len(shown) > args.limit:
            print("[*] limit: showing %d of %d matching rows" % (args.limit, len(shown)))
            shown = shown[:args.limit]
        report = dict(report, signatures=shown)
    print_scan_report(report)
    return 0


def cmd_coverage(args):
    """Source 2 module coverage: which binaries have signatures / interfaces / vtables."""
    import collections
    from cs2_patch_diff import CORE_BINARIES

    def counter(path, *keys):
        c = collections.Counter()
        try:
            with open(path, "r", encoding="utf-8") as fh:
                rows = json.load(fh)
        except (OSError, ValueError):
            return c
        if isinstance(rows, dict):
            rows = rows.get("signatures", []) or []
        for row in rows:
            if not isinstance(row, dict):
                continue
            name = ""
            for k in keys:
                v = row.get(k)
                if isinstance(v, str) and v:
                    name = v
                    break
            if name:
                c[name.lower()] += 1
        return c

    data = os.path.join(REPO_ROOT, "data")
    sigs = counter(os.path.join(data, "function_signatures.json"), "binary")
    ifaces = counter(os.path.join(data, "interfaces.json"), "binary", "module")
    vtabs = counter(os.path.join(data, "vtables.json"), "binary", "module")
    convars = counter(os.path.join(data, "convars.json"), "binary", "module")

    archive = None
    try:
        names = sorted(n for n in os.listdir(ARCHIVE_ROOT)
                       if os.path.isdir(os.path.join(ARCHIVE_ROOT, n)))
        archive = os.path.join(ARCHIVE_ROOT, names[-1]) if names else None
    except OSError:
        pass

    print("=" * 82)
    print("cs2-reverse :: Source 2 module coverage" + ("   (archive: %s)" % os.path.basename(archive) if archive else ""))
    print("=" * 82)
    print("%-30s %5s %10s %8s %8s  %s" % ("binary", "sigs", "interfaces", "vtables", "convars", "staged"))
    print("-" * 82)
    empty, total_sigs = [], 0
    for binary in CORE_BINARIES:
        key = binary.lower()
        n = sigs.get(key, 0)
        total_sigs += n
        if n == 0:
            empty.append(binary)
        staged = "yes" if archive and os.path.isfile(os.path.join(archive, binary)) else "-"
        flag = "" if n else "   <-- no signatures yet"
        print("%-30s %5d %10d %8d %8d  %-6s%s" % (
            binary, n, ifaces.get(key, 0), vtabs.get(key, 0), convars.get(key, 0), staged, flag))
    print("-" * 82)
    covered = len(CORE_BINARIES) - len(empty)
    print("modules: %d | with signatures: %d | without: %d | patterns: %d"
          % (len(CORE_BINARIES), covered, len(empty), total_sigs))
    if empty:
        print("\nGap list (%d):" % len(empty))
        for i in range(0, len(empty), 4):
            print("  " + "  ".join("%-30s" % b for b in empty[i:i + 4]).rstrip())
    if args.suggest and empty:
        names = collections.defaultdict(lambda: {"convars": [], "interfaces": []})
        for path, bucket, keys in (
            (os.path.join(data, "convars.json"), "convars", ("name",)),
            (os.path.join(data, "interfaces.json"), "interfaces", ("token",)),
        ):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    rows = json.load(fh)
            except (OSError, ValueError):
                continue
            for row in rows:
                if not isinstance(row, dict):
                    continue
                binary = (row.get("binary") or "").lower()
                if not binary:
                    continue
                for k in keys:
                    val = row.get(k)
                    if isinstance(val, str) and val:
                        names[binary][bucket].append(val)
                        break
        print("\nAnchors:")
        for binary in empty:
            info = names.get(binary.lower(), {"convars": [], "interfaces": []})
            convars = info["convars"][:args.suggest]
            anchors = convars or info["interfaces"][:args.suggest]
            kind = "convar" if convars else "interface"
            print("  %-30s [%s] %s" % (binary, kind,
                                       ", ".join(anchors) or "(no strings in repo data)"))

    if args.json:
        print()
        print(json.dumps({
            "archive": archive,
            "totals": {"modules": len(CORE_BINARIES), "covered": covered,
                       "missing": len(empty), "patterns": total_sigs},
            "missing": empty,
            "per_binary": {b.lower(): {"signatures": sigs.get(b.lower(), 0),
                                       "interfaces": ifaces.get(b.lower(), 0),
                                       "vtables": vtabs.get(b.lower(), 0),
                                       "convars": convars.get(b.lower(), 0)}
                           for b in CORE_BINARIES},
        }, indent=1))
    return 0


def main():
    ap = argparse.ArgumentParser(description="cs2-reverse Windows environment helper")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("detect", help="locate Steam/CS2 and print the resolved paths")

    a = sub.add_parser("archive", help="stage + profile the current CS2 build")
    a.add_argument("--game-dir", help="CS2 install folder (skips auto-detection)")
    a.add_argument("--tag", help="version tag, default <DATE>_<BUILDID>")
    a.add_argument("--all-binaries", action="store_true",
                   help="copy all 35 CORE_BINARIES instead of only the signed ones")
    a.add_argument("--update-db", action="store_true",
                   help="rewrite baseline RVA in data/function_signatures.json")

    s = sub.add_parser("scan", help="run the signature scan against the newest archive")
    s.add_argument("--dir", help="directory with the DLLs (default: latest archive)")
    s.add_argument("--status", action="append", default=[],
                   help="only list rows with this status, e.g. --status BROKEN (repeatable)")
    s.add_argument("--binary", action="append", default=[],
                   help="only list rows for this binary (repeatable)")
    s.add_argument("--limit", type=int, default=0,
                   help="stop listing after N rows (0 = no limit)")

    c = sub.add_parser("coverage", help="show signature/interface coverage for all 35 core binaries")
    c.add_argument("--json", action="store_true", help="also dump the table as JSON")
    c.add_argument("--suggest", type=int, nargs="?", const=5, default=0, metavar="N",
                   help="also list N anchor strings per uncovered module")

    args = ap.parse_args()
    return {"detect": cmd_detect, "archive": cmd_archive,
            "scan": cmd_scan, "coverage": cmd_coverage}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
