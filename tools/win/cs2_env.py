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
import time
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
        r"C:\Program Files (x86)\Steam",
        r"C:\Program Files\Steam",
        r"D:\Steam",
        r"D:\SteamLibrary",
        r"E:\Steam",
        r"E:\SteamLibrary",
        os.path.expandvars(r"%ProgramFiles(x86)%\Steam"),
    ]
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
    print("\nSuggested VCVARS64: %s" % (vcvars or "not found - set it manually"))
    print("\nNext commands (run from %s):" % REPO_ROOT)
    print(r'  set "VCVARS64=%s"' % (vcvars or r"C:\...\VC\Auxiliary\Build\vcvars64.bat"))
    print(r"  docs\simulators\build_all_sims.bat")
    print(r"  python tools\win\cs2_env.py archive      :: stage + profile this build")
    print(r"  python tools\win\cs2_env.py scan         :: run the 92 signatures")
    print(r"  :: then in IDA: File > Script file > tools\ida\apply_signatures.py")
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
    for edition in ("Community", "Professional", "Enterprise", "BuildTools"):
        p = os.path.join(r"C:\Program Files\Microsoft Visual Studio\2022", edition,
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

    print("\n[+] Done. Next:  python tools\\win\\cs2_env.py scan --dir \"%s\"" % archive_dir)
    print("    In IDA open %s" % os.path.join(archive_dir, "client.dll"))
    return 0


def cmd_scan(args):
    from scan_signatures import scan_directory, print_scan_report, get_latest_archive_dir

    src = args.dir or get_latest_archive_dir()
    if not src or not os.path.isdir(src):
        print("[!] no archive found - run: python tools\\win\\cs2_env.py archive")
        return 1
    print("[*] Scanning %s" % src)
    report = scan_directory(src, SIG_DB)
    print_scan_report(report)
    return 0


def main():
    ap = argparse.ArgumentParser(description="cs2-reverse Windows environment helper")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("detect", help="locate Steam/CS2 and print next steps")

    a = sub.add_parser("archive", help="stage + profile the current CS2 build")
    a.add_argument("--game-dir", help="CS2 install folder (skips auto-detection)")
    a.add_argument("--tag", help="version tag, default <DATE>_<BUILDID>")
    a.add_argument("--all-binaries", action="store_true",
                   help="copy all 35 CORE_BINARIES instead of only the signed ones")
    a.add_argument("--update-db", action="store_true",
                   help="rewrite baseline RVA in data/function_signatures.json")

    s = sub.add_parser("scan", help="run the signature scan against the newest archive")
    s.add_argument("--dir", help="directory with the DLLs (default: latest archive)")

    args = ap.parse_args()
    return {"detect": cmd_detect, "archive": cmd_archive, "scan": cmd_scan}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
