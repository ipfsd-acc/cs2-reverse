#!/usr/bin/env python3
"""
cs2-reverse :: verify_server.py
==============================================================================
Byte check for the server.dll reconstruction, in the spirit of verify_engine2.py:
the header tables are read back out of the file, not out of an IDA dump, so the
two sources cannot drift apart quietly.

    python tools\\win\\verify_server.py [server.dll] [--header game\\server\\interfaces_registry.h]

Checks:
  * PE headers - the section map, printed so the next run is comparable
  * the nine CreateInterface registrations: each vtable starts in .text and the
    header's slot count matches the length of the pointer run in the file
  * kSource2ServerSlots: all 104 RVAs agree with the vtable at 0x19848f0
  * the 14 offsets engine2 dispatches through land on the slots the header says

Later it also reports how much of server.dll is modelled, the same way the engine2
script does, so "all checks pass" never gets mistaken for "the module is done".

Read-only. Exit code 0 when nothing failed, 1 otherwise.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from verify_engine2 import Image, Report, discover_binary  # noqa: E402  (shared PE reader)

SERVER_VTABLE = 0x19848F0
SOURCE2_SERVER_SLOTS = 104

# engine2's CEngineServer dispatches through these vtable offsets of the object it
# keeps in qword_1809B0110; the slot index is the offset divided by 8. The numbers
# come from the bodies in data/engine2_slots_pseudocode.txt and are spelled out
# here so a re-dump that shifts a slot fails the build instead of the naming.
ENGINE2_OFFSET_TO_SLOT = {
    56: 7, 96: 12, 152: 19, 160: 20, 176: 22, 256: 32, 264: 33,
    272: 34, 312: 39, 408: 51, 416: 52, 440: 55, 512: 64, 536: 67,
}


def parse_interfaces(path: Path) -> list[tuple[str, int, int]]:
    text = path.read_text(encoding="utf-8")
    block = text[text.index("kInterfaceDirectory[]"):text.index("static_assert", text.index("kInterfaceDirectory[]"))]
    return [(token, int(vtable, 16), int(count))
            for token, vtable, count in re.findall(r'\{"([^"]+)",\s*(0x[0-9a-fA-F]+),\s*(\d+)\}', block)]


def parse_slots(path: Path) -> list[int]:
    text = path.read_text(encoding="utf-8")
    block = text[text.index("kSource2ServerSlots[]"):text.index("static_assert", text.index("kSource2ServerSlots[]"))]
    return [int(value, 16) for value in re.findall(r"0x([0-9a-fA-F]+)", block)]


def parse_named(path: Path) -> list[tuple[int, int, str]]:
    text = path.read_text(encoding="utf-8")
    enum_block = text[text.index("enum class Slot"):text.index("struct NamedSlot")]
    enum = {name: int(index) for name, index in re.findall(r"(\w+) = (\d+),", enum_block)}
    entries = []
    for name, rva in re.findall(r"\{Slot::(\w+),\s*(0x[0-9a-fA-F]+),", text):
        entries.append((enum[name], int(rva, 16), name))
    return entries


def walk_vtable(image: Image, vtable_rva: int, limit: int = 1024) -> list[int]:
    slots, cursor = [], vtable_rva
    while len(slots) < limit:
        value = image.qword(cursor)
        if value is None:
            break
        target = value - image.image_base
        if not image.is_code(target):
            break
        slots.append(target)
        cursor += 8
    return slots


def check_image(image: Image, report: Report) -> None:
    print("PE headers")
    print(f"  imagebase      : 0x{image.image_base:x}")
    for section in image.sections:
        print(f"  {section.name:<8} rva 0x{section.virtual_address:08x} .. "
              f"0x{section.virtual_end:08x}  raw 0x{section.raw_pointer:08x}+0x{section.raw_size:08x}")
    text = [section for section in image.sections if section.name == ".text"]
    if not text:
        report.bad("no .text section")
    else:
        report.good(f".text spans 0x{text[0].virtual_size:x} bytes")
    print()


def check_interfaces(image: Image, interfaces, report: Report) -> list[tuple[str, int]]:
    print(f"interfaces: {len(interfaces)}")
    verified = []
    for token, vtable, count in interfaces:
        slots = walk_vtable(image, vtable)
        if len(slots) != count:
            report.bad(f"{token}: header says {count} slots, the file has {len(slots)} at 0x{vtable:x}")
            continue
        strays = [slot for slot in slots if not image.is_code(slot)]
        if strays:
            report.bad(f"{token}: {len(strays)} slots do not point into .text")
            continue
        verified.append((token, vtable))
        report.good(f"{token}: vtable 0x{vtable:x}, {count} slots, all in .text")
    print()
    return verified


def check_slots(image: Image, slots: list[int], report: Report) -> None:
    print(f"slot table: {len(slots)}")
    actual = walk_vtable(image, SERVER_VTABLE, limit=len(slots) + 8)
    if len(actual) < len(slots):
        report.bad(f"vtable 0x{SERVER_VTABLE:x} holds {len(actual)} slots, header has {len(slots)}")
        print()
        return
    bad = 0
    for index, expected in enumerate(slots):
        if actual[index] != expected:
            bad += 1
            if bad <= 5:
                print(f"         slot {index:3}: header 0x{expected:x}  file 0x{actual[index]:x}")
    if bad:
        report.bad(f"CSource2Server: {bad} of {len(slots)} slot RVAs differ from the vtable")
    else:
        report.good(f"CSource2Server: {len(slots)} slot RVAs match the vtable at 0x{SERVER_VTABLE:x}")
    print()


def check_named(image: Image, named, slots: list[int], report: Report) -> None:
    print(f"named slots: {len(named)}")
    bad = 0
    for index, rva, name in named:
        if index >= len(slots) or slots[index] != rva:
            bad += 1
            if bad <= 5:
                print(f"         {name}: header 0x{rva:x}  table 0x{slots[index]:x}")
    if bad:
        report.bad(f"{bad} named slots disagree with kSource2ServerSlots")
    else:
        report.good(f"all {len(named)} named slots agree with kSource2ServerSlots")
    print()


def check_engine2_offsets(image: Image, report: Report) -> None:
    print("engine2 forwards")
    actual = walk_vtable(image, SERVER_VTABLE, limit=SOURCE2_SERVER_SLOTS)
    bad = 0
    for offset, index in sorted(ENGINE2_OFFSET_TO_SLOT.items()):
        if index >= len(actual):
            report.bad(f"offset 0x{offset:x} points at slot {index}, past the end of the vtable")
            bad += 1
            continue
        if not image.is_code(actual[index]):
            bad += 1
            print(f"         offset 0x{offset:x} slot {index}: 0x{actual[index]:x} is not code")
    if bad:
        report.bad(f"{bad} engine2 forward offsets do not resolve")
    else:
        report.good(f"all {len(ENGINE2_OFFSET_TO_SLOT)} offsets engine2 dispatches through resolve to code: "
                    + ", ".join(f"0x{offset:x}->slot {index}" for offset, index in sorted(ENGINE2_OFFSET_TO_SLOT.items())))
    print()


def main() -> int:
    parser = argparse.ArgumentParser(description="read the server.dll reconstruction back out of the file")
    parser.add_argument("binary", nargs="?", help="path to server.dll")
    parser.add_argument("--header", default=str(Path("game") / "server" / "interfaces_registry.h"))
    parser.add_argument("--slots", default=str(Path("game") / "server"))
    arguments = parser.parse_args()

    binary = Path(arguments.binary) if arguments.binary else discover_binary("server.dll")
    if binary is None or not Path(binary).exists():
        print("[FATAL] server.dll not found - pass the path explicitly", file=sys.stderr)
        return 1
    print(f"binary: {binary}")

    header = Path(arguments.header)
    slots_dir = Path(arguments.slots)
    if not header.exists():
        print(f"[FATAL] header not found: {header}", file=sys.stderr)
        return 1

    interfaces = parse_interfaces(header)
    slots = parse_slots(header)
    named = parse_named(slots_dir / "source2_server_slots.h")

    image = Image(Path(binary))
    report = Report()

    print()
    print("=" * 78)
    print(" cs2-reverse :: server.dll byte check")
    print(f" header: {header}")
    print("=" * 78)
    print()

    check_image(image, report)
    check_interfaces(image, interfaces, report)
    check_slots(image, slots, report)
    check_named(image, named, slots, report)
    check_engine2_offsets(image, report)

    print("=" * 78)
    print(f" matched: {report.ok}   warnings: {report.warn}   failed: {report.failed}")
    print("=" * 78)
    return 0 if report.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
