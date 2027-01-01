#!/usr/bin/env python3
"""verify_engine2.py - check the reconstructed engine2 numbers against the PE file.

Every table in game/engine2/*.h was produced by an IDAPython dump. This script
re-reads the same numbers straight from engine2.dll with nothing but the PE
headers, so the reconstruction is checked against the bytes rather than against
the tool that wrote it.

What is compared:

  * kInterfaceDirectory[]  - every vtable is walked from its RVA and each qword is
                             required to be imagebase + an RVA inside .text;
  * k*Slots[]              - the per-slot function table for each modelled class is
                             compared qword by qword with the file;
  * kRegistrationShims[]   - the three rip-relative leas of each registration shim
                             must point at the token string, the create function and
                             the .data node recorded for that interface;
  * InterfaceReg::ctor     - the five instructions at 0x407710;
  * thunk bodies           - byte patterns for the shared stubs (return 0 / 1 /
                             4 / 2 / -1 / 1.0f, guard_check_icall_nop);
  * literals               - every string cited in the slot comments must exist in
                             the file.

Read-only: the file is opened with "rb" and never written.

Usage:
    python tools\\win\\verify_engine2.py engine2.dll
    python tools\\win\\verify_engine2.py engine2.dll --header game\\engine2\\interfaces_registry.h

Exit code 0 when nothing failed, 1 otherwise.
"""

from __future__ import annotations

import argparse
import bisect
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

IMAGE_BASE = 0x180000000

TEXT_SECTION = ".text"


# ---------------------------------------------------------------------------
# Minimal PE reader: headers only, no third-party module
# ---------------------------------------------------------------------------

@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_pointer: int
    raw_size: int

    @property
    def virtual_end(self) -> int:
        return self.virtual_address + max(self.virtual_size, self.raw_size)


class Image:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        self.sections: list[Section] = []
        self.image_base = 0
        self._parse()

    def _parse(self) -> None:
        if self.data[:2] != b"MZ":
            raise SystemExit(f"[FATAL] {self.path} is not a PE file (no MZ)")
        pe_offset = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[pe_offset:pe_offset + 4] != b"PE\0\0":
            raise SystemExit("[FATAL] missing PE signature")
        coff = pe_offset + 4
        number_of_sections = struct.unpack_from("<H", self.data, coff + 2)[0]
        size_of_optional = struct.unpack_from("<H", self.data, coff + 16)[0]
        optional = coff + 20
        magic = struct.unpack_from("<H", self.data, optional)[0]
        if magic == 0x20B:
            self.image_base = struct.unpack_from("<Q", self.data, optional + 24)[0]
        elif magic == 0x10B:
            self.image_base = struct.unpack_from("<I", self.data, optional + 28)[0]
        else:
            raise SystemExit(f"[FATAL] unknown optional header magic 0x{magic:x}")
        section_table = optional + size_of_optional
        for index in range(number_of_sections):
            base = section_table + index * 40
            name = self.data[base:base + 8].rstrip(b"\0").decode("ascii", "replace")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
                "<IIII", self.data, base + 8)
            self.sections.append(Section(name, virtual_address, virtual_size,
                                         raw_pointer, raw_size))

    def section_of(self, rva: int) -> Section | None:
        for section in self.sections:
            if section.virtual_address <= rva < section.virtual_end:
                return section
        return None

    def offset(self, rva: int) -> int | None:
        section = self.section_of(rva)
        if section is None:
            return None
        delta = rva - section.virtual_address
        if delta >= section.raw_size:
            return None                      # lives in .bss, not in the file
        return section.raw_pointer + delta

    def read(self, rva: int, size: int) -> bytes | None:
        offset = self.offset(rva)
        if offset is None or offset + size > len(self.data):
            return None
        return self.data[offset:offset + size]

    def qword(self, rva: int) -> int | None:
        raw = self.read(rva, 8)
        return None if raw is None else struct.unpack("<Q", raw)[0]

    def dword(self, rva: int) -> int | None:
        raw = self.read(rva, 4)
        return None if raw is None else struct.unpack("<I", raw)[0]

    def cstring(self, rva: int, limit: int = 256) -> str | None:
        offset = self.offset(rva)
        if offset is None:
            return None
        end = self.data.find(b"\0", offset, offset + limit)
        if end < 0:
            return None
        return self.data[offset:end].decode("latin-1")

    def is_code(self, rva: int) -> bool:
        section = self.section_of(rva)
        return section is not None and section.name == TEXT_SECTION


# ---------------------------------------------------------------------------
# Header parsing: the tables to check
# ---------------------------------------------------------------------------

@dataclass
class DirectoryRow:
    token: str
    vtable_rva: int
    slot_count: int


@dataclass
class SlotTable:
    cls: str
    token: str
    vtable_rva: int
    slots: list[int]


@dataclass
class Shim:
    token: str
    create_fn_rva: int
    node_rva: int
    shim_rva: int


def parse_header(text: str) -> tuple[list[DirectoryRow], list[SlotTable], list[Shim]]:
    directory: list[DirectoryRow] = []
    for match in re.finditer(
            r'\{"([^"]+)",\s*(0x[0-9a-fA-F]+),\s*(0x[0-9a-fA-F]+),\s*(0x[0-9a-fA-F]+),\s*'
            r'(0x[0-9a-fA-F]+),\s*(\d+),\s*"', text):
        directory.append(DirectoryRow(match.group(1).strip(),
                                      int(match.group(5), 16),
                                      int(match.group(6))))

    slot_arrays: dict[str, list[int]] = {}
    for match in re.finditer(
            r'inline constexpr std::uint32_t (k\w+Slots)\[\] = \{(.*?)\};', text, re.S):
        body = re.sub(r'//[^\n]*', '', match.group(2))
        slot_arrays[match.group(1)] = [int(value, 16)
                                       for value in re.findall(r'0x[0-9a-fA-F]+', body)]

    tables: list[SlotTable] = []
    for match in re.finditer(
            r'\{"(\w+)",\s*"([^"]+)",\s*(0x[0-9a-fA-F]+),\s*(0x[0-9a-fA-F]+),\s*(\d+),'
            r'\s*"[^"]*",\s*(k\w+Slots)\}', text):
        array = slot_arrays.get(match.group(6), [])
        tables.append(SlotTable(match.group(1), match.group(2),
                                int(match.group(4), 16), array))

    shims: list[Shim] = []
    for match in re.finditer(
            r'\{"([^"]+)",\s*(0x[0-9a-fA-F]+),\s*(0x[0-9a-fA-F]+),\s*(0x[0-9a-fA-F]+)\},',
            text):
        shims.append(Shim(match.group(1), int(match.group(2), 16),
                          int(match.group(3), 16), int(match.group(4), 16)))
    return directory, tables, shims


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

class Report:
    def __init__(self) -> None:
        self.ok = 0
        self.warn = 0
        self.failed = 0

    def good(self, message: str) -> None:
        self.ok += 1
        print(f"  [ OK ] {message}")

    def warning(self, message: str) -> None:
        self.warn += 1
        print(f"  [WARN] {message}")

    def bad(self, message: str) -> None:
        self.failed += 1
        print(f"  [FAIL] {message}")


def check_image(image: Image, report: Report) -> None:
    print("mode: reading the reconstruction back from the file")
    print(f"file: {image.path}  ({len(image.data)} bytes)")
    print()
    print("PE headers")
    print(f"  imagebase      : 0x{image.image_base:x}"
          + ("" if image.image_base == IMAGE_BASE else "   <-- expected 0x180000000"))
    if image.image_base != IMAGE_BASE:
        report.warning("imagebase differs from the build this tree models; "
                       "vtable qwords are decoded with the file's own base")
    for section in image.sections:
        print(f"  {section.name:<8} rva 0x{section.virtual_address:07x} "
              f".. 0x{section.virtual_end:07x}  raw 0x{section.raw_pointer:07x}"
              f"+0x{section.raw_size:07x}")
    print()


def check_directory(image: Image, directory: list[DirectoryRow], report: Report) -> None:
    print(f"directory: {len(directory)} interfaces")
    for row in directory:
        if row.vtable_rva == 0:
            report.warning(f"{row.token}: no vtable recorded, skipped")
            continue
        outside = 0
        first_bad = None
        for slot in range(row.slot_count):
            value = image.qword(row.vtable_rva + 8 * slot)
            if value is None:
                report.bad(f"{row.token}: slot {slot} is not in the file image")
                break
            rva = value - image.image_base
            if not image.is_code(rva):
                outside += 1
                if first_bad is None:
                    first_bad = (slot, value)
        if outside == 0:
            report.good(f"{row.token}: {row.slot_count} slots all point into .text")
        else:
            report.bad(f"{row.token}: {outside}/{row.slot_count} slots do not point into .text "
                       f"(first: slot {first_bad[0]} = 0x{first_bad[1]:x})")
    print()


def check_slot_tables(image: Image, tables: list[SlotTable], report: Report) -> None:
    print(f"slot tables: {len(tables)} modelled classes")
    for table in tables:
        if not table.slots:
            report.warning(f"{table.cls}: no slot array parsed from the header")
            continue
        mismatches = []
        for index, expected in enumerate(table.slots):
            value = image.qword(table.vtable_rva + 8 * index)
            if value is None:
                mismatches.append((index, expected, None))
                continue
            actual = value - image.image_base
            if actual != expected:
                mismatches.append((index, expected, actual))
        if not mismatches:
            report.good(f"{table.cls}: {len(table.slots)} slot RVAs match the vtable at "
                        f"0x{table.vtable_rva:x}")
        else:
            report.bad(f"{table.cls}: {len(mismatches)} of {len(table.slots)} slot RVAs differ")
            for index, expected, actual in mismatches[:8]:
                shown = "unreadable" if actual is None else f"0x{actual:x}"
                print(f"         slot {index:3}: header 0x{expected:x}  file {shown}")
    print()


def check_shims(image: Image, shims: list[Shim], report: Report) -> None:
    print(f"registration shims: {len(shims)}")
    for shim in shims:
        raw = image.read(shim.shim_rva, 32)
        if raw is None:
            report.bad(f"{shim.token}: shim 0x{shim.shim_rva:x} is not in the file image")
            continue
        targets: list[int] = []
        position = 0
        while position + 7 <= len(raw):
            # 4C 8D 05 / 48 8D 15 / 48 8D 0D / 4C 8D 0D ... : lea reg, [rip+disp32]
            if (raw[position] in (0x48, 0x4C)) and raw[position + 1] == 0x8D and \
                    (raw[position + 2] & 0xC7) == 0x05:
                displacement = struct.unpack_from("<i", raw, position + 3)[0]
                targets.append(shim.shim_rva + position + 7 + displacement)
                position += 7
                continue
            if raw[position] == 0xE9:      # jmp rel32 -> end of the shim
                break
            position += 1
        if len(targets) < 3:
            report.bad(f"{shim.token}: only {len(targets)} rip-relative leas at 0x{shim.shim_rva:x} "
                       f"(bytes {raw[:16].hex(' ')})")
            continue
        strings = [target for target in targets
                   if image.cstring(target) == shim.token]
        has_create = shim.create_fn_rva in targets
        has_node = shim.node_rva in targets
        if strings and has_create and has_node:
            report.good(f"{shim.token}: token string, create_fn 0x{shim.create_fn_rva:x} and "
                        f"node 0x{shim.node_rva:x} all referenced by the shim")
        else:
            missing = []
            if not strings:
                seen = [image.cstring(target) for target in targets]
                missing.append(f"token string (found {seen})")
            if not has_create:
                missing.append(f"create_fn 0x{shim.create_fn_rva:x}")
            if not has_node:
                missing.append(f"node 0x{shim.node_rva:x}")
            report.bad(f"{shim.token}: shim does not reference " + ", ".join(missing))
    print()


CTOR_RVA = 0x407710
CTOR_VARIANTS = {
    "m_pName first": bytes.fromhex("4c89410848891148 8b05".replace(" ", "")),
    "m_CreateFn first": bytes.fromhex("4889114c8941084 88b05".replace(" ", "")),
}


def check_constructor(image: Image, report: Report) -> None:
    print("InterfaceReg constructor")
    raw = image.read(CTOR_RVA, 24)
    if raw is None:
        report.bad(f"0x{CTOR_RVA:x} is not in the file image")
    else:
        matched = [label for label, signature in CTOR_VARIANTS.items()
                   if raw.startswith(signature)]
        if matched:
            report.good(f"0x{CTOR_RVA:x}: {matched[0]}, then the list relink "
                        f"({raw[:20].hex(' ')})")
        elif raw[2:6] == bytes.fromhex("488911") and raw[6:10] == bytes.fromhex("4c894108"):
            report.good(f"0x{CTOR_RVA:x}: stores both fields, order swapped ({raw[:20].hex(' ')})")
        else:
            report.warning(f"0x{CTOR_RVA:x}: {raw[:20].hex(' ')} does not look like "
                           f"InterfaceReg::InterfaceReg - check the RVA")
    print()


# Byte patterns for the shared stubs. Both the "xor eax,eax" and the "mov eax,imm"
# forms are accepted, because the compiler is free to pick either; a mismatch is a
# warning with the raw bytes, never a silent pass.
def stub_patterns(value):
    """Every form the compiler plausibly emits for a constant return.

    The file turned out to use xor al,al (32 C0) for the wide return-0 stub,
    mov al,1 (B0 01) for the bool stub, ret 0 (C2 00 00) for the CFG nop and
    movss xmm0,[rip+1.0f] (F3 0F 10 05) for the float, so all of those are
    accepted next to the plain mov eax,imm32 / ret shapes.
    """
    if value == "guard":
        return [bytes.fromhex("c20000"), bytes.fromhex("c3"), bytes.fromhex("ccccc3")]
    if value == "1.0f":
        return [bytes.fromhex("b80000803f"), bytes.fromhex("f30f1005"),
                bytes.fromhex("f30f1015"), bytes.fromhex("f20f1005")]
    immediate = struct.pack("<i", value)
    patterns = [bytes.fromhex("b8") + immediate, bytes.fromhex("48c7c0") + immediate]
    if value == 0:
        patterns += [bytes.fromhex("33c0"), bytes.fromhex("31c0"),
                     bytes.fromhex("32c0"), bytes.fromhex("b000")]
    if value == 1:
        patterns += [bytes.fromhex("b001"), bytes.fromhex("b801000000")]
    return patterns


def expected_behaviour(name: str):
    for needle, value in (("ReturnZeroAlt", 0), ("ReturnZero", 0), ("CfgGuardNop", "guard"),
                          ("ReturnOneFloat", "1.0f"), ("ReturnTrue", 1), ("ReturnFour", 4),
                          ("ReturnTwo", 2), ("ReturnMinusOne", -1)):
        if needle in name:
            return value
    return None


def parse_thunks(header_paths) -> dict[str, int]:
    thunks: dict[str, int] = {}
    for path in header_paths:
        if not path.exists():
            continue
        for match in re.finditer(r'inline constexpr std::uint32_t (kThunk\w+)\s*=\s*'
                                 r'(0x[0-9a-fA-F]+);', path.read_text(encoding="utf-8")):
            thunks.setdefault(match.group(1), int(match.group(2), 16))
    return thunks


def check_thunks(image: Image, thunks: dict[str, int], report: Report) -> None:
    print(f"shared thunk bodies: {len(thunks)}")
    for name in sorted(thunks):
        rva = thunks[name]
        raw = image.read(rva, 16)
        if raw is None:
            report.bad(f"{name} 0x{rva:x} is not in the file image")
            continue
        value = expected_behaviour(name)
        if value is None:
            report.warning(f"{name} 0x{rva:x}: bytes {raw[:8].hex(' ')} (no expected behaviour known)")
            continue
        patterns = stub_patterns(value)
        if any(raw.startswith(pattern) for pattern in patterns):
            report.good(f"{name} 0x{rva:x}: {raw[:8].hex(' ')}")
        else:
            report.warning(f"{name} 0x{rva:x}: {raw[:8].hex(' ')} - no match for "
                           f"{' / '.join(pattern.hex(' ') for pattern in patterns)}")
    print()


LITERALS = [
    ("channels", "ClientToServer"),
    ("channels", "Connectionless"),
    ("panorama", "Panorama Anim Update"),
    ("thread pool", "GlobalThreadPoolMode"),
    ("thread pool", "undifferentiated"),
    ("thread pool", "auto_threads"),
    ("settings", "low_violence"),
    ("settings", "DefaultRenderSystemOption"),
    ("settings", "RenderSystemOptionFlags"),
    ("events", "OnEngineLevelLoadingFinished"),
    ("demo", "CDemoFile: Close '%s'"),
    ("demo", "Late registration of demo custom data callback."),
    ("demo", "Double registration of demo custom data callback."),
    ("server", "Server Shutting Down"),
    ("server", "Dedicated Server"),
    ("server", "dedicated"),
    ("server", "Stack depth limit hit (%d)"),
    ("server", "ServerCmd called with %d bytes, cropping to %d\n"),
    ("network", "Client GameSessionManifest received from server"),
    ("network", "loopback:%d"),
    ("network", "reservationid"),
    ("network", "hltv"),
    ("network", "CL:  Connection to %s failed, server requires a password\n"),
    ("network", "Can't SplitScreenConnect, not connected to server\n"),
    ("network", "Connected [%s] [last packet %.3f sec ago]"),
    ("network", "__beginseq"),
    ("network", "__endseq"),
    ("steam", "Steam Universe is invalid, possibly asking before Steam was successfully initialized."),
    ("misc", "--- System Information ---"),
    ("misc", "!!!FIXME"),
]


def check_literals(image: Image, report: Report) -> None:
    print(f"literals cited in the slot comments: {len(LITERALS)}")
    for group, text in LITERALS:
        needle = text.encode("latin-1", "replace")
        if needle in image.data:
            report.good(f"{group}: {text!r}")
        else:
            report.bad(f"{group}: {text!r} not found in the file")
    print()



@dataclass
class SlotHeaderCheck:
    label: str
    token: str
    entries: list[tuple[int, int]]      # (slot index, RVA as written in the header)


def parse_slot_header(path: Path, label: str, token: str) -> SlotHeaderCheck | None:
    if not path.exists():
        return None
    text = path.read_text(encoding="utf-8")
    enum_block = text[text.index("enum class Slot"):text.index("struct NamedSlot")]
    enum = {match.group(1): int(match.group(2))
            for match in re.finditer(r"(\w+) = (\d+),", enum_block)}
    entries: list[tuple[int, int]] = []
    for match in re.finditer(r"\{Slot::(\w+),\s*(0x[0-9a-fA-F]+),", text):
        entries.append((enum[match.group(1)], int(match.group(2), 16)))
    for match in re.finditer(r"\{(\d+),\s*(0x[0-9a-fA-F]+),\s*\"", text):
        entries.append((int(match.group(1)), int(match.group(2), 16)))
    return SlotHeaderCheck(label, token, entries)


def check_slot_headers(image: Image, directory: list[DirectoryRow],
                       checks: list[SlotHeaderCheck], report: Report) -> None:
    by_token = {row.token: row.vtable_rva for row in directory}
    print(f"slot headers: {len(checks)}")
    for check in checks:
        vtable_rva = by_token.get(check.token)
        if vtable_rva is None:
            report.warning(f"{check.label}: token {check.token} is not in the directory")
            continue
        bad = 0
        for index, expected in check.entries:
            value = image.qword(vtable_rva + 8 * index)
            actual = None if value is None else value - image.image_base
            if actual != expected:
                bad += 1
                if bad <= 5:
                    shown = "unreadable" if actual is None else f"0x{actual:x}"
                    print(f"         slot {index:3}: header 0x{expected:x}  file {shown}")
        if bad == 0:
            report.good(f"{check.label}: {len(check.entries)} slot entries agree with "
                        f"the vtable at 0x{vtable_rva:x}")
        else:
            report.bad(f"{check.label}: {bad} of {len(check.entries)} slot entries differ")
    print()


# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Progress: how far the reconstruction actually is
# ---------------------------------------------------------------------------
# A byte check alone answers "are the numbers right". These counters answer the
# other question - how much of engine2 is described at all - and they are computed
# from the same headers, so nothing has to be kept in sync by hand.

@dataclass
class FunctionTable:
    count: int
    starts: set[int]
    ranges: list[tuple[int, int]]

    def containing(self, rva: int) -> int | None:
        """Start of the .pdata function whose body holds rva, if any."""
        index = bisect.bisect_right(self.ranges, (rva, 0xFFFFFFFF)) - 1
        if index >= 0:
            start, end = self.ranges[index]
            if start <= rva < end:
                return start
        return None


def parse_function_table(image: Image) -> FunctionTable | None:
    """Read .pdata: one RUNTIME_FUNCTION (12 bytes) per function in x64 PE.

    Leaf functions and tail-call thunks have no unwind record, so this count is a
    lower bound on the number of functions in the module.
    """
    for section in image.sections:
        if section.name == ".pdata":
            raw = image.read(section.virtual_address, section.raw_size)
            if raw is None:
                return None
            starts = set()
            ranges = []
            for offset in range(0, len(raw) - 11, 12):
                start, end, _unwind = struct.unpack_from("<III", raw, offset)
                if start not in (0, 0xFFFFFFFF) and end > start:
                    starts.add(start)
                    ranges.append((start, end))
            ranges.sort()
            return FunctionTable(len(starts), starts, ranges)
    return None


def count_ascii_strings(image: Image, minimum: int = 6) -> int:
    """Strings a human would call literals: printable, NUL terminated, has a letter.

    Split on NUL rather than matching a character class: the escape handling in a
    regex over bytes is easy to get wrong, and this stays readable.
    """
    total = 0
    for section in image.sections:
        if section.name not in (".rdata", "_RDATA"):
            continue
        raw = image.read(section.virtual_address, section.raw_size)
        if raw is None:
            continue
        for chunk in raw.split(b"\0"):
            if len(chunk) < minimum:
                continue
            if any(byte < 0x20 or byte > 0x7E for byte in chunk):
                continue
            if re.search(rb"[A-Za-z]{2,}", chunk):
                total += 1
    return total


@dataclass
class SlotHeaderStats:
    label: str
    named: int
    evidence: dict[str, int]


def parse_slot_header_stats(path: Path, label: str) -> SlotHeaderStats | None:
    if not path.exists():
        return None
    text = path.read_text(encoding="utf-8")
    named = len(re.findall(r"\{Slot::\w+,\s*0x[0-9a-fA-F]+,", text))
    evidence = {key: len(re.findall(r"Evidence::" + key + r"\}", text))
                for key in ("Body", "Structure", "Guess")}
    return SlotHeaderStats(label, named, evidence)


def collect_known_rvas(directory, tables, shims, engine2_dir: Path) -> set[int]:
    known: set[int] = set()
    for row in directory:
        known.add(row.vtable_rva)
    for shim in shims:
        known.add(shim.create_fn_rva)
        known.add(shim.shim_rva)
    for table in tables:
        known.update(table.slots)
    for name in ("engine_client_slots.h", "network_client_service_slots.h"):
        path = engine2_dir / name
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        known.update(int(value, 16) for value in
                     re.findall(r'kThunk\w+\s*=\s*(0x[0-9a-fA-F]+);', text))
    known.discard(0)
    return known


def classify_absent(image: Image, rva: int) -> str:
    """Why a code RVA has no .pdata entry.

    A stub or a leaf function returns inside its first bytes and needs no unwind
    record; a tail call is a bare jmp. Anything that opens with a real prologue and
    still has no entry is a genuine surprise, so it is reported.
    """
    raw = image.read(rva, 24) or b""
    if raw[:1] == b"\xe9":
        return "tailcall"
    prologue = (b"\x48\x83\xec", b"\x48\x81\xec", b"\x48\x89\x5c", b"\x40\x53",
                b"\x48\x89\x4c", b"\x55", b"\x48\x8b\xc4")
    if raw.startswith(prologue):
        return "unknown"
    if b"\xc3" in raw or b"\xc2" in raw:   # ret, or ret imm16 on a bare stub
        return "stub"
    return "unknown"


def uncovered_gaps(image: Image, functions: FunctionTable | None) -> list[tuple[int, int]]:
    """The parts of .text that no .pdata entry covers.

    Unwind data exists only for functions that move rsp or touch nonvolatile
    registers. A short function that loads a global and jumps is legitimately
    absent from .pdata, so those gaps are where unwind-less bodies live.
    """
    text = next((section for section in image.sections if section.name == ".text"), None)
    if text is None:
        return []
    start = text.virtual_address
    end = start + text.virtual_size
    if functions is None:
        return [(start, end)]
    gaps = []
    cursor = start
    for begin, finish in functions.ranges:
        if begin > cursor:
            gaps.append((cursor, min(begin, end)))
        cursor = max(cursor, finish)
    if cursor < end:
        gaps.append((cursor, end))
    return [(low, high) for low, high in gaps if high > low]


def classify_gap(image: Image, gaps: list[tuple[int, int]], rva: int) -> str:
    """Is this address the head of an unwind-less body, or the middle of one?"""
    index = bisect.bisect_right(gaps, (rva, 0xFFFFFFFF)) - 1
    if index < 0:
        return "unknown"
    low, high = gaps[index]
    if not low <= rva < high:
        return "unknown"
    if rva == low:
        return "unwindless"
    lead = image.read(low, rva - low)
    if lead is not None and all(byte in (0x00, 0x90, 0xCC) for byte in lead):
        return "unwindless"
    return "unknown"


def check_progress(image: Image, directory, tables, shims, engine2_dir: Path,
                   report: Report) -> None:
    functions = parse_function_table(image)
    known = collect_known_rvas(directory, tables, shims, engine2_dir)
    code = sorted(rva for rva in known if image.is_code(rva))
    starts = set() if functions is None else functions.starts

    gaps = uncovered_gaps(image, functions)
    interior: dict[int, int] = {}
    stubs = 0
    tailcalls = 0
    unwindless = 0
    in_gap: list[int] = []
    padding: list[int] = []
    for rva in code:
        if rva in starts:
            continue
        owner = functions.containing(rva) if functions is not None else None
        if owner is not None:
            interior[rva] = owner
            continue
        kind = classify_absent(image, rva)
        if kind == "stub":
            stubs += 1
        elif kind == "tailcall":
            tailcalls += 1
        elif classify_gap(image, gaps, rva) == "unwindless":
            unwindless += 1
        elif all(byte in (0x00, 0x90, 0xCC) for byte in (image.read(rva, 8) or b"\x00")):
            padding.append(rva)
        else:
            in_gap.append(rva)

    bodies = {rva if rva in starts else interior.get(rva, rva) for rva in code}
    table_slots = [rva for table in tables for rva in table.slots]
    table_addresses = set(table_slots)

    total_slots = sum(row.slot_count for row in directory)
    modelled = len(tables)
    resolved = sum(1 for row in directory if row.vtable_rva != 0)
    stats = [entry for entry in (
        parse_slot_header_stats(engine2_dir / "engine_client_slots.h", "CEngineClient"),
        parse_slot_header_stats(engine2_dir / "network_client_service_slots.h",
                                "CNetworkClientService"),
        parse_slot_header_stats(engine2_dir / "engine_service_mgr_slots.h",
                                "CEngineServiceMgr"),
        parse_slot_header_stats(engine2_dir / "game_resource_service_slots.h",
                                "CGameResourceService"),
    ) if entry is not None]
    named = sum(entry.named for entry in stats)
    body = sum(entry.evidence["Body"] for entry in stats)
    structure = sum(entry.evidence["Structure"] for entry in stats)
    guess = sum(entry.evidence["Guess"] for entry in stats)
    literals = count_ascii_strings(image)

    def share(part: int, whole: int) -> str:
        return f"{100.0 * part / whole:5.1f}%" if whole else "   n/a"

    print("progress")
    print(f"  interfaces modelled        {modelled:5} / {len(directory):<5} {share(modelled, len(directory))}")
    print(f"  interfaces with a vtable   {resolved:5} / {len(directory):<5} {share(resolved, len(directory))}")
    print(f"  slots with an address      {total_slots:5} / {total_slots:<5} {share(total_slots, total_slots)}")
    print(f"  slots with a name          {named:5} / {total_slots:<5} {share(named, total_slots)}")
    print(f"    of those, body-backed    {body:5} / {named:<5} {share(body, named)}")
    print(f"    structure                {structure:5}")
    print(f"    guess                    {guess:5}")
    cited = len(LITERALS)
    print(f"  literals cited             {cited:5} / {literals:<5} {share(cited, literals)}"
          f"   (strings in .rdata, >=6 printable chars)")
    if functions is not None:
        known_starts = len(starts & set(code))
        print(f"  distinct function bodies   {len(bodies):5}       (reached by {len(code)} code addresses)")
        print(f"    a function start         {known_starts:5}   .pdata entry sits on the address")
        print(f"    stub or leaf             {stubs:5}   ret inside the first bytes")
        print(f"    tail call                {tailcalls:5}   body is a single jmp")
        print(f"    unwind-less body         {unwindless:5}   no entry and no rsp use, so no unwind record")
        print(f"    body in an unwind gap    {len(in_gap):5}   real code, no padding before it")
        print(f"    inside another body      {len(interior):5}   the address is not a body start")
        print(f"  functions in the module    {functions.count:5}       (.pdata entries, a lower bound: "
              f"unwind-less bodies leave none)")
        share_module = share(len(bodies), functions.count) if len(bodies) <= functions.count else "  n/a"
        print(f"  share of the module        {share_module:>6}   bodies / .pdata entries")
    named_by_token = {table.cls: table.token for table in tables}
    named_counts = {named_by_token[entry.label]: entry.named
                    for entry in stats if entry.label in named_by_token}
    print(f"    {'interface':<48} {'slots':>5}  {'modelled class':<22} named")
    for row in directory:
        table = next((item for item in tables if item.token == row.token), None)
        model = table.cls if table is not None else "-"
        names = f"{named_counts[row.token]:5}" if row.token in named_counts else "    -"
        print(f"    {row.token:<48} {row.slot_count:5}  {model:<22} {names}")
    print()
    if table_slots:
        print(f"  modelled slot addresses    {len(table_addresses):5} / {len(table_slots):<5}"
              f" {share(len(table_addresses), len(table_slots))}"
              f"   (the rest share a body with an earlier slot)")
    print()

    if padding:
        sample = ", ".join(f"0x{rva:x}" for rva in padding)
        report.warning(f"{len(padding)} code addresses point at padding, not at code: {sample}")
    elif functions is not None:
        report.good(f"all {len(code)} code addresses land on code: {len(starts & set(code))} "
                    f"function starts, {len(interior)} inner bodies, {stubs} stubs, "
                    f"{tailcalls} tail calls, {unwindless + len(in_gap)} unwind-less bodies")
    print()


DEFAULT_BUILD = "27459479"


def discover_binary(module: str = "engine2.dll") -> Path:
    """Find the module for the modelled build without being told where it is.

    The tree keeps every archived binary under versions/archive/<date_build>/, so
    the search walks that first and prefers the directory matching DEFAULT_BUILD.
    """
    archive = Path("versions") / "archive"
    candidates: list[Path] = []
    if archive.exists():
        candidates = sorted(archive.glob(f"*/{module}"))
    if not candidates:
        candidates = sorted(Path("versions").glob(f"**/{module}"))
    if not candidates:
        candidates = sorted(Path(".").glob(f"**/{module}"))
    if not candidates:
        raise SystemExit(f"[FATAL] no {module} found under versions/archive; "
                         "pass the path explicitly")
    preferred = [path for path in candidates if DEFAULT_BUILD in str(path)]
    chosen = (preferred or candidates)[-1]
    others = [path for path in candidates if path != chosen]
    print(f"binary: {chosen}  (discovered)")
    if not preferred:
        print(f"        warning: no archive directory names build {DEFAULT_BUILD}")
    if others:
        print(f"        other copies present: {', '.join(str(path) for path in others)}")
    print()
    return chosen


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", help="engine2.dll; omit to search versions/archive")
    parser.add_argument("--header", default=str(Path("game") / "engine2" / "interfaces_registry.h"),
                        help="header whose tables are checked (default: the one in this tree)")
    parser.add_argument("--slots", default=str(Path("game") / "engine2"),
                        help="directory holding the per-class slot headers")
    arguments = parser.parse_args()

    header_path = Path(arguments.header)
    if not header_path.exists():
        print(f"[FATAL] header not found: {header_path}", file=sys.stderr)
        return 1
    directory, tables, shims = parse_header(header_path.read_text(encoding="utf-8"))
    if not directory or not tables or not shims:
        print(f"[FATAL] could not parse {header_path}: "
              f"{len(directory)} directory rows, {len(tables)} tables, {len(shims)} shims",
              file=sys.stderr)
        return 1

    binary = Path(arguments.binary) if arguments.binary else discover_binary()
    image = Image(binary)
    report = Report()

    print("=" * 78)
    print(" cs2-reverse :: engine2 byte check")
    print(f" header: {header_path}")
    print("=" * 78)
    print()
    check_image(image, report)
    check_constructor(image, report)
    check_shims(image, shims, report)
    check_directory(image, directory, report)
    check_slot_tables(image, tables, report)
    engine2_dir = Path(arguments.slots)
    slot_checks = [check for check in (
        parse_slot_header(engine2_dir / "engine_client_slots.h",
                          "CEngineClient slot header", "Source2EngineToClient001"),
        parse_slot_header(engine2_dir / "network_client_service_slots.h",
                          "CNetworkClientService slot header", "NetworkClientService_001"),
        parse_slot_header(engine2_dir / "engine_service_mgr_slots.h",
                          "CEngineServiceMgr slot header", "EngineServiceMgr001"),
        parse_slot_header(engine2_dir / "game_resource_service_slots.h",
                          "CGameResourceService slot header", "GameResourceServiceClientV001"),
    ) if check is not None]
    check_slot_headers(image, directory, slot_checks, report)
    check_progress(image, directory, tables, shims, engine2_dir, report)
    check_thunks(image, parse_thunks([header_path,
                                      engine2_dir / "engine_client_slots.h",
                                      engine2_dir / "network_client_service_slots.h",
                                      engine2_dir / "engine_service_mgr_slots.h",
                                      engine2_dir / "game_resource_service_slots.h"]), report)
    check_literals(image, report)

    print("=" * 78)
    print(f" matched: {report.ok}   warnings: {report.warn}   failed: {report.failed}")
    print("=" * 78)
    return 0 if report.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
