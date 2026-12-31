#!/usr/bin/env python3
"""
cs2-reverse :: inspect_engine2_registry.py  (IDA Pro 7.x - 9.x)
==============================================================
Read-only diagnostic. Answers one question: what is the real layout of the
structures that reference the interface token strings in engine2.dll?

Why
---
dump_engine2_vtables.py assumes InterfaceReg { m_CreateFn; m_pName; m_pNext; }
with the name at +0x08. In engine2.dll the tokens are referenced, but the qword
in front of the name is a pointer into .rdata (0x72b240..0x72b330), not code, so
the layout is different - possibly { name; create_fn } or { name; descriptor }
or something with 32-bit RVAs packed next to the pointer.

What it prints
--------------
1. For every wanted interface token:
      string address, segment, and each qword reference to it
      a window of qwords around the reference (8 before, 8 after), each line:
         address, value, kind (code / data / zero / outside), and
         - if the value points at printable ASCII: the string
         - if the value points into data: the first three qwords at the target
2. The CreateInterface export, if the database has it: address, first bytes, and
   every rip-relative / imm64 / imm32 target found in the prologue - the head of
   the registry is one of them.
3. Optional raw ranges from RANGES, in the same window format.

Output
------
    data/engine2_registry_layout.txt      (plain text, easy to paste back)
    data/engine2_registry_layout.json

Read-only: nothing is renamed, commented or written to the database.

Usage
-----
    Open engine2.dll, File > Script file... -> tools/ida/inspect_engine2_registry.py
"""

import json
import os

import ida_bytes
import ida_funcs
import ida_nalt
import ida_segment
import idautils
import idaapi

WANTED = [
    "Source2EngineToClient001",
    "NetworkClientService_001",
    "GameResourceServiceClientV001",
    "EngineServiceMgr001",
    "Source2EngineToServer001",
]
EXPORT_NAMES = ["CreateInterface"]
RANGES = [                      # extra windows to dump, absolute VAs; [] = skip
    (0x18055D8C0, 0x18055DAC0),  # where every token reference lives
    (0x18072B220, 0x18072B370),  # what those references point at
]
BEFORE = 8                      # qwords shown before the anchor
AFTER = 8                       # qwords shown after the anchor
OUT_TXT = os.path.join("data", "engine2_registry_layout.txt")
OUT_JSON = os.path.join("data", "engine2_registry_layout.json")


# ---------------------------------------------------------------- primitives

def _imagebase():
    return idaapi.get_imagebase()


def _rva(ea):
    return ea - _imagebase()


def _segments(executable=None):
    for ea in idautils.Segments():
        seg = ida_segment.getseg(int(ea))
        if seg is None:
            continue
        is_exec = (seg.perm & ida_segment.SEGPERM_EXEC) != 0
        if executable is True and not is_exec:
            continue
        if executable is False and is_exec:
            continue
        yield seg.start_ea, seg.end_ea


def _seg_name(ea):
    for ea_start in idautils.Segments():
        seg = ida_segment.getseg(int(ea_start))
        if seg is not None and seg.start_ea <= ea < seg.end_ea:
            return ida_segment.get_segm_name(seg) or "?"
    return None


def _is_code(ea):
    if not ea:
        return False
    for start, end in _segments(executable=True):
        if start <= ea < end:
            return True
    return False


def _is_data(ea):
    if not ea:
        return False
    for start, end in _segments(executable=False):
        if start <= ea < end:
            return True
    return False


def _cstring(ea, limit=72):
    if not ea or not _is_data(ea):
        return ""
    blob = ida_bytes.get_bytes(ea, limit)
    if not blob:
        return ""
    stop = blob.find(b"\x00")
    if stop <= 1:
        return ""
    text = blob[:stop]
    if not all(0x20 <= byte <= 0x7E for byte in text):
        return ""
    return text.decode("ascii")


def _kind(value):
    if value == 0:
        return "zero"
    if _is_code(value):
        return "code"
    if _is_data(value):
        return "data"
    return "outside"


def _qword_refs(target, limit=8):
    hits = []
    pattern = target.to_bytes(8, "little")
    for start, end in _segments(executable=False):
        blob = ida_bytes.get_bytes(start, end - start)
        if not blob:
            continue
        pos = blob.find(pattern)
        while pos != -1:
            hits.append(start + pos)
            if len(hits) >= limit:
                return hits
            pos = blob.find(pattern, pos + 1)
    return hits


def _string_ea(text):
    for item in idautils.Strings():
        if str(item) == text:
            return item.ea
    return None


# ---------------------------------------------------------------- windows

def _window(anchor, lines, data):
    entry = []
    for index in range(-BEFORE, AFTER + 1):
        ea = anchor + index * 8
        value = ida_bytes.get_qword(ea)
        if value is None:
            continue
        kind = _kind(value)
        note = ""
        if kind == "data":
            text = _cstring(value)
            if text:
                note = '"%s"' % text
            else:
                peek = [ida_bytes.get_qword(value + step * 8) for step in range(3)]
                note = "-> " + " ".join(hex(item) if item else "0" for item in peek)
        record = {"ea": hex(_rva(ea)), "value": hex(value), "kind": kind, "note": note,
                  "anchor": index == 0}
        entry.append(record)
        lines.append("      %s%s  %-16s %-8s %s"
                     % ("*" if index == 0 else " ", hex(_rva(ea)), hex(value), kind, note))
    data.append(entry)


def _export_probe(lines, data):
    """Find CreateInterface and list what its prologue points at."""
    found = []
    for name in EXPORT_NAMES:
        ea = idaapi.get_name_ea(idaapi.BADADDR, name)
        if ea == idaapi.BADADDR:
            lines.append("export %-18s not found by name" % name)
            continue
        func = ida_funcs.get_func(ea) if hasattr(ida_funcs, "get_func") else None
        if func is not None:
            ea = func.start_ea
        blob = ida_bytes.get_bytes(ea, 64) or b""
        record = {"name": name, "rva": hex(_rva(ea)), "bytes": blob.hex(), "targets": []}
        lines.append("export %-18s at %s  %s" % (name, hex(_rva(ea)), blob[:24].hex()))
        index = 0
        while index < len(blob) - 7:
            # 48 B8 imm64
            if blob[index] == 0x48 and blob[index + 1] == 0xB8:
                target = int.from_bytes(blob[index + 2:index + 10], "little")
                record["targets"].append({"how": "mov rax, imm64", "rva": hex(_rva(target))})
                lines.append("      +0x%02x  mov rax, %s" % (index, hex(_rva(target))))
                index += 10
                continue
            # 48 8B/8D reg, [rip+disp32]
            if blob[index] == 0x48 and blob[index + 1] in (0x8B, 0x8D) and (blob[index + 2] & 0xC7) == 0x05:
                disp = int.from_bytes(blob[index + 3:index + 7], "little", signed=True)
                target = ea + index + 7 + disp
                how = "lea" if blob[index + 1] == 0x8D else "mov"
                record["targets"].append({"how": how, "rva": hex(_rva(target))})
                lines.append("      +0x%02x  %s [rip%s] -> %s  %s"
                             % (index, how, "%+d" % disp, hex(_rva(target)),
                                _cstring(ida_bytes.get_qword(target)) or ""))
                index += 7
                continue
            index += 1
        found.append(record)
    data.extend(found)


def main():
    lines, data = [], []
    root = ida_nalt.get_root_filename() or ""
    lines.append("module: %s  imagebase: %s" % (root, hex(_imagebase())))
    lines.append("")

    lines.append("== interface tokens ==")
    for token in WANTED:
        ea = _string_ea(token)
        if ea is None:
            lines.append("%-32s string not in the database" % token)
            continue
        lines.append("%-32s at %s (%s)" % (token, hex(_rva(ea)), _seg_name(ea)))
        for ref in _qword_refs(ea):
            lines.append("   referenced from %s (%s)" % (hex(_rva(ref)), _seg_name(ref) or "?"))
            _window(ref, lines, data)
        lines.append("")

    lines.append("== CreateInterface export ==")
    _export_probe(lines, data)

    if RANGES:
        lines.append("")
        lines.append("== raw ranges ==")
        for start, end in RANGES:
            lines.append("range %s..%s" % (hex(_rva(start)), hex(_rva(end))))
            for ea in range(start, end, 8):
                _window(ea, [], data)
                value = ida_bytes.get_qword(ea)
                lines.append("      %s  %-16s %-8s %s"
                             % (hex(_rva(ea)), hex(value), _kind(value),
                                _cstring(value) or ""))

    folder = os.path.dirname(ida_nalt.get_input_file_path()) or "."
    txt_path = os.path.join(folder, OUT_TXT)
    json_path = os.path.join(folder, OUT_JSON)
    for path in (txt_path, json_path):
        directory = os.path.dirname(path)
        if directory and not os.path.isdir(directory):
            os.makedirs(directory)
    with open(txt_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    with open(json_path, "w", encoding="utf-8") as handle:
        json.dump({"module": root, "windows": data}, handle, indent=2, ensure_ascii=False)

    print("\n".join(lines))
    print("\nwritten: %s" % txt_path)
    print("written: %s" % json_path)


main()
