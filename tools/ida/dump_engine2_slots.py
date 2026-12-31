#!/usr/bin/env python3
"""
cs2-reverse :: dump_engine2_slots.py  (IDA Pro 8.x - 9.x, needs Hex-Rays)
=========================================================================
Writes the body of every vtable slot of the five modelled engine2 interfaces to
one text file, so the slots can be named by reading the code instead of guessing
from strings.

Input : engine2.dll already analysed, same database the registry dump runs on.
Output: data/engine2_slots_pseudocode.txt

    ##### Source2EngineToClient001  vtable 0x5d1338  185 slots
    --- slot 0   rva 0x503b0   shared 26   hints: ---
    <pseudocode>

Hex-Rays is preferred; when it is unavailable or fails on a function, the slot is
written as disassembly so no slot stays empty. Each body is capped at 400 lines.

Read-only: nothing in the database is modified.
"""

import os

import ida_bytes
import ida_funcs
import ida_hexrays
import ida_lines
import ida_nalt
import ida_segment
import idautils
import idaapi

MODULE = "engine2.dll"
OUT = os.path.join("data", "engine2_slots_pseudocode.txt")
MODELED = [
    ("CEngineClient", "Source2EngineToClient001"),
    ("CNetworkClientService", "NetworkClientService_001"),
    ("CGameResourceService", "GameResourceServiceClientV001"),
    ("CEngineServiceMgr", "EngineServiceMgr001"),
    ("CEngineServer", "Source2EngineToServer001"),
]
MAX_LINES = 400
MAX_SLOTS = 200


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


def _is_code(ea):
    return any(start <= ea < end for start, end in _segments(executable=True))


def _is_data(ea):
    return any(start <= ea < end for start, end in _segments(executable=False))


# ------------------------------------------------------- registry, as before

def _registration_sites():
    """lea r8, name / lea rdx, create_fn / lea rcx, node - one per interface."""
    sites, seen = [], set()
    pattern = b"\x4c\x8d\x05"
    for start, end in _segments(executable=True):
        blob = ida_bytes.get_bytes(start, end - start) or b""
        index = blob.find(pattern)
        while index != -1:
            if index + 28 <= len(blob):
                name_ea = start + index + 7 + int.from_bytes(blob[index + 3:index + 7], "little", signed=True)
                token = _read_cstring(name_ea)
                if token and len(token) > 5 and token[-3:].isdigit():
                    window = blob[index + 7:index + 7 + 28]
                    create_fn = _lea_target(window, start + index + 7, b"\x48\x8d\x15")
                    node = _lea_target(window, start + index + 7, b"\x48\x8d\x0d")
                    if _is_code(create_fn) and _is_data(node) and node not in seen:
                        seen.add(node)
                        sites.append({"token": token, "create_fn": create_fn})
            index = blob.find(pattern, index + 3)
    return sites


def _read_cstring(ea, limit=80):
    if not ea or not _is_data(ea):
        return ""
    blob = ida_bytes.get_bytes(ea, limit) or b""
    stop = blob.find(b"\x00")
    if stop <= 5:
        return ""
    text = blob[:stop]
    if not all(0x20 <= c <= 0x7E for c in text):
        return ""
    return text.decode("ascii")


def _lea_target(window, window_ea, opcode):
    pos = window.find(opcode)
    if pos == -1:
        return 0
    return window_ea + pos + 7 + int.from_bytes(window[pos + 3:pos + 7], "little", signed=True)


def _object_from_create_fn(create_fn):
    blob = ida_bytes.get_bytes(create_fn, 64) or b""
    for index in range(len(blob) - 7):
        if blob[index] in (0x48, 0x4C) and blob[index + 1] in (0x8B, 0x8D):
            if (blob[index + 2] & 0xC7) != 0x05:
                continue
            target = create_fn + index + 7 + int.from_bytes(blob[index + 3:index + 7], "little", signed=True)
            if not _is_data(target):
                continue
            return target if blob[index + 1] == 0x8D else ida_bytes.get_qword(target)
    return 0


def _vtable_from_writes(obj_ea):
    for x in idautils.XrefsTo(obj_ea):
        if x.type != 2:
            continue
        start = max(_imagebase(), x.frm - 48)
        blob = ida_bytes.get_bytes(start, x.frm - start + 8) or b""
        for index in range(len(blob) - 7):
            if blob[index] == 0x48 and blob[index + 1] == 0x8D and (blob[index + 2] & 0xC7) == 0x05:
                target = start + index + 7 + int.from_bytes(blob[index + 3:index + 7], "little", signed=True)
                if _is_data(target) and _is_code(ida_bytes.get_qword(target) or 0):
                    return target
    return 0


def _vtable_for(site):
    obj = _object_from_create_fn(site["create_fn"])
    if not obj:
        return 0
    head = ida_bytes.get_qword(obj)
    if _is_data(head):
        return head
    return _vtable_from_writes(obj)


def _slots(vtable):
    targets, ea = [], vtable
    while len(targets) < MAX_SLOTS:
        target = ida_bytes.get_qword(ea)
        if not target or not _is_code(target):
            break
        targets.append(target)
        ea += 8
    return targets


# ------------------------------------------------------------- slot bodies

def _pseudocode(ea, limit=MAX_LINES):
    if ida_hexrays.init_hexrays_plugin():
        try:
            cf = ida_hexrays.decompile(ea)
            if cf is not None:
                lines = [ida_lines.tag_remove(line.line) for line in cf.get_pseudocode()]
                return lines[:limit], "hexrays"
        except Exception:
            pass
    func = ida_funcs.get_func(ea)
    lines = []
    if func is not None:
        for item in idautils.Heads(func.start_ea, func.end_ea):
            text = ida_lines.tag_remove(ida_lines.generate_disasm_line(item, 0) or "")
            lines.append(text)
            if len(lines) >= limit:
                break
    return lines, "disasm"


def main():
    root = ida_nalt.get_root_filename() or ""
    out = ["module %s  imagebase %s" % (root, hex(_imagebase())), ""]
    sites = {site["token"]: site for site in _registration_sites()}
    out.append("registration shims: %d" % len(sites))
    out.append("")

    for cls, token in MODELED:
        site = sites.get(token)
        if site is None:
            out.append("##### %s (%s): shim not found" % (cls, token))
            out.append("")
            continue
        vtable = _vtable_for(site)
        if not vtable:
            out.append("##### %s (%s): vtable not resolved" % (cls, token))
            out.append("")
            continue
        targets = _slots(vtable)
        out.append("##### %s  token %s  vtable 0x%x  %d slots"
                   % (cls, token, _rva(vtable), len(targets)))
        out.append("")

        done = {}
        for index, target in enumerate(targets):
            if target in done:
                out.append("--- slot %d  rva 0x%x  same body as slot %d"
                           % (index, _rva(target), done[target]))
                out.append("")
                continue
            done[target] = index
            lines, how = _pseudocode(target)
            out.append("--- slot %d  rva 0x%x  xrefs %d  [%s]"
                       % (index, _rva(target), len(list(idautils.XrefsTo(target))), how))
            out.extend(lines)
            out.append("")

    text = "\n".join(out)
    folder = os.path.dirname(ida_nalt.get_input_file_path()) or "."
    path = os.path.join(folder, OUT)
    directory = os.path.dirname(path)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    print("slots written: %d lines -> %s" % (len(out), path))


main()
