#!/usr/bin/env python3
"""
cs2-reverse :: dump_engine2_vtables.py  (IDA Pro 7.x - 9.x)
===========================================================
Dumps the vtable of every interface registered through engine2!CreateInterface,
and in particular the five classes we care about (CEngineClient and friends).

How the registry actually works in build 27459479
-------------------------------------------------
`s_pInterfaceRegs` (0x72baf8) and the node array (0x72b0e8+) are filled at load
time, so the file image holds no pointers: the global reads 0xFFFFFFFFFFFFFFFF
and every node slot is FF. Walking the chain from the global therefore finds
nothing, which is what earlier versions tripped over.

What IS in the image is one static registration shim per interface:

    lea  r8,  [rip + ...]        ; "Source2EngineToClient001"  -> m_pName
    lea  rdx, [rip + ...]        ; create_fn (code)            -> m_CreateFn
    lea  rcx, [rip + ...]        ; node slot in .data          -> this
    jmp  InterfaceReg::InterfaceReg      @0x180407710

and the constructor is the classic one:

    48 89 11                 mov [rcx],    rdx      ; m_CreateFn = rdx
    4C 89 41 08              mov [rcx+8],  r8       ; m_pName    = r8
    48 8B 05 ..              mov rax, [s_pInterfaceRegs]
    48 89 41 10              mov [rcx+0x10], rax    ; m_pNext   = s_pInterfaceRegs
    48 8B C1                 mov rax, rcx
    48 89 0D ..              mov [s_pInterfaceRegs], rcx

CreateInterface itself confirms the layout: `mov rax,[r9+8]` then a byte-wise
name compare. So this script finds the shims by their lea-triple, which is
unique in the module, and never depends on runtime-initialised memory.

From create_fn the object comes as `lea rax,[obj]` (or `mov rax,[obj]`), and the
object's first qword is the vtable. Slots are dumped until the first entry that
is not code.

Output
------
    data/engine2_vtables.json     (next to the database)

    {
      "module": "engine2.dll", "imagebase": "0x180000000",
      "registry_global_rva": "0x72baf8", "ctor_rva": "0x407710",
      "nodes_found": 60, "tokens": [...],
      "interfaces": [                      # all 34 shims, resolved or not
         {"token": "...", "create_fn_rva": "...", "node_rva": "...",
          "object_rva": "...", "vtable_rva": "...", "vtable_from": "instance[0]",
          "slot_count": 185, "stop": {"next_qword": "...", "kind": "..."},
          "slots": [{"slot": 0, "rva": "0x...", "name": "",
                     "xrefs": 44,              # how many xrefs point at the function
                     "purecall": false,        # pure-virtual stub
                     "shared": 26,             # interfaces using this same function
                     "also_in": ["..."],       # which ones
                     "assert_names": ["..."],  # Class::Method spelled out by its literals
                     "strings": ["..."]}]}],   # literals the function refers to
      "classes": [...]                     # the five modelled ones, same records
    }

Read-only: no names, comments or bytes are modified.

Usage
-----
    Open engine2.dll, File > Script file... -> tools/ida/dump_engine2_vtables.py
"""

import json
import os
import re
import struct

import ida_bytes
import ida_funcs
import idc
import ida_nalt
import ida_segment
import idautils
import idaapi

MODULE = "engine2.dll"
EXPORT_NAMES = ["CreateInterface"]
WANTED = [
    ("CEngineClient", "Source2EngineToClient"),
    ("CNetworkClientService", "NetworkClientService"),
    ("CGameResourceService", "GameResourceServiceClient"),
    ("CEngineServiceMgr", "EngineServiceMgr"),
    ("CEngineServer", "Source2EngineToServer"),
]
DOC_SLOTS = {
    "Source2EngineToClient": 185,
    "NetworkClientService": 64,
    "GameResourceServiceClient": 182,
    "EngineServiceMgr": 249,
    "Source2EngineToServer": 149,
}
OUT = os.path.join("data", "engine2_vtables.json")
MAX_SLOTS = 400
PROLOGUE = 64
NAME_MAX = 80
TOKEN_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{4,62}[0-9]{3}$")

LEA_TRIPLE = (b"\x4c\x8d\x05", b"\x48\x8d\x15", b"\x48\x8d\x0d")  # r8, rdx, rcx
WINDOW = 28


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


def _is_code(ea):
    if not ea:
        return False
    return any(start <= ea < end for start, end in _segments(executable=True))


def _is_data(ea):
    if not ea:
        return False
    return any(start <= ea < end for start, end in _segments(executable=False))


def _read_cstring(ea, limit=NAME_MAX):
    if not ea or not _is_data(ea):
        return ""
    blob = ida_bytes.get_bytes(ea, limit)
    if not blob:
        return ""
    stop = blob.find(b"\x00")
    if stop <= 0:
        return ""
    text = blob[:stop]
    if not all(0x20 <= byte <= 0x7E for byte in text):
        return ""
    return text.decode("ascii")


def _classify(ea):
    if ea == 0:
        return "zero"
    if _is_code(ea):
        return "code"
    if _is_data(ea):
        return "data"
    return "unreadable"


def _rip_at(ea, opcode_len=3):
    """Target of a rip-relative operand that starts at `ea`."""
    raw = ida_bytes.get_bytes(ea + opcode_len, 4)
    if not raw or len(raw) < 4:
        return 0
    disp = struct.unpack("<i", raw)[0]
    return ea + opcode_len + 4 + disp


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


# ------------------------------------------------- locate registry + ctor

def _registry_global():
    """s_pInterfaceRegs, from the first rip-referenced data operand of the export."""
    for name in EXPORT_NAMES:
        ea = idaapi.get_name_ea(idaapi.BADADDR, name)
        if ea == idaapi.BADADDR:
            continue
        func = ida_funcs.get_func(ea)
        if func is not None:
            ea = func.start_ea
        blob = ida_bytes.get_bytes(ea, PROLOGUE) or b""
        for index in range(len(blob) - 7):
            if (blob[index] in (0x48, 0x4C) and blob[index + 1] in (0x8B, 0x8D)
                    and (blob[index + 2] & 0xC7) == 0x05):
                target = _rip_at(ea + index)
                if _is_data(target):
                    return ea, target
    return 0, 0


def _ctor_from_global(global_ea):
    """The function that stores into s_pInterfaceRegs is InterfaceReg::InterfaceReg."""
    if not global_ea:
        return 0
    for start, end in _segments(executable=True):
        blob = ida_bytes.get_bytes(start, end - start) or b""
        for opcode in (b"\x48\x89\x0d", b"\x4c\x89\x0d"):
            pos = blob.find(opcode)
            while pos != -1:
                if _rip_at(start + pos) == global_ea:
                    site = start + pos
                    func = ida_funcs.get_func(site)
                    if func is not None:
                        return func.start_ea
                    back = ida_bytes.get_bytes(site - 24, 24) or b""
                    pad = back.rfind(b"\xcc")
                    return site - (len(back) - pad) if pad >= 0 else site
                pos = blob.find(opcode, pos + 1)
    return 0


# ------------------------------------------- registration shims in .text

def _registration_sites():
    """Every `lea r8, name / lea rdx, create_fn / lea rcx, node` triple."""
    sites, seen = [], set()
    for start, end in _segments(executable=True):
        blob = ida_bytes.get_bytes(start, end - start) or b""
        index = blob.find(LEA_TRIPLE[0])
        while index != -1:
            if index + WINDOW <= len(blob):
                site = start + index
                name_ea = start + index + 7 + struct.unpack("<i", blob[index + 3:index + 7])[0]
                token = _read_cstring(name_ea)
                if token and TOKEN_RE.match(token):
                    window = blob[index + 7:index + 7 + WINDOW]
                    create_fn = _find_lea_target(window, start + index + 7, LEA_TRIPLE[1])
                    node = _find_lea_target(window, start + index + 7, LEA_TRIPLE[2])
                    if _is_code(create_fn) and _is_data(node) and node not in seen:
                        seen.add(node)
                        sites.append({"site_rva": hex(_rva(site)), "token": token,
                                      "name_ea": name_ea, "create_fn": create_fn,
                                      "node": node, "node_rva": hex(_rva(node))})
            index = blob.find(LEA_TRIPLE[0], index + 3)
    return sites


def _find_lea_target(window, window_ea, opcode):
    pos = window.find(opcode)
    if pos == -1:
        return 0
    disp = struct.unpack("<i", window[pos + 3:pos + 7])[0]
    return window_ea + pos + 7 + disp


# ------------------------------------------------ object from create_fn

def _object_from_create_fn(create_fn):
    """create_fn returns the singleton: lea rax,[obj] or mov rax,[obj]."""
    blob = ida_bytes.get_bytes(create_fn, PROLOGUE) or b""
    for index in range(len(blob) - 7):
        if blob[index] in (0x48, 0x4C) and blob[index + 1] in (0x8B, 0x8D, 0xB8):
            if blob[index + 1] == 0xB8:
                imm = int.from_bytes(blob[index + 2:index + 10], "little")
                if _is_data(imm):
                    return imm, "mov_imm64"
                continue
            if (blob[index + 2] & 0xC7) != 0x05:
                continue
            target = _rip_at(create_fn + index)
            if not _is_data(target):
                continue
            if blob[index + 1] == 0x8D:
                return target, "lea_rip"
            return ida_bytes.get_qword(target), "mov_rip"
    return 0, ""


def _vtable_from_writes(obj_ea):
    """Instance lives in uninitialised .data: its vtable pointer is stored by a
    static initialiser as `lea rax,[vtable]; mov [instance], rax`."""
    found = []
    for x in idautils.XrefsTo(obj_ea):
        if x.type != 2:                       # dr_W
            continue
        start = max(_imagebase(), x.frm - 48)
        blob = ida_bytes.get_bytes(start, x.frm - start + 8) or b""
        for index in range(len(blob) - 7):
            if blob[index] == 0x48 and blob[index + 1] == 0x8D and (blob[index + 2] & 0xC7) == 0x05:
                target = _rip_at(start + index)
                if not _is_data(target):
                    continue
                if _is_code(ida_bytes.get_qword(target) or 0):
                    found.append((target, hex(_rva(x.frm))))
    return found


# ------------------------------------------------- naming hints for a slot

_STR_CACHE = {}
_STRINGS = None
_ASSERT_NAMES = None
ASSERT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]{2,60})::([A-Za-z_][A-Za-z0-9_]{2,60})")


def _string_index():
    """Every string IDA knows about: ea -> text. Flags are unreliable here."""
    global _STRINGS
    if _STRINGS is None:
        _STRINGS = {}
        for item in idautils.Strings():
            try:
                _STRINGS[int(item.ea)] = str(item)
            except Exception:
                continue
    return _STRINGS


def _assert_name_index():
    """Class::Method literals mapped to the functions that reference them.

    Engine asserts spell the method out ("IEngineClient::RecordDemoCustomData():
    Not recording a demo."), so they name slots for free."""
    global _ASSERT_NAMES
    if _ASSERT_NAMES is None:
        _ASSERT_NAMES = {}
        for ea, text in _string_index().items():
            match = ASSERT_RE.match(text)
            if not match:
                continue
            label = "%s::%s" % (match.group(1), match.group(2))
            for ref in idautils.XrefsTo(ea):
                func = ida_funcs.get_func(ref.frm)
                if func is None:
                    continue
                _ASSERT_NAMES.setdefault(func.start_ea, set()).add(label)
    return _ASSERT_NAMES


def _assert_name(target):
    names = _assert_name_index().get(target)
    return sorted(names)[:3] if names else []


def _function_strings(target, max_strings=8, max_heads=800):
    """String literals the function refers to - the cheapest naming hint there is."""
    if target in _STR_CACHE:
        return _STR_CACHE[target]
    index = _string_index()
    found = []
    func = ida_funcs.get_func(target)
    if func is not None:
        for ea in idautils.Heads(func.start_ea, func.end_ea):
            for ref in idautils.XrefsFrom(ea, 0):
                text = index.get(int(ref.to))
                if not text or len(text) < 4 or text in found:
                    continue
                found.append(text[:60])
                if len(found) >= max_strings:
                    break
            if len(found) >= max_strings:
                break
            max_heads -= 1
            if max_heads <= 0:
                break
    _STR_CACHE[target] = found
    return found


# ---------------------------------------------------------------- slot scan

def _dump_slots(vtable_ea):
    slots, ea = [], vtable_ea
    while True:
        if len(slots) >= MAX_SLOTS:
            return slots, {"next_qword": "", "kind": "code"}
        target = ida_bytes.get_qword(ea)
        if target is None:
            return slots, {"next_qword": "", "kind": "unreadable"}
        kind = _classify(target)
        if kind != "code":
            return slots, {"next_qword": hex(target), "kind": kind}
        name = ida_funcs.get_func_name(target) or ""
        if name.startswith(("sub_", "nullsub_", "unknown_")):
            name = ""
        slots.append({"slot": len(slots), "rva": hex(_rva(target)), "name": name,
                      "xrefs": len(list(idautils.XrefsTo(target))),
                      "purecall": "purecall" in name.lower(),
                      "assert_names": _assert_name(target),
                      "strings": _function_strings(target)})
        ea += 8


# ---------------------------------------------------------------- RTTI check

def _rtti_tables(class_name):
    name_ea = _string_ea(".?AV" + class_name + "@@")
    if name_ea is None:
        return []
    td_rva = _rva(name_ea - 0x10) & 0xFFFFFFFF
    tables = []
    for start, end in _segments(executable=False):
        blob = ida_bytes.get_bytes(start, end - start)
        if not blob:
            continue
        pos = blob.find(td_rva.to_bytes(4, "little"))
        while pos != -1:
            col_ea = start + pos - 12
            if col_ea >= _imagebase() and ida_bytes.get_dword(col_ea) == 1:
                tables.extend(ea + 8 for ea in _qword_refs(col_ea, limit=16))
            pos = blob.find(td_rva.to_bytes(4, "little"), pos + 1)
    return sorted(set(tables))


# ---------------------------------------------------------------- resolve

def _resolve_interface(site):
    """shim -> create_fn -> singleton -> vtable -> slots, one interface."""
    create_fn = site["create_fn"]
    record = {"token": site["token"], "node_rva": site["node_rva"],
              "create_fn_rva": hex(_rva(create_fn)), "shim_rva": site["site_rva"],
              "create_fn_bytes": (ida_bytes.get_bytes(create_fn, 16) or b"").hex(" ")}
    obj_ea, how = _object_from_create_fn(create_fn)
    record["create_fn_shape"] = how
    vptr, source = 0, ""
    if obj_ea:
        record["object_rva"] = hex(_rva(obj_ea))
        head = ida_bytes.get_qword(obj_ea)
        if _is_data(head):
            vptr, source = head, "instance[0]"
        else:
            candidates = _vtable_from_writes(obj_ea)
            if candidates:
                vptr, source = candidates[0][0], "init write @" + candidates[0][1]
            else:
                record["error"] = "instance head %s is not a data pointer" % hex(head or 0)
    else:
        record["error"] = "create_fn shape %r" % how

    if vptr and _is_data(vptr):
        record["vtable_rva"] = hex(_rva(vptr))
        record["vtable_from"] = source
        slots, stop = _dump_slots(vptr)
        record.update({"slot_count": len(slots), "stop": stop, "slots": slots})
    elif "error" not in record:
        record["error"] = "vtable %s is not a data pointer" % hex(vptr or 0)
    return record


# ---------------------------------------------------------------- driver

def main():
    root = ida_nalt.get_root_filename() or ""
    lines = ["module: %s  imagebase: %s" % (root, hex(_imagebase()))]

    export_ea, global_ea = _registry_global()
    ctor_ea = _ctor_from_global(global_ea)
    lines.append("export %s @ %s  s_pInterfaceRegs %s (%s, value in file %s)"
                 % (EXPORT_NAMES[0], hex(_rva(export_ea)), hex(_rva(global_ea)),
                    _classify(global_ea), hex(ida_bytes.get_qword(global_ea) or 0)))
    lines.append("InterfaceReg::InterfaceReg @ %s" % hex(_rva(ctor_ea)))

    lines.append("string index: %d literals" % len(_string_index()))
    sites = _registration_sites()
    lines.append("registration shims found: %d" % len(sites))
    nodes = {site["token"]: site for site in sites}
    for site in sites:
        lines.append("   %-38s create_fn %-8s node %-8s shim %s"
                     % (site["token"], hex(_rva(site["create_fn"])),
                        site["node_rva"], site["site_rva"]))

    out = {"module": root, "imagebase": hex(_imagebase()),
           "registry_global_rva": hex(_rva(global_ea)) if global_ea else "",
           "ctor_rva": hex(_rva(ctor_ea)) if ctor_ea else "",
           "nodes_found": len(sites),
           "tokens": [site["token"] for site in sites],
           "classes": []}

    out["interfaces"] = [_resolve_interface(site) for site in sites]

    # a slot reused by several interfaces is a base-class method, not a class one
    usage = {}
    for item in out["interfaces"]:
        for slot in item.get("slots", []):
            owners = usage.setdefault(slot["rva"], [])
            if item["token"] not in owners:   # a vtable can repeat the same function
                owners.append(item["token"])
    named = sum(1 for item in out["interfaces"] for slot in item.get("slots", [])
                if slot.get("assert_names"))
    lines.append("assert-named slots: %d" % named)
    for item in out["interfaces"]:
        for slot in item.get("slots", []):
            owners = usage[slot["rva"]]
            slot["shared"] = len(owners)
            if len(owners) > 1:
                slot["also_in"] = [token for token in owners if token != item["token"]]
    for item in out["interfaces"]:
        dupes = sum(1 for slot in item.get("slots", []) if slot.get("shared", 1) > 1)
        pures = sum(1 for slot in item.get("slots", []) if slot.get("purecall"))
        hints = sum(1 for slot in item.get("slots", []) if slot.get("strings"))
        lines.append("   %-38s create_fn %-8s object %-8s vtable %-8s slots %-4s shared %-3d pure %d hints %d"
                     % (item["token"], item["create_fn_rva"], item.get("object_rva", "-"),
                        item.get("vtable_rva", "-"), item.get("slot_count", item.get("error")),
                        dupes, pures, hints))

    resolved = {item["token"]: item for item in out["interfaces"]}
    for class_name, wanted in WANTED:
        record = {"class": class_name, "wanted_token": wanted}
        match = next((site for token, site in nodes.items() if wanted in token), None)
        if match is None:
            record["error"] = "no registration shim matching %r" % wanted
            out["classes"].append(record)
            lines.append("\n%-24s ERROR: %s" % (class_name, record["error"]))
            continue

        record.update({key: value for key, value in
                       resolved[match["token"]].items() if key != "token"})
        record["token"] = match["token"]
        record["doc_slot_count"] = next((v for key, v in DOC_SLOTS.items() if key in match["token"]), 0)
        rtti = _rtti_tables(class_name)
        record["rtti_vtables"] = [hex(_rva(ea)) for ea in rtti]
        if rtti:
            record["rtti_slot_count"] = len(_dump_slots(rtti[0])[0])
        record["rtti_matches_object"] = bool(rtti) and record.get("vtable_rva") == hex(_rva(rtti[0]))

        out["classes"].append(record)
        lines.append("\n%-24s %s  (create_fn %s, shim %s)"
                     % (class_name, match["token"], record["create_fn_rva"], match["site_rva"]))
        lines.append("   create_fn: %s" % record["create_fn_bytes"])
        if "error" in record:
            lines.append("   ERROR: %s" % record["error"])
            if record.get("write_candidates"):
                lines.append("   writes: %s" % ", ".join(record["write_candidates"][:4]))
            if record.get("object_bytes"):
                lines.append("   object bytes: %s" % record["object_bytes"])
        else:
            flag = ""
            if record["doc_slot_count"] and record["slot_count"] != record["doc_slot_count"]:
                flag = "   [!] docs/20 says %d" % record["doc_slot_count"]
            lines.append("   object %s (%s) -> vtable %s  [%s]"
                         % (record["object_rva"], record["create_fn_shape"],
                            record["vtable_rva"],
                            record.get("vtable_from", "?")))
            lines.append("   slots %d   stop %s (%s)%s"
                         % (record["slot_count"], record["stop"]["next_qword"],
                            record["stop"]["kind"], flag))
        if rtti:
            lines.append("   RTTI candidates: %s   same as object: %s"
                         % (", ".join("%s (%d slots)" % (hex(_rva(ea)),
                                                         len(_dump_slots(ea)[0]))
                                      for ea in rtti[:4]),
                            record["rtti_matches_object"]))

    print("\n".join(lines))

    folder = os.path.dirname(ida_nalt.get_input_file_path()) or "."
    path = os.path.join(folder, OUT)
    directory = os.path.dirname(path)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(out, handle, indent=2, ensure_ascii=False)
    print("\nwritten: %s" % path)


main()
