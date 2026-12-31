#!/usr/bin/env python3
"""
cs2-reverse :: dump_server_slots.py  (IDA Pro 8.x - 9.x, needs Hex-Rays)
=========================================================================
engine2's CEngineServer is a facade: 75 of its 123 slots reach one object and 14
dispatch through that object's vtable by a fixed offset. The object does not live
in engine2 (its largest offset is 3008, i.e. slot 376, and no engine2 vtable has
more than 185 entries), so the names have to come from the module that owns it.

This script opens that module (server.dll) and writes three files:

  data/server_interfaces.txt          every CreateInterface registration: token,
                                      vtable RVA, slot count - the same registry
                                      read that tools/ida/dump_engine2_vtables.py
                                      does for engine2
  data/server_slots_pseudocode.txt    one Hex-Rays body per slot of every
                                      registered interface, in the format the
                                      engine2 slot headers were written from
  data/server_offset_map.txt          the slots behind the offsets engine2
                                      actually calls (ENGINE2_OFFSETS below), so a
                                      forward like "qword_1809B0110[160]" can be
                                      given the name of what it lands on

Input : the module already analysed in IDA, Hex-Rays preferred but not required.
Output: the three files next to the binary's database, data/ subfolder.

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

OUT_INTERFACES = os.path.join("data", "server_interfaces.txt")
OUT_SLOTS = os.path.join("data", "server_slots_pseudocode.txt")
OUT_OFFSETS = os.path.join("data", "server_offset_map.txt")

MAX_LINES = 400          # per slot, same cap as the engine2 dump
MAX_SLOTS = 512          # a vtable longer than this is not an interface
LARGE_VTABLE = 64        # a run of this many code pointers is worth reporting

# The vtable offsets engine2's CEngineServer really dispatches through. Collected
# from the 14 slots whose body is a call of the form
# (*(... **)(*(_QWORD *)qword_1809B0110 + N))(qword_1809B0110). Field reads on the
# same object - +616, +624, +1856, +3008 and friends - are not slots and are not
# in this list, which is why it is short.
ENGINE2_OFFSETS = [56, 96, 152, 160, 176, 256, 264, 272, 312, 408, 416, 440, 512, 536]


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


def _read_cstring(ea, limit=96):
    if not ea or not _is_data(ea):
        return ""
    blob = ida_bytes.get_bytes(ea, limit) or b""
    stop = blob.find(b"\x00")
    if stop <= 4:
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


# ------------------------------------------------------------ registration
def _registration_sites():
    """lea r8, token / lea rdx, create_fn / lea rcx, node - the InterfaceReg ctor.

    Same scan tools/ida/dump_engine2_slots.py uses; the ctor stores m_pName first
    and m_CreateFn second, which the byte check in tools/win/verify_engine2.py
    confirms for engine2 and which this relies on for the sibling module.
    """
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
                        sites.append({"token": token, "create_fn": create_fn,
                                      "node": node, "shim": start + index})
            index = blob.find(pattern, index + 3)
    return sites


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
    if obj:
        head = ida_bytes.get_qword(obj)
        if _is_data(head):
            return head
        found = _vtable_from_writes(obj)
        if found:
            return found
    # create_fn may be "lea rax, object / ret" with the vtable stored by the ctor
    return _vtable_from_writes(site["node"])


def _slots(vtable):
    targets, ea = [], vtable
    while len(targets) < MAX_SLOTS:
        target = ida_bytes.get_qword(ea)
        if not target or not _is_code(target):
            break
        targets.append(target)
        ea += 8
    return targets


# ------------------------------------------------------- vtables not registered
def _large_vtables():
    """Runs of code pointers that no CreateInterface token covers.

    The object behind engine2's qword_1809B0110 is one of these: it is created by
    the engine, not registered by name, and it is bigger than any registered
    interface.
    """
    runs = []
    for start, end in _segments(executable=False):
        ea = start
        while ea < end - 8:
            count, cursor = 0, ea
            while cursor < end - 8:
                target = ida_bytes.get_qword(cursor)
                if not target or not _is_code(target):
                    break
                count += 1
                cursor += 8
            if count >= LARGE_VTABLE:
                runs.append((ea, count))
                ea = cursor
            else:
                ea += 8
    return runs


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


def _write(folder, name, lines):
    path = os.path.join(folder, name)
    directory = os.path.dirname(path)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
    return path


def main():
    root = ida_nalt.get_root_filename() or ""
    folder = os.path.dirname(ida_nalt.get_input_file_path()) or "."

    sites = _registration_sites()
    resolved = []
    for site in sites:
        vtable = _vtable_for(site)
        targets = _slots(vtable) if vtable else []
        resolved.append((site, vtable, targets))

    interfaces = ["module %s  imagebase 0x%x" % (root, _imagebase()),
                  "CreateInterface registrations: %d" % len(sites), ""]
    for site, vtable, targets in resolved:
        interfaces.append("%-44s vtable %-10s slots %s"
                          % (site["token"],
                             ("0x%x" % _rva(vtable)) if vtable else "-",
                             len(targets) if targets else "-"))
    held_back = [row for row in resolved if not row[2]]
    if held_back:
        interfaces.append("")
        interfaces.append("unresolved: %d" % len(held_back))
        for site, _vtable, _targets in held_back:
            interfaces.append("  %-44s create_fn 0x%x node 0x%x shim 0x%x"
                              % (site["token"], _rva(site["create_fn"]),
                                 _rva(site["node"]), _rva(site["shim"])))

    extra = _large_vtables()
    interfaces.append("")
    interfaces.append("runs of %d+ code pointers: %d" % (LARGE_VTABLE, len(extra)))
    interfaces.append("These are only candidates: a run is a vtable when the object it")
    interfaces.append("belongs to is constructed with it, and engine2's server global is")
    interfaces.append("not one of them - it lands inside Source2Server001 (see the dump).")
    for vtable, count in sorted(extra, key=lambda row: -row[1])[:10]:
        interfaces.append("  0x%-10x %d entries" % (_rva(vtable), count))

    slots = ["module %s  imagebase 0x%x" % (root, _imagebase()), ""]
    for site, vtable, targets in resolved:
        if not targets:
            slots.append("##### %s: vtable not resolved" % site["token"])
            slots.append("")
            continue
        slots.append("##### %s  vtable 0x%x  %d slots" % (site["token"], _rva(vtable), len(targets)))
        slots.append("")
        done = {}
        for index, target in enumerate(targets):
            if target in done:
                slots.append("--- slot %d  rva 0x%x  same body as slot %d"
                             % (index, _rva(target), done[target]))
                slots.append("")
                continue
            done[target] = index
            lines, how = _pseudocode(target)
            slots.append("--- slot %d  rva 0x%x  xrefs %d  [%s]"
                         % (index, _rva(target), len(list(idautils.XrefsTo(target))), how))
            slots.extend(lines)
            slots.append("")

    offsets = ["module %s  imagebase 0x%x" % (root, _imagebase()),
               "slots behind the vtable offsets engine2 forwards through", ""]
    for site, vtable, targets in resolved:
        if not targets:
            continue
        used = [offset for offset in ENGINE2_OFFSETS
                if offset % 8 == 0 and offset // 8 < len(targets)]
        if not used:
            continue
        offsets.append("### %s, vtable 0x%x, %d slots" % (site["token"], _rva(vtable), len(targets)))
        offsets.append("")
        for offset in used:
            index = offset // 8
            target = targets[index]
            lines, how = _pseudocode(target)
            offsets.append("--- offset 0x%-4x slot %-3d  rva 0x%x  xrefs %d  [%s]"
                           % (offset, index, _rva(target), len(list(idautils.XrefsTo(target))), how))
            offsets.extend(lines)
            offsets.append("")

    written = [
        _write(folder, OUT_INTERFACES, interfaces),
        _write(folder, OUT_SLOTS, slots),
        _write(folder, OUT_OFFSETS, offsets),
    ]
    for path in written:
        print("written -> %s" % path)
    print("interfaces: %d resolved, %d not" % (len(resolved) - len(held_back), len(held_back)))
    print("extra code-pointer tables: %d" % len(extra))


main()
