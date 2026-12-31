"""Read-only probe for engine2.dll: why the InterfaceReg chain looks empty.

Answers four questions, in order:
  1. What does s_pInterfaceRegs actually contain in the file image?
  2. Who reads/writes that global (xrefs) - runtime init or static chain?
  3. Are there any qwords pointing at the interface token strings at all?
  4. Do node-shaped triples (code ptr, ro ptr, data/0 ptr) exist in the image?

Run in IDA:  File > Script file, pick this file. Console output only.
"""
import idaapi
import ida_bytes
import ida_funcs
import ida_segment
import idautils
import idc

BASE = idaapi.get_imagebase()
EXPORT = "CreateInterface"
GLOBAL_RVA = 0x72baf8          # mov r9, [rip+0x3243c1] in the export prologue
TOKENS = {
    "Source2EngineToClient001": 0x5d1a10,
    "Source2EngineToServer001": 0x5d8960,
    "Source2EngineToClientStringTable001": 0x5d7178,
    "Source2EngineToServerStringTable001": 0x5dc710,
    "NetworkClientService_001": 0x5f0698,
    "GameResourceServiceClientV001": 0x608ef0,
    "GameResourceServiceServerV001": 0x608ed0,
    "EngineServiceMgr001": 0x617620,
}


def rva(ea):
    return ea - BASE


def seg_of(ea):
    return ida_segment.getseg(ea)


def seg_name(ea):
    seg = seg_of(ea)
    return ida_segment.get_segm_name(seg) if seg else "-"


def is_exec(ea):
    seg = seg_of(ea)
    return bool(seg) and bool(seg.perm & ida_segment.SEGPERM_EXEC)


def is_data(ea):
    seg = seg_of(ea)
    return bool(seg) and not bool(seg.perm & ida_segment.SEGPERM_EXEC)


def segments():
    for ea in idautils.Segments():
        seg = ida_segment.getseg(ea)
        print("  %-10s %016X - %016X  perm %o  %6d bytes"
              % (ida_segment.get_segm_name(seg), seg.start_ea, seg.end_ea,
                 seg.perm, seg.end_ea - seg.start_ea))


def head_of_export():
    ea = idaapi.get_name_ea(idaapi.BADADDR, EXPORT)
    if ea == idaapi.BADADDR:
        print("  export %s: not found" % EXPORT)
        return
    func = ida_funcs.get_func(ea)
    start = func.start_ea if func else ea
    blob = ida_bytes.get_bytes(start, 48) or b""
    print("  export %s at %s (func start %s, %s) %d bytes"
          % (EXPORT, hex(ea), hex(start), seg_name(start), len(blob)))
    print("  prologue: %s" % blob.hex(" "))
    g = BASE + GLOBAL_RVA
    value = ida_bytes.get_qword(g)
    print("  global %s (%s) qword = %s  -> %s"
          % (hex(g), seg_name(g), hex(value),
             (seg_name(value) + " rva " + hex(rva(value))) if is_data(value) else "not a data pointer"))
    return start, g


def xrefs_to_global(g):
    print("\n2. xrefs to the global %s" % hex(g))
    rows = list(idautils.XrefsTo(g))
    if not rows:
        print("  none")
        return
    for x in rows[:24]:
        fname = ida_funcs.get_func_name(x.frm) or "-"
        before = ida_bytes.get_bytes(x.frm - 16, 16) or b""
        after = ida_bytes.get_bytes(x.frm, 16) or b""
        print("  %s  type %d  in %s\n      before %s\n      at     %s"
              % (hex(x.frm), x.type, fname, before.hex(" "), after.hex(" ")))
    if len(rows) > 24:
        print("  ... %d more" % (len(rows) - 24))


def token_refs():
    print("\n3. qwords pointing at interface token strings")
    targets = {}
    for name, r in TOKENS.items():
        ea = BASE + r
        text = ida_bytes.get_strlit_contents(ea, -1, idc.STRTYPE_C) or b""
        print("  %-38s %s  %r" % (name, hex(ea), text[:48]))
        targets[ea] = name
        targets[r] = name  # base-less copy, seen elsewhere in this build

    hits = 0
    for sea in idautils.Segments():
        seg = ida_segment.getseg(sea)
        if seg.perm & ida_segment.SEGPERM_EXEC:
            continue
        for ea in range(seg.start_ea, seg.end_ea - 8, 8):
            q = ida_bytes.get_qword(ea)
            if q in targets:
                hits += 1
                prev = ida_bytes.get_qword(ea - 8) if ea - 8 >= seg.start_ea else 0
                print("  hit %s (%s rva %s) -> %-38s create_fn %s (%s)"
                      % (hex(ea), seg_name(ea), hex(rva(ea)), targets[q],
                         hex(prev), seg_name(prev) if prev else "-"))
    if not hits:
        print("  none")


def node_shapes():
    print("\n4. node-shaped triples (code ptr, ro ptr, data/0 ptr) on 0x18 stride")
    hits = 0
    for sea in idautils.Segments():
        seg = ida_segment.getseg(sea)
        if seg.perm & ida_segment.SEGPERM_EXEC:
            continue
        for ea in range(seg.start_ea, seg.end_ea - 0x18, 8):
            f = ida_bytes.get_qword(ea)
            n = ida_bytes.get_qword(ea + 8)
            nx = ida_bytes.get_qword(ea + 0x10)
            if not is_exec(f) or not is_data(n):
                continue
            text = ida_bytes.get_strlit_contents(n, -1, idc.STRTYPE_C) or b""
            if len(text) < 6 or not text[:1].isalpha():
                continue
            if nx and not is_data(nx):
                continue
            hits += 1
            print("  %s (%s rva %s)  fn %s  name %r  next %s"
                  % (hex(ea), seg_name(ea), hex(rva(ea)), hex(f), text[:48],
                     hex(nx) if nx else "0"))
            if hits >= 40:
                print("  ... truncated at 40")
                return


print("module imagebase %s" % hex(BASE))

print("\n0. segments")
segments()

print("\n1. s_pInterfaceRegs in the file image")
res = head_of_export()

if res:
    start, g = res
    xrefs_to_global(g)

token_refs()
node_shapes()
print("\ndone")
