"""Dump the pointer table around the cursor.

Resolves every qword in the window to an ASCII string, a code address, or a
small numeric field, following up to two pointer hops. Then lists references
into the window so the consumer code can be located.
Read-only: no names, comments or bytes are modified.
"""
import ida_bytes
import ida_funcs
import ida_kernwin
import ida_segment
import ida_xref

WINDOW = 40          # qwords to inspect on each side of the anchor
STR_MAX = 96         # longest string to resolve
HOPS = 2             # pointer hops to follow before giving up
TARGET = None        # None -> current cursor, otherwise e.g. 0x1804E3850


def _seg(ea):
    return ida_segment.getseg(ea)


def _is_code(ea):
    seg = _seg(ea)
    return seg is not None and (seg.perm & ida_segment.SEGPERM_EXEC) != 0


def _is_data(ea):
    seg = _seg(ea)
    return seg is not None and (seg.perm & ida_segment.SEGPERM_EXEC) == 0


def _string_at(ea):
    if _seg(ea) is None:
        return None
    out = bytearray()
    for i in range(STR_MAX):
        b = ida_bytes.get_byte(ea + i)
        if b == 0:
            break
        if not 0x20 <= b < 0x7F:
            return None
        out.append(b)
    if len(out) < 2:
        return None
    return out.decode("ascii", "replace")


def _fn_name(ea):
    func = ida_funcs.get_func(ea)
    if func is None:
        return "sub?"
    try:
        return ida_funcs.get_func_name(func.start_ea) or "sub_%X" % func.start_ea
    except Exception:
        return "sub_%X" % func.start_ea


def _describe(value, depth=0):
    if value == 0:
        return "<null>"
    if _is_code(value):
        return "CODE %s (%X)" % (_fn_name(value), value)
    if not _is_data(value):
        return "num  lo=%X hi=%X" % (value & 0xFFFFFFFF, value >> 32)
    text = _string_at(value)
    if text is not None:
        return repr(text)
    if depth < HOPS:
        nxt = ida_bytes.get_qword(value)
        if nxt and nxt != value:
            return "*%X -> %s" % (value, _describe(nxt, depth + 1))
    return "data %X" % value


def _xrefs_to(ea):
    out = []
    xb = ida_xref.xrefblk_t()
    if not xb.first_to(ea, ida_xref.XREF_ALL):
        return out
    while True:
        out.append((xb.frm, xb.iscode))
        if not xb.next_to():
            break
    return out


def main():
    anchor = TARGET if TARGET is not None else ida_kernwin.get_screen_ea()
    anchor &= ~7
    print("window: %X .. %X   (%d qwords)"
          % (anchor - WINDOW * 8, anchor + WINDOW * 8, WINDOW * 2 + 1))
    print("%-18s %-18s %s" % ("slot", "value", "meaning"))
    print("-" * 104)

    for i in range(-WINDOW, WINDOW + 1):
        slot = anchor + i * 8
        value = ida_bytes.get_qword(slot)
        mark = " <<<" if slot == anchor else ""
        print("%016X   %016X   %s%s" % (slot, value, _describe(value), mark))

    print("")
    print("references into window:")
    found = False
    for i in range(-WINDOW, WINDOW + 1):
        slot = anchor + i * 8
        for frm, is_code in _xrefs_to(slot):
            found = True
            if is_code:
                print("  %016X <- CODE %016X  %s" % (slot, frm, _fn_name(frm)))
            else:
                inside = " (in code)" if _is_code(frm) else ""
                print("  %016X <- data %016X  %s%s"
                      % (slot, frm, _describe(ida_bytes.get_qword(frm)), inside))
    if not found:
        print("  none")


main()
