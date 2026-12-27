"""Locate ANTLR-generated token and rule name tables.

ANTLR3 emits two static arrays of string pointers: tokenNames[] (starting with
"<invalid>", "<EOR>", "<DOWN>", "<UP>", then T__N entries) and ruleNames[]
(the grammar rule names). This script finds the anchor strings, then walks the
pointer array each one belongs to and prints it in order.
Read-only: nothing is renamed or commented.
"""
import ida_bytes
import ida_kernwin
import ida_segment
import ida_xref
import idautils

MARKERS = ("<invalid>", "<EOR>", "<DOWN>", "<UP>", "T__40", "Tokens", "mTokens")
MAX_ENTRIES = 96
STR_MAX = 64


def _seg(ea):
    return ida_segment.getseg(ea)


def _string_at(ea):
    if _seg(ea) is None:
        return None
    out = bytearray()
    for i in range(STR_MAX):
        byte = ida_bytes.get_byte(ea + i)
        if byte == 0:
            break
        if not 0x20 <= byte < 0x7F:
            return None
        out.append(byte)
    return out.decode("ascii") if len(out) >= 1 else None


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


def _is_pointer_slot(slot):
    """True when the qword at slot points at an ASCII string."""
    value = ida_bytes.get_qword(slot)
    if value == 0:
        return False
    return _string_at(value) is not None


def _dump_array(slot):
    start = slot
    while start - 8 >= 0 and _is_pointer_slot(start - 8) and slot - start < MAX_ENTRIES * 8:
        start -= 8
    end = slot
    while _is_pointer_slot(end + 8) and end - start < MAX_ENTRIES * 8:
        end += 8
    count = (end - start) // 8 + 1
    print("  array %X .. %X  (%d entries)" % (start, end, count))
    for index in range(count):
        cell = start + index * 8
        value = ida_bytes.get_qword(cell)
        text = _string_at(value) if value else None
        mark = " <<<" if cell == slot else ""
        print("    [%3d] %016X  %s%s"
              % (index, cell, repr(text) if text is not None else "%X" % value, mark))


def main():
    cursor = ida_kernwin.get_screen_ea()
    found = 0
    for ea in _iter_strings():
        text = _string_at(ea)
        if text is None:
            continue
        if not any(marker.lower() in text.lower() for marker in MARKERS):
            continue
        refs = [(frm, is_code) for frm, is_code in _xrefs_to(ea) if not is_code]
        if not refs:
            continue
        found += 1
        print("")
        print("string %X  %r   (%d data refs)" % (ea, text, len(refs)))
        for frm, _ in refs[:4]:
            _dump_array(frm & ~7)
    if not found:
        print("no ANTLR marker strings with data references")
    print("")
    print("cursor was %X; markers searched: %s" % (cursor, ", ".join(MARKERS)))


def _iter_strings():
    """Walk every defined string in the database."""
    for item in idautils.Strings():
        yield item.ea


main()
