import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)  # IDA 9.4 deprecates get_func()
"""Dump the function under the cursor as text.

Prints the function header (range, size, callers), then every instruction with
its address, and finally the code/data references the body makes, with strings
resolved. Read-only: nothing is renamed or commented.
"""
import ida_bytes
import ida_funcs
import ida_kernwin
import ida_segment
import ida_ua
import ida_xref
import idc

TARGET = None        # None -> ask (defaults to the cursor), else e.g. 0x18044C960
ASK_ON_START = True  # False -> always use the cursor, no dialog
MAX_INSNS = 4000     # safety cap for very large functions


def _name(ea):
    func = ida_funcs.get_func(ea)
    if func is None:
        return "sub_%X" % ea
    try:
        return ida_funcs.get_func_name(func.start_ea) or "sub_%X" % func.start_ea
    except Exception:
        return "sub_%X" % func.start_ea


def _string_at(ea):
    if ida_segment.getseg(ea) is None:
        return None
    out = bytearray()
    for i in range(120):
        byte = ida_bytes.get_byte(ea + i)
        if byte == 0:
            break
        if not 0x20 <= byte < 0x7F:
            return None
        out.append(byte)
    return out.decode("ascii") if len(out) >= 2 else None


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
    anchor = TARGET
    if anchor is None and ASK_ON_START:
        # Typing the address here beats moving the cursor: every earlier mistake
        # was dumping the function the cursor happened to sit on.
        anchor = ida_kernwin.ask_addr(ida_kernwin.get_screen_ea(),
                                      "Function to dump (Cancel = cursor)")
    if anchor is None:
        anchor = ida_kernwin.get_screen_ea()
    func = ida_funcs.get_func(anchor)
    if func is None:
        print("not inside a function: %X" % anchor)
        return

    print("function : %s" % _name(func.start_ea))
    print("range    : %X .. %X  (%d bytes)" % (func.start_ea, func.end_ea,
                                               func.end_ea - func.start_ea))
    callers = [frm for frm, is_code in _xrefs_to(func.start_ea) if is_code]
    print("callers  : %d" % len(callers))
    for frm in callers:
        print("           %X  %s" % (frm, _name(frm)))
    print("")

    code_refs, data_refs = [], []
    ea = func.start_ea
    count = 0
    while ea < func.end_ea and count < MAX_INSNS:
        insn = ida_ua.insn_t()
        if ida_ua.decode_insn(insn, ea) <= 0:
            print("%016X  <undecoded>" % ea)
            ea += 1
            continue
        line = idc.generate_disasm_line(ea, 0) or ""
        print("%016X  %s" % (ea, line))
        for op in insn.ops:
            if op.type == ida_ua.o_near and op.addr:
                target = ("CODE %s" % _name(op.addr))
                entry = (op.addr, target)
                if entry not in code_refs:
                    code_refs.append(entry)
            elif op.type == ida_ua.o_mem and op.addr:
                text = _string_at(op.addr)
                entry = (op.addr, repr(text) if text else "data")
                if entry not in data_refs:
                    data_refs.append(entry)
        ea += insn.size
        count += 1
    if count >= MAX_INSNS:
        print("... truncated at %d instructions" % MAX_INSNS)

    print("")
    print("referenced code:")
    for addr, label in code_refs:
        print("  %016X  %s" % (addr, label))
    if not code_refs:
        print("  none")
    print("")
    print("referenced data:")
    for addr, label in data_refs:
        print("  %016X  %s" % (addr, label))
    if not data_refs:
        print("  none")


main()
