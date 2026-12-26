"""Find functions that test two-character operator tokens.

A conditional-expression parser must compare against the packed tokens
"==" (0x3D3D), "!=" (0x213D), "&&" (0x2626) and "||" (0x7C7C). Functions
matching several of them are the parser or its operator table builder.
Read-only: nothing is renamed or commented.
"""
import ida_funcs
import ida_ua
import idautils

TOKENS = {
    0x3D3D: "==",
    0x213D: "!=",
    0x2626: "&&",
    0x7C7C: "||",
}
MIN_TOKENS = 2       # report functions matching at least this many distinct tokens
TOP = 40             # how many candidates to print


def _scan_function(func):
    found = {}
    ea = func.start_ea
    while ea < func.end_ea:
        insn = ida_ua.insn_t()
        if ida_ua.decode_insn(insn, ea) <= 0:
            ea += 4
            continue
        for op in insn.ops:
            if op.type != ida_ua.o_imm:
                continue
            if op.value in TOKENS:
                found.setdefault(op.value, ea)
        ea += insn.size
    return found


def main():
    rows = []
    for func_ea in idautils.Functions():
        func = ida_funcs.get_func(func_ea)
        if func is None:
            continue
        found = _scan_function(func)
        if len(found) >= MIN_TOKENS:
            rows.append((len(found), func, found))

    rows.sort(key=lambda row: (-row[0], row[1].start_ea))

    print("functions matching operator tokens (>= %d distinct):" % MIN_TOKENS)
    print("%-3s %-18s %-42s %s" % ("n", "start", "name", "tokens"))
    print("-" * 110)
    for count, func, found in rows[:TOP]:
        try:
            name = ida_funcs.get_func_name(func.start_ea) or "sub_%X" % func.start_ea
        except Exception:
            name = "sub_%X" % func.start_ea
        tokens = " ".join("%s@%X" % (TOKENS[v], ea) for v, ea in sorted(found.items()))
        print("%-3d %016X %-42s %s" % (count, func.start_ea, name, tokens))

    if not rows:
        print("none: the parser compares characters one at a time, scan for byte shifts")
    else:
        print("")
        print("total candidates: %d" % len(rows))


main()
