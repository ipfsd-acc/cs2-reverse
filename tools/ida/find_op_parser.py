"""Find functions that test conditional-expression operator tokens.

A parser must compare against the packed two-character tokens "==" (0x3D3D),
"!=" (0x213D), "&&" (0x2626) and "||" (0x7C7C). When no function matches,
the scan falls back to single-character comparisons of '!', '&', '=', '|',
which is how the same loop looks when compiled as two byte compares.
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
BYTES = {
    0x21: "!",
    0x26: "&",
    0x3D: "=",
    0x7C: "|",
}
MIN_TOKENS = 2       # strict pass: distinct packed tokens per function
MIN_BYTES = 3        # relaxed pass: distinct single-byte operators per function
TOP = 40             # how many candidates to print
CALLEES = 4          # callees to show per candidate


def _name(ea):
    func = ida_funcs.get_func(ea)
    if func is None:
        return "sub_%X" % ea
    try:
        return ida_funcs.get_func_name(func.start_ea) or "sub_%X" % func.start_ea
    except Exception:
        return "sub_%X" % func.start_ea


def _scan_function(func, table):
    found = {}
    callees = []
    ea = func.start_ea
    while ea < func.end_ea:
        insn = ida_ua.insn_t()
        if ida_ua.decode_insn(insn, ea) <= 0:
            ea += 4
            continue
        for op in insn.ops:
            if op.type == ida_ua.o_imm and op.value in table:
                found.setdefault(op.value, ea)
            elif op.type == ida_ua.o_near and len(callees) < CALLEES:
                inside = ida_funcs.get_func(op.addr)
                if inside is not None and inside.start_ea != func.start_ea:
                    name = _name(op.addr)
                    if name not in callees:
                        callees.append(name)
        ea += insn.size
    return found, callees


def _pass(table, min_distinct, title):
    rows = []
    for func_ea in idautils.Functions():
        func = ida_funcs.get_func(func_ea)
        if func is None:
            continue
        found, callees = _scan_function(func, table)
        if len(found) >= min_distinct:
            rows.append((len(found), func, found, callees))
    rows.sort(key=lambda row: (-row[0], row[1].start_ea))

    print(title)
    print("%-3s %-18s %-40s %-30s %s"
          % ("n", "start", "name", "tokens", "calls"))
    print("-" * 132)
    for count, func, found, callees in rows[:TOP]:
        tokens = " ".join("%s@%X" % (table[v], ea) for v, ea in sorted(found.items()))
        print("%-3d %016X %-40s %-30s %s"
              % (count, func.start_ea, _name(func.start_ea), tokens,
                 ", ".join(callees)))
    print("")
    return rows


def main():
    rows = _pass(TOKENS, MIN_TOKENS,
                 "packed two-character operator tokens (>= %d distinct):" % MIN_TOKENS)
    if rows:
        print("total candidates: %d" % len(rows))
        return

    print("no packed tokens found, falling back to single-byte comparisons")
    print("")
    _pass(BYTES, MIN_BYTES,
          "single-byte operator comparisons (>= %d distinct):" % MIN_BYTES)


main()
