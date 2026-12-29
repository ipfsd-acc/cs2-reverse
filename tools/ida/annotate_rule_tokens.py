"""Digest what each condition-parser rule body actually does.

IDA 9.x, particles.dll:
    File > Script file...  ->  tools/ida/annotate_rule_tokens.py

trace_rule_chain.py proved the shape of the rule ladder.  The seven rule slots
that the root never reaches are leaves: they call no other rule, so they must
match tokens inline.  This script prints a compact digest of every rule body:

    rule name + address + size
    calls        -> rule slots / helpers
    immediates    -> constants that could be token types (0x04..0x34)
    data refs     -> off_XXXX strings and bitsets

Read the immediates against the token table: a leaf whose body compares against
0x14 and 0x15 is matching OPEN_BRACKET / CLOSE_BRACKET, and so on.
"""

import re
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)  # IDA 9.4 deprecates get_func()

import ida_bytes
import ida_funcs
import idautils
import idc

RULE_SLOTS = {
    0x180452D00: ("expr", "+0xA8"),
    0x180452120: ("rule_18", "+0x18"),
    0x180452040: ("rule_38", "+0x38"),
    0x180451F50: ("rule_58", "+0x58"),
    0x1804520B0: ("rule_78", "+0x78"),
    0x180451FC0: ("rule_98", "+0x98"),
    0x180452190: ("rule_B0", "+0xB0"),
    0x180452800: ("rule_B8", "+0xB8"),
    0x180453000: ("rule_C0", "+0xC0"),
    0x180451A70: ("rule_C8", "+0xC8"),
    0x180450F30: ("rule_D0", "+0xD0"),
    0x180452990: ("rule_D8", "+0xD8"),
    0x1804513F0: ("rule_E0", "+0xE0"),
    0x180451250: ("rule_E8", "+0xE8"),
    0x180451DB0: ("rule_F0", "+0xF0"),
    0x180452E20: ("rule_F8", "+0xF8"),
    0x1804516E0: ("rule_100", "+0x100"),
    0x180451770: ("rule_108", "+0x108"),
    0x180451A60: ("rule_110", "+0x110"),
    0x180451A00: ("rule_118", "+0x118"),
}

TOKENS = [
    "<invalid>", "<EOR>", "<DOWN>", "<UP>",
    "OPEN_PAREN", "CLOSE_PAREN", "ID", "LITERAL_TRUE", "LITERAL_FALSE",
    "POS_INTLITERAL", "POS_FLOATLITERAL", "DOUBLE_QUOTED_STRING",
    "SINGLE_QUOTED_STRING", "NEGATIVE_TOK", "DOUBLE_AND", "DOUBLE_OR",
    "COMMA", "TOK_COLON", "OPEN_BRACE", "CLOSE_BRACE", "OPEN_BRACKET",
    "CLOSE_BRACKET", "SEMICOLON", "OP_EQUAL", "DIGIT", "ID_CHAR", "EXPONENT",
    "SCOPE_QUALIFIER", "DOUBLE_QUOTE_CHAR", "STRING_CHAR", "SINGLE_QUOTE_CHAR",
    "NEWLINE", "LINE_CONTINUATION", "ESCAPE_CHAR", "BACKSLASH_CHAR",
    "ESCAPE_CODE", "SINGLE_LINE_COMMENT", "ML_COMMENT", "WS", "UNRECOGNIZED",
    "'.'", "'!'", "'*'", "'/'", "'%'", "'+'", "'<'", "'>'", "'<='", "'>='",
    "'=='", "'!='", "'?'",
]

RE_CALL = re.compile(r"\bcall\s+(?:qword ptr\s+\[[^\]]*\])?\s*(?:sub|loc)_([0-9A-Fa-f]+)")
# A hex constant inside [...] is a struct displacement, not a token type:
# [rcx+20h] is offset 0x20, not LINE_CONTINUATION.  Strip memory operands first.
RE_MEM = re.compile(r"\[[^\]]*\]")
RE_IMM = re.compile(r",\s*(?:0)?([0-9A-Fa-f]+)h\b")
RE_IMM_0X = re.compile(r",\s*0x([0-9A-Fa-f]+)\b")
RE_DATA = re.compile(r"\b(?:off|asc|a[A-Za-z_]+)_([0-9A-Fa-f]{4,})\b")


def token_name(value):
    if 0 <= value < len(TOKENS):
        return TOKENS[value]
    return None


def digest(ea):
    name, slot = RULE_SLOTS.get(ea, ("?", "?"))
    func = ida_funcs.get_func(ea)
    if func is None:
        print("%s: no function at 0x%X" % (name, ea))
        return
    size = func.end_ea - func.start_ea
    calls, immediates, refs, evidence = [], [], [], {}
    for item in idautils.FuncItems(func.start_ea):
        text = idc.GetDisasm(item)
        if not text:
            continue
        match = RE_CALL.search(text)
        if match:
            target = int(match.group(1), 16)
            if target < 0x180000000:
                target += 0x180000000
            label = RULE_SLOTS.get(target, (None, None))[0] or ("0x%X" % target)
            if label not in calls:
                calls.append(label)
            continue
        stripped = RE_MEM.sub("[]", text)  # drop displacements like [rcx+20h]
        for regex in (RE_IMM, RE_IMM_0X):
            match = regex.search(stripped)
            if match:
                value = int(match.group(1), 16)
                if 4 <= value <= 52 and value not in immediates:
                    immediates.append(value)
                    evidence.setdefault(value, stripped.split("  ", 1)[-1].strip())
                break
        match = RE_DATA.search(text)
        if match:
            addr = int(match.group(1), 16)
            if addr not in refs:
                refs.append(addr)

    print("%s (0x%X)  slot %s  %d bytes" % (name, ea, slot, size))
    print("    calls      : %s" % (", ".join(calls) if calls else "<none: leaf>"))
    if immediates:
        print("    token hits :")
        for value in sorted(immediates):
            print("        0x%02X %-22s  %s" % (value, token_name(value), evidence.get(value, "")))
    if refs:
        print("    data refs  : %s" % ", ".join("0x%X" % r for r in refs[:8]))
    print()


def main():
    print("=" * 78)
    print("condition parser rule digests")
    print("=" * 78)
    # Auxiliary rules first: they are the ones still unknown.
    known = {0x180452D00, 0x180452E20, 0x180451DB0, 0x180451250, 0x1804513F0,
             0x180452990, 0x180450F30, 0x180451A70, 0x180453000, 0x180452800,
             0x180452190, 0x180451770, 0x1804516E0}
    for ea in sorted(RULE_SLOTS):
        if ea not in known:
            digest(ea)
    print("-" * 78)
    print("known ladder rules, for reference")
    print("-" * 78)
    for ea in sorted(known):
        digest(ea)
    print("done")


main()
