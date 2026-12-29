"""Walk the ANTLR rule chain of the particles.dll feature-conditional parser.

IDA 9.x, run on particles.dll with the cursor anywhere:
    File > Script file...  ->  tools/ida/trace_rule_chain.py

Why: every parser rule function is a thin wrapper that (a) pushes a FOLLOW set,
(b) calls exactly one sub-rule, (c) checks the error flag and either rewinds or
reports.  Walking that chain by hand costs one IDA round-trip per rule; this
script does the whole ladder in one pass and decodes the FOLLOW bitsets into
token names.

Output:
    * a depth-first tree of rule -> sub-rule edges
    * for every rule the FOLLOW/LA bitsets, decoded via tokenNames[]
    * direct calls that are NOT rule slots (lexer helpers, error recovery)
    * the ordered chain from the grammar root `expr`
"""

import re
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)  # IDA 9.4 deprecates get_func()

import ida_bytes
import ida_funcs
import idautils
import idc

# Grammar root: ExpressionCompiler::Compile passes slot +0xA8 (0x180452D00)
# to ConditionExpression::Compile with the rule name "expr".
RULE_START = 0x180452D00
MAX_DEPTH = 40

# Slots installed by ConditionParserNew (0x180453220).  Names other than the
# root are placeholders until the chain proves what each rule matches.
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

# tokenNames[] @ 0x180597F40, 53 entries.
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
RE_CALL_IMM = re.compile(r"\bcall\s+(?:sub|off)_([0-9A-Fa-f]+)")
RE_LEA_RDX = re.compile(r"\blea\s+rdx,\s*off_([0-9A-Fa-f]+)")


def rule_name(ea):
    if ea in RULE_SLOTS:
        return RULE_SLOTS[ea]
    return (None, None)


def decode_bitset(ea):
    """off_XXXX holds an ANTLR3_BITSET_LIST {bits*, len} -> token names."""
    bits = ida_bytes.get_qword(ea)
    length = ida_bytes.get_qword(ea + 8)
    if not bits or length < 1 or length > 8:
        bits, length = ea, 2  # plain word array: read it in place
    names = []
    for word_index in range(int(length)):
        addr = bits + 8 * word_index
        try:
            if not ida_bytes.is_loaded(addr):
                break
        except Exception:
            break
        word = ida_bytes.get_qword(addr)
        bit = 0
        while word:
            if word & 1:
                index = 64 * word_index + bit
                names.append(TOKENS[index] if index < len(TOKENS) else "tok%d" % index)
            word >>= 1
            bit += 1
    return names


def scan_function(ea):
    """Return (rule_children, helpers, bitsets) for the function at ea."""
    func = ida_funcs.get_func(ea)
    if func is None:
        return [], [], []
    start = func.start_ea
    children, helpers, bitsets = [], [], []
    pending_set = None
    for item in idautils.FuncItems(start):
        text = idc.GetDisasm(item)
        if not text:
            continue
        m = RE_LEA_RDX.search(text)
        if m:
            pending_set = int(m.group(1), 16)
            continue
        if "call" not in text:
            continue
        m = RE_CALL.search(text) or RE_CALL_IMM.search(text)
        if not m:
            continue
        target = int(m.group(1), 16)
        if target < 0x180000000:  # short form: sub_XXXX inside the image
            target += 0x180000000
        if target in RULE_SLOTS:
            if target not in children:
                children.append(target)
                if pending_set:
                    bitsets.append((target, pending_set))
        else:
            helpers.append((item, target))
        pending_set = None
    return children, helpers, bitsets


def walk(ea, depth, visited, chain):
    if ea in visited or depth > MAX_DEPTH:
        return
    visited.add(ea)
    chain.append(ea)
    name, slot = rule_name(ea)
    children, helpers, bitsets = scan_function(ea)
    indent = "  " * depth
    print("%s%s  (0x%X)  slot %s" % (indent, name, ea, slot))
    sets = {}
    for target, bitset in bitsets:
        sets[target] = decode_bitset(bitset)
        label = rule_name(target)[0]
        print("%s    follow for -> %s: %s" % (indent, label, ", ".join(sets[target]) or "<empty>"))
    if helpers:
        print("%s    helpers: %s" % (indent, ", ".join("0x%X" % h for _, h in helpers[:6])))
    if not children:
        print("%s    <leaf: no rule calls>" % indent)
    for child in children:
        if child in visited:
            print("%s    -> %s (already traced above)" % (indent, rule_name(child)[0]))
            continue
        walk(child, depth + 1, visited, chain)


def main():
    print("=" * 78)
    print("condition parser rule chain from 0x%X" % RULE_START)
    print("=" * 78)
    chain = []
    visited = set()
    walk(RULE_START, 0, visited, chain)
    print("-" * 78)
    print("chain:", " -> ".join(rule_name(ea)[0] for ea in chain))
    unused = [ea for ea in RULE_SLOTS if ea not in chain]
    print("rule slots not reached from the root:", ", ".join(RULE_SLOTS[ea][0] for ea in unused) if unused else "none")

    # The root only reaches the decision path.  Walk every remaining slot as its
    # own root so the auxiliary rules (scope names, literals, string bodies) are
    # covered in the same pass.
    if unused:
        print("-" * 78)
        print("auxiliary rules, traced from their own slot")
        print("-" * 78)
        for ea in sorted(unused):
            walk(ea, 0, set(visited), [])
            print()
    print("done")


main()
