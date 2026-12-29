"""Recover the node kinds of the expression AST and the token categories of its operators.

IDA 9.x, particles.dll:
    File > Script file...  ->  tools/ida/find_node_kinds.py

Layout proven by the scalar deleting destructors (`??_G`) of each node class:

    CGenericExprPart        sizeof 0x10   +0x00 vftable, +0x08 kind
    CGenericExpr_Binary     sizeof 0x28   +0x10 operator, +0x18 left, +0x20 right
    CGenericExpr_Ternary    sizeof 0x28   +0x10 cond, +0x18 then, +0x20 else
    CGenericExpr_Property   sizeof 0x28   +0x10 base expr, +0x18 name string
    CGenericExpr_FunctionCall sizeof 0x40 +0x10 name string, +0x20 argument vector

A node kind is the immediate stored into `[this+8]`, and so is an OPERATOR CODE:
a level routine allocates a 0x10 temp CGenericExprPart, parks the operator code in
that temp node's kind slot as an immediate, then builds the real 0x28 node with
kind = 1 (2 for ternary) and copies the code into `[node+0x10]` through a register.
So one level routine legitimately prints several values for `kind`:

    additive   -> 4, 5   operator codes for '+' and NEGATIVE_TOK
               -> 1      the real node's kind

The scan below reports, per routine:

    kind  - immediates stored into [this+8]  (operator codes and node kinds)
    cmp   - immediates compared against, e.g. `cmp eax, 1Bh` for '?'
    temp  - register store into a +8 slot (the operator code being copied)
    op    - register store into +0x10h (the operator field of the real node)

Read-only.

Traps this script was written around:
  * a binary rule first allocates a 0x10 temp CGenericExprPart and parks the
    operator's token category in ITS kind slot (+8) -- a value found there in a
    binary rule is a category, not a node kind;
  * the additive filter accepts exactly two categories, 0x4F (NEGATIVE_TOK) and
    0x6F ('+'): `[category+9] - 4Fh` must be 0 or 0x20;
  * IDs quoted by IDA in comments (`cmp eax, 2Dh ; '-'`) are cosmetic guesses and
    must not be trusted as ASCII.
"""

import re
import warnings

import ida_funcs
import idautils
import idc

warnings.filterwarnings("ignore", category=DeprecationWarning)  # IDA 9.4 deprecates get_func()

# Functions that build or destroy nodes.
TARGETS = {
    0x180452190: "primary",
    0x180452800: "postfix",
    0x180453000: "unary",
    0x180451DB0: "logical_or",
    0x180451250: "logical_and",
    0x1804513F0: "equality",
    0x180452990: "relational",
    0x180450F30: "additive",
    0x180451A70: "multiplicative",
    0x180452E20: "ternary",
    0x180451770: "arguments",
    0x180450010: "CGenericExpr_StringLiteral ctor",
    0x180450070: "CGenericExprPart ??_G",
    0x1804500A0: "CGenericExpr_Binary ??_G",
    0x180450140: "CGenericExpr_FunctionCall ??_G",
    0x180450280: "CGenericExpr_Property ??_G",
    0x180450340: "CGenericExpr_Ternary ??_G",
    0x1804503C0: "CGenericExpr_Unary ??_G",
}

IMM = r"(0?[0-9a-f]+h|[0-9]+)"
KIND_STORE = re.compile(r"mov\s+dword ptr \[r[a-z0-9]+\+8\],\s*" + IMM)
TEMP_STORE = re.compile(r"mov\s+(?:dword ptr )?\[r[a-z0-9]+\+8\],\s*e[a-z]{2}\b")
OP_REG_STORE = re.compile(r"mov\s+(?:dword ptr )?\[r[a-z0-9]+\+10h\],\s*e[a-z]{2}\b")
CMP_IMM = re.compile(r"cmp\s+e[a-z]{2},\s*" + IMM)


def parse_imm(text):
    """IDA prints small immediates in decimal and big ones as `0Ah`"""
    text = text.strip().lower()
    return int(text[:-1], 16) if text.endswith("h") else int(text, 10)


def scan(ea, label):
    func = ida_funcs.get_func(ea)
    if func is None:
        print("%-32s 0x%X  <no function>" % (label, ea))
        return
    kinds, cmps = [], []
    temp_store = op_store = False
    for item in idautils.FuncItems(func.start_ea):
        text = (idc.GetDisasm(item) or "").lower().strip()
        if not text:
            continue
        match = KIND_STORE.search(text)
        if match:
            value = parse_imm(match.group(1))
            if value not in kinds:
                kinds.append(value)
            continue
        match = CMP_IMM.search(text)
        if match:
            value = parse_imm(match.group(1))
            if value not in cmps:
                cmps.append(value)
        if TEMP_STORE.search(text):
            temp_store = True
        if OP_REG_STORE.search(text):
            op_store = True

    print("%-32s 0x%X" % (label, ea))
    print("    kind : %s" % (", ".join("%d/0x%X" % (v, v) for v in kinds) if kinds else "-"))
    print("    cmp  : %s" % (", ".join("0x%X" % v for v in cmps) if cmps else "-"))
    print("    flag : temp-kind-store=%s node-op-reg-store=%s" % (
        "yes" if temp_store else "no", "yes" if op_store else "no"))


def main():
    print("=" * 78)
    print("node kinds and operator codes ([this+8] immediates) per level routine")
    print("=" * 78)
    for ea in sorted(TARGETS):
        scan(ea, TARGETS[ea])
    print("done")


main()
