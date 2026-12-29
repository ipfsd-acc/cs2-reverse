"""Recover the node kinds of the expression AST and the token categories of its operators.

IDA 9.x, particles.dll:
    File > Script file...  ->  tools/ida/find_node_kinds.py

Layout proven by the scalar deleting destructors (`??_G`) of each node class:

    CGenericExprPart        sizeof 0x10   +0x00 vftable, +0x08 kind
    CGenericExpr_Binary     sizeof 0x28   +0x10 operator, +0x18 left, +0x20 right
    CGenericExpr_Ternary    sizeof 0x28   +0x10 cond, +0x18 then, +0x20 else
    CGenericExpr_Property   sizeof 0x28   +0x10 base expr, +0x18 name string
    CGenericExpr_FunctionCall sizeof 0x40 +0x10 name string, +0x20 argument vector

A node kind is the immediate stored into `[this+8]`, so kinds are recovered from
the rule bodies. The OPERATOR is a different story and this script used to get it
wrong: `[this+0x10]` is never written with an immediate. Each level routine

    imul eax, eax, 10            ; stride of the parser's token-category records
    mov  edx, [ctx+rdx+30h]      ; 16-byte record per token -> {category_id, kind}

copies the operator's TOKEN CATEGORY out of the token table, parks it in a 0x10
temp CGenericExprPart (`mov [rsi+8], eax`) and stores it into the real node as
`mov [rax+10h], edx`.  There is no private operator enum: what looked like one
was the temp node's kind slot being read as a code.  So the scan below reports,
per level routine:

    kind  - immediates stored into [this+8]              (1 binary, 2 ternary, ...)
    cmp   - immediates compared against, e.g. `cmp eax, 1Bh` for '?'
    imul  - whether the token-category stride multiply is present
    reg   - register stores into +8 / +0x10h (categories, never enums)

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

KIND_STORE = re.compile(r"mov\s+dword ptr \[r[a-z0-9]+\+8\],\s*(?:0)?([0-9A-Fa-f]+)h?\b")
TEMP_STORE = re.compile(r"mov\s+(?:dword ptr )?\[r[a-z0-9]+\+8\],\s*e[a-z]{2}\b")
OP_REG_STORE = re.compile(r"mov\s+(?:dword ptr )?\[r[a-z0-9]+\+10h\],\s*e[a-z]{2}\b")
CMP_IMM = re.compile(r"cmp\s+e[a-z]{2},\s*(?:0)?([0-9A-Fa-f]+)h\b")
IMUL_STRIDE = re.compile(r"imul\s+e[a-z]{2},\s*e[a-z]{2},\s*(?:0)?(10|10h|16)\b")


def scan(ea, label):
    func = ida_funcs.get_func(ea)
    if func is None:
        print("%-32s 0x%X  <no function>" % (label, ea))
        return
    kinds, cmps = [], []
    temp_store = op_store = stride = False
    for item in idautils.FuncItems(func.start_ea):
        text = (idc.GetDisasm(item) or "").lower().strip()
        if not text:
            continue
        match = KIND_STORE.search(text)
        if match:
            value = int(match.group(1), 16)
            if value not in kinds:
                kinds.append(value)
            continue
        match = CMP_IMM.search(text)
        if match:
            value = int(match.group(1), 16)
            if value not in cmps:
                cmps.append(value)
        if TEMP_STORE.search(text):
            temp_store = True
        if OP_REG_STORE.search(text):
            op_store = True
        if IMUL_STRIDE.search(text):
            stride = True

    print("%-32s 0x%X" % (label, ea))
    print("    kind : %s" % (", ".join("%d/0x%X" % (v, v) for v in kinds) if kinds else "-"))
    print("    cmp  : %s" % (", ".join("0x%X" % v for v in cmps) if cmps else "-"))
    print("    flag : imul-stride=%s temp-kind-store=%s node-op-reg-store=%s" % (
        "yes" if stride else "no", "yes" if temp_store else "no", "yes" if op_store else "no"))


def main():
    print("=" * 78)
    print("node kinds ([this+8] immediates) and operator token categories")
    print("=" * 78)
    for ea in sorted(TARGETS):
        scan(ea, TARGETS[ea])
    print("done")


main()
