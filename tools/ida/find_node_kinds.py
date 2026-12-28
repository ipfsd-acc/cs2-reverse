"""Recover the node-kind and operator-code constants of the expression AST.

IDA 9.x, particles.dll:
    File > Script file...  ->  tools/ida/find_node_kinds.py

Layout proven by the scalar deleting destructors (`??_G`) of each node class:

    CGenericExprPart        sizeof 0x10   +0x00 vftable, +0x08 kind
    CGenericExpr_Binary     sizeof 0x28   +0x10 op, +0x18 left, +0x20 right
    CGenericExpr_Ternary    sizeof 0x28   +0x10 cond, +0x18 then, +0x20 else
    CGenericExpr_Property   sizeof 0x28   +0x10 base expr, +0x18 name string
    CGenericExpr_FunctionCall sizeof 0x40 +0x10 name string, +0x20 argument vector

So a node is identified by the immediate stored into `[this+8]`, and a binary node
by the immediate stored into `[this+0x10]`.  Both are written inline in the rule
that builds the node, so scanning the rule bodies recovers the enums.

Read-only.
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
OP_STORE = re.compile(r"mov\s+dword ptr \[r[a-z0-9]+\+10h\],\s*(?:0)?([0-9A-Fa-f]+)h?\b")


def scan(ea, label):
    func = ida_funcs.get_func(ea)
    if func is None:
        print("%-32s 0x%X  <no function>" % (label, ea))
        return
    kinds, ops = [], []
    for item in idautils.FuncItems(func.start_ea):
        text = idc.GetDisasm(item)
        if not text:
            continue
        low = text.lower()
        if "mov" not in low:
            continue
        match = KIND_STORE.search(low)
        if match:
            value = int(match.group(1), 16)
            if value not in kinds:
                kinds.append(value)
        match = OP_STORE.search(low)
        if match:
            value = int(match.group(1), 16)
            if value not in ops:
                ops.append(value)
    print("%-32s 0x%X  kind=%s  op=%s" % (
        label, ea,
        ", ".join("%d/0x%X" % (v, v) for v in kinds) if kinds else "-",
        ", ".join("%d/0x%X" % (v, v) for v in ops) if ops else "-"))


def main():
    print("=" * 78)
    print("node kind ([this+8]) and operator code ([this+0x10]) stores")
    print("=" * 78)
    for ea in sorted(TARGETS):
        scan(ea, TARGETS[ea])
    print("done")


main()
