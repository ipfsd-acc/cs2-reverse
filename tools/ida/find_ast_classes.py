import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)  # IDA 9.4 deprecates get_func()
"""Enumerate the expression AST node classes of the particles condition engine.

IDA 9.x, particles.dll:
    File > Script file...  ->  tools/ida/find_ast_classes.py

sub_180450010 (the string-literal factory inside `primary`) writes the vftable
`??_7CGenericExpr_StringLiteral@@6B@` into a freshly built node.  So the tree is
built from named C++ classes, and every other node type must have the same shape:
a vftable symbol in the same family.

This script finds them all:

    * scans names and strings for `CGenericExpr`
    * resolves each vftable's address
    * lists the functions that reference it (the node constructors)
    * prints those constructors' code addresses so they can be dumped next

Read-only.
"""

import ida_bytes
import ida_funcs
import ida_name
import idautils
import idc

NEEDLE = "CGenericExpr"


def vftable_ea(name):
    """`??_7CGenericExpr_X@@6B@` -> address of the vftable, or None."""
    if name.startswith("??_7"):
        ea = idc.get_name_ea_simple(name)
        if ea != idc.BADADDR:
            return ea
    return None


def classes_from_names():
    found = {}
    for ea, name in idautils.Names():
        if NEEDLE in name:
            found.setdefault(name, ea)
    return found


def classes_from_strings():
    found = {}
    for s in idautils.Strings():
        text = str(s)
        if NEEDLE in text:
            found.setdefault(text, s.ea)
    return found


def xref_functions(ea):
    funcs = []
    for xref in idautils.XrefsTo(ea, 0):
        func = ida_funcs.get_func(xref.frm)
        if func is None:
            continue
        if func.start_ea not in funcs:
            funcs.append(func.start_ea)
    return funcs


def report(pairs, label):
    print("=" * 78)
    print(label)
    print("=" * 78)
    for name, ea in sorted(pairs.items()):
        vt = vftable_ea(name)
        print("%-46s 0x%X" % (name[:46], ea))
        if vt is not None:
            print("    vftable    : 0x%X" % vt)
        funcs = xref_functions(vt if vt is not None else ea)
        if funcs:
            print("    referenced : %s" % ", ".join("0x%X" % f for f in funcs[:8]))
        else:
            print("    referenced : <none: not a vftable or no code xref>")
    print()


def main():
    names = classes_from_names()
    strings = classes_from_strings()
    print("name hits: %d, string hits: %d" % (len(names), len(strings)))
    print()
    report(names, "symbols")
    if strings:
        report(strings, "strings (no symbol: RTTI-only class)")
    print("done")


main()
