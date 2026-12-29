"""Line up the operator codes of each grammar level with the tokens that produce them.

IDA 9.x, particles.dll:
    File > Script file...  ->  tools/ida/dump_operator_codes.py

`find_node_kinds.py` answers "which codes exist in this level routine". This one
answers the harder question we still owe the document: which token maps to which
code. For every level routine it walks the control-flow graph and, for each block
that stores an operator code (`mov dword ptr [reg+8], imm`), prints how that block
is reached:

    code 4   token 0x2D   block 0x180450F90   via cmp imm
    code 5   token 0x0D   block 0x180450FA4   via cmp imm
    code 6   token 0x3C   block 0x1804529C0   via jpt case 1
    ...

Token ids are the numbers the parser compares against, so together with
`list_grammar_texts.py` they identify the operator. Levels that dispatch with a
jump table (relational, equality, multiplicative) have no `cmp` immediates at all,
which is why this script reads `idc.get_switch_info` and maps case values to
target blocks.

Read-only. Works with plain IDA, no plugins. If the switch information is not
available for a routine, the block graph and the raw predecessors are printed
instead so the reasoning can still be done by hand.

What the numbers mean:
  * codes are grouped by precedence level: multiplicative 1..3, additive 4..5,
    relational 6..9, equality 10..11 (see docs/particle_feature_conditionals.md);
  * `1` and `2` stored into a +8 slot are node kinds (binary / ternary), not
    operator codes, and are marked as such;
  * a block reached from `jpt case N` means the N-th token in the level's token
    set, so the case value itself is the discriminator, not an ASCII character.
"""

import re

import ida_funcs
import ida_gdl
import idautils
import idc

# The same routines find_node_kinds.py looks at, minus the destructors (they never
# store operator codes).
LEVELS = {
    0x180452800: "postfix",
    0x180453000: "unary",
    0x180451DB0: "logical_or",
    0x180451250: "logical_and",
    0x1804513F0: "equality",
    0x180452990: "relational",
    0x180450F30: "additive",
    0x180451A70: "multiplicative",
    0x180452E20: "ternary",
    0x180452190: "primary",
    0x180451770: "arguments",
}

IMM = r"(0?[0-9a-f]+h|[0-9]+)"
CODE_STORE = re.compile(r"mov\s+dword ptr \[r[a-z0-9]+\+8\],\s*" + IMM)
CMP_IMM = re.compile(r"cmp\s+e[a-z]{2},\s*" + IMM)
TEST_AL = re.compile(r"test\s+al,\s*al")
CALL = re.compile(r"call\s")
# Both the operator code and the node kind live at [this+8], but in different node
# classes, so a number alone does not tell them apart -- the constructor next to the
# store does.  These are the constructors worth naming in the report.
NODE_CLASSES = (
    "CGenericExpr_Binary", "CGenericExpr_Unary", "CGenericExpr_Ternary",
    "CGenericExpr_Literal", "CGenericExpr_Field", "CGenericExpr_String",
    "CGenericExpr_Arguments", "CGenericExpr_Postfix", "CGenericExpr_Primary",
    "CGenericExpr_Logical", "CGenericExpr_Relational", "CGenericExpr_Multiplicative",
)
# Levels whose token -> code pairing is still open; the dispatch blocks are printed
# for these: the predecessor blocks are disassembled so the `cmp`/`sub`/`jpt`
# pattern that picks the token can be read off directly.
FOCUS = ("multiplicative", "additive", "relational", "equality")


def parse_imm(text):
    """IDA prints small immediates in decimal and large ones as `0Ah`"""
    text = text.strip().lower()
    return int(text[:-1], 16) if text.endswith("h") else int(text, 10)


def block_map(func):
    """{ea: block_index} and the block list, in address order"""
    blocks = list(ida_gdl.FlowChart(func))
    lookup = {}
    for index, block in enumerate(blocks):
        for ea in range(block.start_ea, block.end_ea):
            lookup[ea] = index
    return blocks, lookup


def predecessors(blocks):
    """block start address -> [predecessor indexes]; by address, not by object identity"""
    by_start = {block.start_ea: index for index, block in enumerate(blocks)}
    preds = {index: [] for index in range(len(blocks))}
    for index, block in enumerate(blocks):
        for edge in block.succs():
            target = by_start.get(edge.start_ea)
            if target is not None:
                preds[target].append(index)
    return preds


def switch_cases(blocks):
    """{(block_index, target_index): case_value} for every jump table in the routine"""
    cases = {}
    by_start = {block.start_ea: number for number, block in enumerate(blocks)}
    for index, block in enumerate(blocks):
        info = None
        for ea in range(block.start_ea, block.end_ea):
            try:
                info = idc.get_switch_info(ea)
            except AttributeError:
                info = None
            if info is not None:
                break
        if info is None:
            continue
        try:
            pairs = list(info.cases)
        except (AttributeError, TypeError):
            continue
        for value, target in pairs:
            target_index = by_start.get(target)
            if target_index is not None:
                cases[(index, target_index)] = value
    return cases


def describe_edge(pred_block, cases, key):
    """how this block is entered: jump table case, `cmp` token, or a boolean test"""
    if key in cases:
        return "jpt case %d (token index)" % cases[key]
    nearest = None
    for ea in range(pred_block.end_ea - 1, pred_block.start_ea - 1, -1):
        text = (idc.GetDisasm(ea) or "").lower()
        if nearest is None:
            match = CMP_IMM.search(text)
            if match:
                nearest = parse_imm(match.group(1))
                break
    if nearest is not None:
        return "cmp imm 0x%X" % nearest
    if TEST_AL.search((idc.GetDisasm(pred_block.end_ea - 1) or "").lower()):
        return "test al, al (boolean branch)"
    return "pred 0x%X" % pred_block.start_ea


def code_text(value):
    if value > 0x7FFFFFFF:
        return "-1 (0xFFFFFFFF)"
    return str(value)


def _name_at(target):
    for reader in ("get_name", "GetFunctionName"):
        getter = getattr(idc, reader, None)
        if getter is None:
            continue
        try:
            name = getter(target)
        except Exception:
            name = None
        if name:
            return name
    try:
        return ida_funcs.get_func_name(target) or ""
    except Exception:
        return ""


def callee_of(block):
    """node class this block feeds, but only if the target really is a node class

    Blocks build strings too (`CBufferString::Insert`) right next to the node store,
    so an unfiltered first-call answer is wrong -- keep only expression-node names.
    """
    for ea in range(block.start_ea, block.end_ea):
        if not CALL.search((idc.GetDisasm(ea) or "").lower()):
            continue
        for operand in (0, 1):
            try:
                target = idc.get_operand_value(ea, operand)
            except AttributeError:
                target = None
            if not target:
                continue
            name = _name_at(target)
            if name and ("GenericExpr" in name or "ConditionalExpr" in name):
                return name
    return ""


ALLOC_SIZE = re.compile(r"mov\s+ecx,\s*" + IMM)


def allocation_of(block):
    """size passed to operator new, when the block allocates a node itself"""
    for ea in range(block.start_ea, block.end_ea):
        text = (idc.GetDisasm(ea) or "").lower()
        match = ALLOC_SIZE.search(text)
        if not match:
            continue
        size = parse_imm(match.group(1))
        for later in range(ea + 1, min(block.end_ea, ea + 24)):
            if CALL.search((idc.GetDisasm(later) or "").lower()):
                return size
    return None


def dump_block(block, indent="        "):
    for ea in range(block.start_ea, block.end_ea):
        text = idc.GetDisasm(ea) or ""
        if text:
            print("%s0x%X  %s" % (indent, ea, text))


def scan(ea, label):
    func = ida_funcs.get_func(ea)
    if func is None:
        print("%-16s 0x%X  <no function>" % (label, ea))
        return
    blocks, _ = block_map(func)
    preds = predecessors(blocks)
    cases = switch_cases(blocks)
    print("\n%s  0x%X  (%d blocks)" % (label, ea, len(blocks)))
    found = False
    for index, block in enumerate(blocks):
        code = None
        code_ea = None
        for ea in range(block.start_ea, block.end_ea):
            match = CODE_STORE.search((idc.GetDisasm(ea) or "").lower())
            if match:
                code = parse_imm(match.group(1))
                code_ea = ea
                break
        if code is None:
            continue
        found = True
        callee = callee_of(block)
        allocation = allocation_of(block)
        if allocation is not None:
            note = "new(0x%X)" % allocation
            callee = (callee + ", " + note) if callee else note
        sources = []
        for pred in preds[index]:
            sources.append(describe_edge(blocks[pred], cases, (pred, index)))
        print("    code %-14s block 0x%-10X <- %s%s" % (
            code_text(code), block.start_ea,
            ", ".join(sources) if sources else "<entry>",
            ("   ; " + callee) if callee else ""))
    if not found:
        print("    no operator-code store found (see find_node_kinds.py output)")
    if label in FOCUS:
        seen = []
        for index, block in enumerate(blocks):
            code = None
            for ea in range(block.start_ea, block.end_ea):
                if CODE_STORE.search((idc.GetDisasm(ea) or "").lower()):
                    code = ea
                    break
            if code is None:
                continue
            for pred in preds[index]:
                if pred in seen:
                    continue
                seen.append(pred)
                print("    -- predecessor 0x%X --" % block.start_ea)
                dump_block(blocks[pred])
                for tail in blocks[pred].succs():
                    for number, other in enumerate(blocks):
                        if other.start_ea == tail.start_ea and number not in seen and number != index:
                            seen.append(number)
                            print("    --   and then 0x%X --" % other.start_ea)
                            dump_block(other, indent="             ")
                            break


def main():
    print("=" * 96)
    print("operator code -> reaching condition, per grammar level")
    print("dump_operator_codes.py  v2  (callee column + predecessor disassembly)")
    print("=" * 96)
    for ea in sorted(LEVELS, key=lambda address: LEVELS[address]):
        scan(ea, LEVELS[ea])
    print("\ndone -- report blocks reached through 'jpt case N' together with the token set of that level")


main()
