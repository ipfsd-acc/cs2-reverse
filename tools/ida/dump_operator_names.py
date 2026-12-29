"""Read the operator-name operands that each operator path loads into `r8`.

IDA 9.x, particles.dll:
    File > Script file...  ->  tools/ida/dump_operator_names.py

`dump_operator_codes.py` found one operator path per code and showed that every path
loads the same shape:

    lea  r8, off_1805982C8      ; <- this script
    mov  edx, 2Ah               ; operator token
    call qword ptr [rax+20h]    ; virtual node constructor
    mov  [rax+8], 1             ; operator code

The data offset in `r8` is the only remaining witness for *which* operator a code
means, so this script prints, for every offset we collected:

  * the address itself;
  * the qword stored there, if it looks like a pointer;
  * the string at the offset and the string the pointer points at;
  * the first 32 raw bytes, so a short inline string with no terminator is still
    readable.

Read-only, no plugins.

Offsets collected from dump_operator_codes.py runs (code -> offset):

     1 -> 0x1805982C8   multiplicative
     2 -> 0x1805982E0   multiplicative
     3 -> 0x1805982F8   multiplicative
     4 -> 0x180598340   additive
     5 -> 0x180598358   additive
     6 -> 0x1805983A0   relational
     7 -> 0x1805983B8   relational
     8 -> 0x1805983D0   relational
     9 -> 0x1805983E8   relational
    10 -> 0x180598430   equality
    11 -> 0x180598448   equality

Note the two gaps: 0x180598310..0x180598328 (one 0x18-byte record between codes 3
and 4) and 0x180598370..0x180598388 (one record between codes 5 and 6). They are
printed too -- a record nobody references is itself a finding.
"""

import idc

# (code, offset, level) in code order, gaps included
SITES = [
    (1, 0x1805982C8, "multiplicative"),
    (2, 0x1805982E0, "multiplicative"),
    (3, 0x1805982F8, "multiplicative"),
    (None, 0x180598310, "gap after code 3"),
    (4, 0x180598340, "additive"),
    (5, 0x180598358, "additive"),
    (None, 0x180598370, "gap after code 5"),
    (6, 0x1805983A0, "relational"),
    (7, 0x1805983B8, "relational"),
    (8, 0x1805983D0, "relational"),
    (9, 0x1805983E8, "relational"),
    (10, 0x180598430, "equality"),
    (11, 0x180598448, "equality"),
]

BYTES = 32
RECORD = 0x18


def printable(raw):
    text = "".join(chr(byte) if 0x20 <= byte < 0x7F else "." for byte in raw)
    return text


def qword_at(ea):
    try:
        return idc.get_qword(ea)
    except AttributeError:
        raw = idc.get_bytes(ea, 8)
        return int.from_bytes(raw, "little") if raw else 0


def string_at(ea):
    """the C string at ea, or the string the qword at ea points to"""
    for reader in ("get_strlit_contents", "GetString"):
        getter = getattr(idc, reader, None)
        if getter is None:
            continue
        try:
            text = getter(ea, -1, 0)
        except Exception:
            text = None
        if not text:
            continue
        if isinstance(text, bytes):
            text = text.decode("utf-8", "replace")
        if text:
            return text
    return ""


def dump(code, ea, level):
    raw = idc.get_bytes(ea, BYTES) or b""
    head = "code %-4s 0x%X" % ("-" if code is None else code, ea)
    print("\n%s  %s" % (head, level))
    print("    bytes : %s" % " ".join("%02X" % byte for byte in raw))
    print("    text  : %s" % printable(raw))
    own = string_at(ea)
    if own:
        print("    string: %r" % own)
    pointer = qword_at(ea)
    if 0x180000000 <= pointer <= 0x180FFFFFF:
        print("    qword : 0x%X" % pointer)
        pointed = string_at(pointer)
        if pointed:
            print("    target: %r" % pointed)
        else:
            target_raw = idc.get_bytes(pointer, BYTES) or b""
            print("    target bytes: %s" % " ".join("%02X" % byte for byte in target_raw))
            print("    target text : %s" % printable(target_raw))
    else:
        print("    qword : 0x%X (not a data pointer)" % pointer)


def main():
    print("=" * 96)
    print("operator name operands, one per operator code")
    print("dump_operator_names.py  v1  (offset, pointer, inline string, raw bytes)")
    print("=" * 96)
    for code, ea, level in SITES:
        dump(code, ea, level)
    print("\nrecord size assumed 0x%X -- offsets above are 0x18 apart inside each level" % RECORD)
    print("done")


main()
