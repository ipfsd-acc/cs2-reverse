"""Collect ANTLR rule-failure strings that embed grammar productions.

ANTLR3 stores one message per lexer/parser rule in the form
"<rule> : <production text>", for example:
    "488:1: POS_FLOATLITERAL : ( ( DIGIT )+ '.' ( DIGIT )* ( EXPONENT )? | ..."
These strings contain the productions verbatim, so listing them recovers the
grammar without guessing. Read-only: nothing is renamed or commented.
"""
import ida_bytes
import ida_segment
import idautils

MIN_LEN = 12
MAX_LEN = 900
LIMIT = 400

MARKERS = (" : (", "': '", ")\" ", ")*", ")?", "| )")


def _string_at(ea, max_len=MAX_LEN):
    if ida_segment.getseg(ea) is None:
        return None
    out = bytearray()
    for i in range(max_len):
        byte = ida_bytes.get_byte(ea + i)
        if byte == 0:
            break
        if not 0x20 <= byte < 0x7F:
            return None
        out.append(byte)
    if len(out) < MIN_LEN:
        return None
    return out.decode("ascii")


def main():
    seen = set()
    rows = []
    for item in idautils.Strings():
        text = _string_at(item.ea)
        if text is None or text in seen:
            continue
        if not any(marker in text for marker in MARKERS):
            continue
        seen.add(text)
        rows.append((item.ea, text))

    rows.sort()
    print("grammar-bearing strings: %d" % len(rows))
    print("-" * 118)
    for ea, text in rows[:LIMIT]:
        print("%016X  %s" % (ea, text))
    if len(rows) > LIMIT:
        print("... %d more" % (len(rows) - LIMIT))


main()
