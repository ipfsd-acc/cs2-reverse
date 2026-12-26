#!/usr/bin/env python3
"""
apply_library_fixes.py - apply the two library fixes found by cs2_demo_replay_sim.

Why this exists
    The new simulator (docs/simulators/cs2_demo_replay_sim.cpp) exposed two real gaps
    in the reconstructed clean-room code. The fixes live in library files, NOT in the
    simulator, so copying only the new .cpp leaves the two checks failing:

      1. game/client/usercmd_wire.cpp / .h
         CBaseUserCmdPB had m_ViewAngles + HAS_VIEWANGLES but never wrote or parsed
         wire field 4, so every consumer read 0/0/0 back.
      2. game/networksystem/demo_reader.cpp
         CSnappyCodec::Decompress rejected a valid zero-length Snappy block
         (payload = the single byte 0x00, used for empty CDemoPacket payloads).

    The script is idempotent and preserves CRLF/LF line endings, so it is safe to run
    on a Windows checkout with core.autocrlf=true.

Usage
    python tools\\win\\apply_library_fixes.py            :: apply
    python tools\\win\\apply_library_fixes.py --check    :: report only, no writes
    python tools\\win\\apply_library_fixes.py --root <repo>
"""

import argparse
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# --------------------------------------------------------------------------- edits
# Each edit: (relative path, marker-if-already-applied, anchor-to-find, replacement)
EDITS = [
    # ---- 1a. serialize field 4 (viewangles) into the wire -----------------
    (
        "game/client/usercmd_wire.cpp",
        "Field 4: viewangles (tag 0x22",
        "    // 4. Field 5: forwardmove (tag 0x2D, wire 5)",
        """    // 4. Field 4: viewangles (tag 0x22, wire 2) - embedded CMsgQAngle
    //    Wire layout mirrors CSGOInputHistoryEntryPB::view_angles:
    //    nested message { 1: pitch (fixed32), 2: yaw (fixed32), 3: roll (fixed32) }.
    //    Without this block HAS_VIEWANGLES was set but the angles never reached the
    //    wire, so any consumer of the reconstructed codec read 0/0/0 back.
    if ((m_nHasBits & HAS_VIEWANGLES) || m_ViewAngles.pitch != 0.0f ||
        m_ViewAngles.yaw != 0.0f || m_ViewAngles.roll != 0.0f) {
        CByteStreamWriter angleWriter;
        angleWriter.WriteTag(1, WireType::Fixed32);
        angleWriter.WriteFloat(m_ViewAngles.pitch);
        angleWriter.WriteTag(2, WireType::Fixed32);
        angleWriter.WriteFloat(m_ViewAngles.yaw);
        angleWriter.WriteTag(3, WireType::Fixed32);
        angleWriter.WriteFloat(m_ViewAngles.roll);

        writer.WriteTag(4, WireType::LengthDelimited);
        writer.WriteLengthDelimited(angleWriter.GetData().data(), angleWriter.GetSize());
    }

    // 5. Field 5: forwardmove (tag 0x2D, wire 5)""",
    ),
    # ---- 1b. parse field 4 back ------------------------------------------
    (
        "game/client/usercmd_wire.cpp",
        "case 4: { // viewangles (embedded CMsgQAngle",
        """            case 5: { // forwardmove
                if (!reader.ReadFloat(m_flForwardMove)) return false;
                m_nHasBits |= HAS_FORWARDMOVE;
                break;
            }""",
        """            case 4: { // viewangles (embedded CMsgQAngle: 1=pitch, 2=yaw, 3=roll, fixed32)
                uint32_t len = 0;
                if (!reader.ReadVarInt32(len)) return false;
                if (len > reader.GetRemaining()) return false;
                CByteStreamReader angleReader(reader.CurrentPtr(), len);
                reader.Skip(len);
                while (angleReader.HasMore()) {
                    uint32_t angleTag = 0;
                    if (!angleReader.ReadVarInt32(angleTag)) break;
                    const uint32_t angleField = angleTag >> 3;
                    const auto angleWire = static_cast<WireType>(angleTag & 7);
                    if (angleWire == WireType::Fixed32) {
                        float value = 0.0f;
                        if (!angleReader.ReadFloat(value)) return false;
                        if (angleField == 1) m_ViewAngles.pitch = value;
                        else if (angleField == 2) m_ViewAngles.yaw = value;
                        else if (angleField == 3) m_ViewAngles.roll = value;
                    } else if (!angleReader.SkipField(angleWire)) {
                        break;
                    }
                }
                m_nHasBits |= HAS_VIEWANGLES;
                break;
            }
            case 5: { // forwardmove
                if (!reader.ReadFloat(m_flForwardMove)) return false;
                m_nHasBits |= HAS_FORWARDMOVE;
                break;
            }""",
    ),
    # ---- 1c. document the field in the wire map --------------------------
    (
        "game/client/usercmd_wire.h",
        "*   - field 4: viewangles (tag 0x22, wire 2)",
        " *   - field 3: buttons_pb (tag 0x1A, wire 2)\n *   - field 5: forwardmove (tag 0x2D, wire 5)",
        " *   - field 3: buttons_pb (tag 0x1A, wire 2)\n"
        " *   - field 4: viewangles (tag 0x22, wire 2) - embedded CMsgQAngle {1: pitch, 2: yaw, 3: roll}\n"
        " *   - field 5: forwardmove (tag 0x2D, wire 5)",
    ),
    # ---- 2. accept zero-length Snappy blocks -----------------------------
    (
        "game/networksystem/demo_reader.cpp",
        "if (uncompressedLen == 0) {",
        """    outWritten = 0;
    if (src == nullptr || dst == nullptr || srcLen == 0) return false;

    size_t uncompressedLen = 0;
    size_t varIntBytes = 0;
    if (!GetUncompressedLength(src, srcLen, uncompressedLen, varIntBytes)) {
        return false;
    }

    if (uncompressedLen > dstCapacity) return false;
""",
        """    outWritten = 0;
    if (src == nullptr || srcLen == 0) return false;

    size_t uncompressedLen = 0;
    size_t varIntBytes = 0;
    if (!GetUncompressedLength(src, srcLen, uncompressedLen, varIntBytes)) {
        return false;
    }

    // Snappy spec: a block whose uncompressed length is 0 carries no tags at all
    // (the payload is just the VarInt 0x00). Valve's networksystem.dll accepts such
    // blocks - they occur whenever a CDemoPacket / net message carries an empty
    // payload - so the decoder must succeed with zero bytes written. Requiring a
    // valid `dst` pointer here made empty blocks fail to round-trip.
    if (uncompressedLen == 0) {
        outWritten = 0;
        return true;
    }

    if (dst == nullptr || uncompressedLen > dstCapacity) return false;
""",
    ),
]


def apply_edit(root, rel_path, marker, anchor, replacement, check_only):
    path = os.path.join(root, rel_path)
    if not os.path.isfile(path):
        return False, "missing file"

    with open(path, "rb") as fh:
        raw = fh.read()
    crlf = b"\r\n" in raw
    text = raw.decode("utf-8", errors="surrogateescape")
    normalized = text.replace("\r\n", "\n") if crlf else text

    label = "%s :: %s" % (rel_path, marker[:44])
    if marker in normalized:
        return True, "already applied  | %s" % label
    if normalized.count(anchor) != 1:
        return False, "anchor not found exactly once (%d) | %s" % (normalized.count(anchor), label)
    if check_only:
        return False, "NEEDS PATCH       | %s" % label

    normalized = normalized.replace(anchor, replacement, 1)
    out = normalized.replace("\n", "\r\n") if crlf else normalized
    with open(path, "wb") as fh:
        fh.write(out.encode("utf-8", errors="surrogateescape"))
    return True, "patched           | %s" % label


def main():
    ap = argparse.ArgumentParser(description="Apply the cs2_demo_replay_sim library fixes")
    ap.add_argument("--root", default=REPO_ROOT, help="repository root (default: autodetected)")
    ap.add_argument("--check", action="store_true", help="report only, do not modify files")
    args = ap.parse_args()

    print("=" * 78)
    print("cs2-reverse :: library fixes for cs2_demo_replay_sim")
    print("  root : %s" % args.root)
    print("  mode : %s" % ("CHECK ONLY" if args.check else "APPLY"))
    print("=" * 78)

    ok = True
    pending = 0
    for rel_path, marker, anchor, replacement in EDITS:
        success, message = apply_edit(args.root, rel_path, marker, anchor, replacement, args.check)
        if not success:
            ok = False
            if "NEEDS PATCH" in message:
                pending += 1
        print(("  [OK]   " if success else "  [!!]   ") + message)

    print("-" * 78)
    if not ok and not args.check:
        print("RESULT: at least one edit could not be applied - file was modified by hand?")
        return 1
    if args.check:
        if pending:
            print("RESULT: %d edit(s) still missing -> run without --check" % pending)
            return 1
        print("RESULT: all fixes already present")
        return 0

    print("RESULT: fixes applied. Rebuild the simulator:")
    print(r'        cd docs\simulators && build_demo_replay_sim.bat')
    print("Expected: CHECKS: 41   FAILURES: 0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
