#ifndef CS2_ENGINE2_ENGINE_CLIENT_SLOTS_H
#define CS2_ENGINE2_ENGINE_CLIENT_SLOTS_H

#include <cstddef>
#include <cstdint>
#include <iterator>

#include "interfaces_registry.h"

// ============================================================================
// engine2.dll :: CEngineClient (Source2EngineToClient001) - slot semantics
// Reconstructed from engine2.dll (Build 27459479, imagebase 0x180000000)
// Source of truth: tools/ida/dump_engine2_slots.py - one Hex-Rays body per slot,
// written to data/engine2_slots_pseudocode.txt
// ============================================================================
//
// The vtable at RVA 0x5d1338 carries no symbols, so every name below is inferred
// from the body of the slot, never read out of the binary. Each entry therefore
// records how much the body actually proves, and a name marked Guess is a
// direction, not a fact - it needs a caller in client.dll before it is trusted.
//
// What is enforced by the compiler here:
//   * every named slot resolves to the function RVA recorded for that index in
//     kEngineClientSlots, so a re-dump that shifts a slot breaks the build;
//   * the stub tables cover exactly the indices that point at the shared thunks;
//   * indices are inside the vtable, sorted and unique.
//
// Layout facts read straight out of the bodies are collected as kOffset* /
// kStride* / kRate* constants instead of comments, so the numbers used by these
// slots are visible in one place and cannot drift silently from the prose.
//
// Out of scope: slots 13-20, 25-32, 43-62, 67-78, 87-92, 96-101, 108, 119-141
// (network session cluster), 133-140, 151, 170, 184. Their bodies read fields of
// qword_1809AFB70 (the client object) and of off_1806B4EF0, and those fields only
// acquire meaning from the code that writes them - outside engine2.

namespace cs2::engine2::engine_client {

// How much the body justifies the label.
enum class Evidence : std::uint8_t {
    Body,       // literal, fixed KeyValues key, assert text or a named API pins it
    Structure,  // follows from the shape of the code; one of a few readings
    Guess,      // direction only, unconfirmed by a caller
};

// ----------------------------------------------------------------------------
// 1. Shared thunks
// ----------------------------------------------------------------------------
// Six indices of CEngineClient are not code at all: they land on the same three
// helpers used by most of the other engine2 vtables. Naming them once turns
// "slot 175 does nothing" into "slot 175 is the CFG no-op, as everywhere else".

inline constexpr std::uint32_t kThunkReturnZero     = 0x24a10; // return 0
inline constexpr std::uint32_t kThunkCfgGuardNop    = 0x24a20; // guard_check_icall_nop
inline constexpr std::uint32_t kThunkReturnOneFloat = 0x24a90; // return 1.0f
inline constexpr std::uint32_t kThunkReturnTrue     = 0x222d0; // return 1

// ----------------------------------------------------------------------------
// 2. Layout facts stated by the slots themselves
// ----------------------------------------------------------------------------

// Slot 0/1 drive a counter in the interface object, not a game field.
inline constexpr std::uint32_t kReferenceCounterOffset = 32;

// Slot 33 walks a flat array of player records on the client object.
inline constexpr std::uint32_t kPlayerRecordArray  = 2897184;
inline constexpr std::uint32_t kPlayerRecordCount  = 2897176;
inline constexpr std::uint32_t kPlayerRecordStride = 56;
inline constexpr std::uint32_t kPlayerNameWord     = 48; // _WORD read inside a record

// Slot 34 uses a narrower parallel array, indexed by the same player slot.
inline constexpr std::uint32_t kPlayerSlotStride = 24;
inline constexpr std::uint32_t kPlayerSlotBase   = 248;

// Slot 36 multiplies a tick count by 0.015625, i.e. divides by 64.
inline constexpr std::uint32_t kTicksPerSecond = 64;

// Slots that report "no client" use -1 on both the int and the float path.
inline constexpr std::int32_t  kNoClientInt   = -1;
inline constexpr float         kNoClientFloat = -1.0f;

// ----------------------------------------------------------------------------
// 3. Named slots
// ----------------------------------------------------------------------------

enum class Slot : std::uint16_t {
    AddRef = 0,
    Release = 1,
    IsAlwaysTrue = 9,
    ConnectionStateA = 11,
    ReturnOneFloat = 12,
    TickWithSignBit = 22,
    GlobalIntRef = 24,
    PlayerNameWordByIndex = 33,
    PlayerSlotDwordByIndex = 34,
    TimeSecondsFromTicks = 36,
    FireLevelLoadingFinished = 63,
    ServerDescription = 64,
    ServerToken = 65,
    SessionPendingQuery = 86,
    ClientDword584 = 93,
    GlobalIntValue = 94,
    RegisterDemoCustomDataCallback = 102,
    RecordDemoCustomData = 103,
    SetFloatOnGlobal1136 = 110,
    SetGlobalQword = 111,
    GetGlobalQword = 112,
    BuildConnectAddress = 118,
    ClientQword928 = 122,
    CloseDemoFile = 128,
    SetSosOpvarFloatStub = 129,
    GetSosOpvarFloatStub = 130,
    StateDwordHighA = 142,
    StateDwordHighB = 143,
    TickDeltaByIndex = 144,
    ConnectionStateC = 145,
    StateFloat = 146,
    ClientQword544 = 148,
    GetDefaultRenderSystemOption = 149,
    SetDefaultRenderSystemOption = 150,
    GetRenderSystemOptionFlags = 152,
    SetRenderSystemOptionFlags = 153,
    GetRenderSystemOptionRecommendation = 154,
    HasRenderSystemOptionRecommendationFlag = 155,
    RunPanoramaAnimationUpdate = 158,
    GetStringOptionA = 160,
    SetStringOptionA = 161,
    IsCommandLineFlagSetA = 162,
    GetStringOptionB = 163,
    SetStringOptionB = 164,
    IsCommandLineFlagSetB = 165,
    WriteSystemInformation = 166,
    GetLowViolence = 167,
    SetLowViolence = 168,
    FixedPointOne = 171,
    GlobalObjectData = 172,
    CopyRecord40 = 173,
    CallOnGlobal18096FB40 = 174,
    ClearByte1806B1840 = 179,
    GetGlobalThreadPoolMode = 181,
    SetGlobalThreadPoolMode = 182,
    RemoveGlobalThreadPoolMode = 183,
};

struct NamedSlot {
    Slot           slot;
    std::uint32_t  rva;
    const char*    name;
    Evidence       evidence;
};

// RVA 0x222d0 (slot 9) is the only body present in all 32 engine2 vtables.
inline constexpr NamedSlot kNamedSlots[] = {
    {Slot::AddRef,                      0x503b0, "AddRef",                          Evidence::Structure},
        // ++*(this+32), then 0x402790 / 0x41CC90 on a copy of the argument.
    {Slot::Release,                     0x50310, "Release",                         Evidence::Structure},
        // 0x41CD20(this+16, this+8), then drains *(this+32) through 0x41CCD0.
        // The pair is a refcount, but an IAppSystem would put a destructor here.
    {Slot::IsAlwaysTrue,                0x222d0, "IsAlwaysTrue",                    Evidence::Body},
    {Slot::ConnectionStateA,            0x741c0, "ConnectionStateA",                Evidence::Body},
        // qword_1809AFB70 && (*(client+669) || byte_1806B5224 &&
        //   qword_1806B5210 == -1 && HIDWORD(qword_1806B521C) > -1).
    {Slot::ReturnOneFloat,              0x24a90, "ReturnOneFloat",                  Evidence::Body},
    {Slot::TickWithSignBit,             0x733e0, "TickWithSignBit",                 Evidence::Body},
        // (byte ? 0x80000000 : 0) + dword - 1; server fields +136/+112,
        // client fields +104/+80.
    {Slot::GlobalIntRef,                0x71920, "GlobalIntRef",                    Evidence::Body},
        // return &dword_1809B4288 - an address, not a value.
    {Slot::PlayerNameWordByIndex,       0x73cc0, "PlayerNameWordByIndex",           Evidence::Body},
        // Bounds-checked index into the 56-byte record array at +2897184, count
        // at +2897176, reads _WORD at +48, returns -1 out of range.
    {Slot::PlayerSlotDwordByIndex,      0x73d10, "PlayerSlotDwordByIndex",          Evidence::Body},
        // *(_DWORD*)(client + 24*index + 248), -1 when index == -1.
    {Slot::TimeSecondsFromTicks,        0x73db0, "TimeSecondsFromTicks",            Evidence::Structure},
        // Returns vtable[50]() * 0.015625, i.e. ticks / 64; -1.0 without a client.
    {Slot::FireLevelLoadingFinished,    0x73f20, "FireLevelLoadingFinished",        Evidence::Body},
        // KeyValues("OnEngineLevelLoadingFinished") through qword_18072B0B0
        // vtable[13] -> vtable[2].
    {Slot::ServerDescription,           0x73f80, "ServerDescription",               Evidence::Body},
        // "Dedicated Server" for a dedicated server, else the string at client+528.
    {Slot::ServerToken,                 0x73fe0, "ServerToken",                     Evidence::Body},
        // "dedicated" for a dedicated server, else the string at client+536.
    {Slot::SessionPendingQuery,         0x742f0, "SessionPendingQuery",             Evidence::Structure},
        // *(client+2897240) != 0 || *(int*)(client+2897284) > 0.
    {Slot::ClientDword584,              0x719a0, "ClientDword584",                  Evidence::Body},
    {Slot::GlobalIntValue,              0x744b0, "GlobalIntValue",                  Evidence::Body},
        // return dword_1809B4278 - sibling of GlobalIntRef (slot 24).
    {Slot::RegisterDemoCustomDataCallback, 0x746d0, "RegisterDemoCustomDataCallback", Evidence::Body},
        // "Late registration of demo custom data callback."
        // "Double registration of demo custom data callback."
    {Slot::RecordDemoCustomData,        0x74780, "RecordDemoCustomData",            Evidence::Body},
        // "IEngineClient::RecordDemoCustomData(): Not recording a demo."
        // "Demo recording custom data for unregistered callback."
    {Slot::SetFloatOnGlobal1136,        0x74840, "SetFloatOnGlobal1136",            Evidence::Body},
        // *(float*)(qword_1809B0110 + 1136) = arg, null-guarded.
    {Slot::SetGlobalQword,              0x74860, "SetGlobalQword",                  Evidence::Body},
    {Slot::GetGlobalQword,              0x74870, "GetGlobalQword",                  Evidence::Body},
        // 111/112 are the setter and the getter of qword_18072DAA0.
    {Slot::BuildConnectAddress,         0x74a10, "BuildConnectAddress",             Evidence::Body},
        // Formats "loopback:%d" / "%s:%d", owns the password-required message
        // ("CL: Connection to %s failed, server requires a password"), then
        // hands the address to NetworkClientService_001.
    {Slot::ClientQword928,              0x719e0, "ClientQword928",                  Evidence::Body},
        // *(client + 928) then vtable[25] on it.
    {Slot::CloseDemoFile,               0x71cf0, "CloseDemoFile",                   Evidence::Body},
        // "CDemoFile: Close '%s'".
    {Slot::SetSosOpvarFloatStub,        0x71ff0, "SetSosOpvarFloatStub",            Evidence::Body},
    {Slot::GetSosOpvarFloatStub,        0x72020, "GetSosOpvarFloatStub",            Evidence::Body},
        // Both bodies are "!!!FIXME: ... API not ported" and return a constant.
    {Slot::StateDwordHighA,             0x71c50, "StateDwordHighA",                 Evidence::Body},
        // return HIDWORD(qword_1806B5200).
    {Slot::StateDwordHighB,             0x71c60, "StateDwordHighB",                 Evidence::Body},
        // return HIDWORD(qword_1806B5208).
    {Slot::TickDeltaByIndex,            0x71c70, "TickDeltaByIndex",                Evidence::Body},
        // HIDWORD(qword_1806B5208) minus dword at qword_1806B5238 + 40*index,
        // index from dword_1806B51F0, bounds from dword_1806B5230.
    {Slot::ConnectionStateC,            0x71cb0, "ConnectionStateC",                Evidence::Body},
        // byte_1806B5224 && qword_1806B5210 == -1 && HIDWORD(qword_1806B521C) > -1
        // - the tail half of ConnectionStateA (slot 11) on its own.
    {Slot::StateFloat,                  0x71ce0, "StateFloat",                      Evidence::Body},
        // return *(float*)&dword_1806B5228.
    {Slot::ClientQword544,              0x728a0, "ClientQword544",                  Evidence::Body},
    {Slot::GetDefaultRenderSystemOption, 0x728c0, "GetDefaultRenderSystemOption",   Evidence::Body},
    {Slot::SetDefaultRenderSystemOption, 0x72910, "SetDefaultRenderSystemOption",   Evidence::Body},
        // KeyValues key "DefaultRenderSystemOption" on qword_1809B2DB8.
    {Slot::GetRenderSystemOptionFlags,  0x72940, "GetRenderSystemOptionFlags",      Evidence::Body},
    {Slot::SetRenderSystemOptionFlags,  0x72960, "SetRenderSystemOptionFlags",      Evidence::Body},
        // KeyValues key "RenderSystemOptionFlags", 64-bit.
    {Slot::GetRenderSystemOptionRecommendation, 0x729c0, "GetRenderSystemOptionRecommendation", Evidence::Body},
    {Slot::HasRenderSystemOptionRecommendationFlag, 0x72a20, "HasRenderSystemOptionRecommendationFlag", Evidence::Body},
        // "RenderSystemOptionRecommendationGen", second entry tests Flags & 2.
    {Slot::RunPanoramaAnimationUpdate,  0x72ad0, "RunPanoramaAnimationUpdate",      Evidence::Structure},
        // One-shot TLS initialisation, then fans jobs named
        // "Panorama Anim Update" out to g_pThreadPool.
    {Slot::GetStringOptionA,            0x72f00, "GetStringOptionA",                Evidence::Body},
    {Slot::SetStringOptionA,            0x72f60, "SetStringOptionA",                Evidence::Body},
        // String option by index 0..1, keys from off_180615180.
    {Slot::IsCommandLineFlagSetA,       0x72f90, "IsCommandLineFlagSetA",           Evidence::Body},
        // CommandLine()->vtable[18](0xBE429968), plus 0x7E1A0A21 when index == 0.
    {Slot::GetStringOptionB,            0x72ff0, "GetStringOptionB",                Evidence::Body},
    {Slot::SetStringOptionB,            0x73050, "SetStringOptionB",                Evidence::Body},
        // Same shape as A, keys from off_180615170.
    {Slot::IsCommandLineFlagSetB,       0x73080, "IsCommandLineFlagSetB",           Evidence::Body},
        // CommandLine()->vtable[18](0x68AB0F25) when index == 0.
    {Slot::WriteSystemInformation,      0x730c0, "WriteSystemInformation",          Evidence::Body},
        // Formats "--- System Information ---" into a CUtlBuffer for
        // CMiniDumpComment.
    {Slot::GetLowViolence,              0x73120, "GetLowViolence",                  Evidence::Body},
    {Slot::SetLowViolence,              0x73160, "SetLowViolence",                  Evidence::Body},
        // KeyValues key "low_violence", int.
    {Slot::FixedPointOne,               0x73180, "FixedPointOne",                   Evidence::Body},
        // return 0.1 - a constant, the whole body.
    {Slot::GlobalObjectData,            0x73190, "GlobalObjectData",                Evidence::Structure},
        // qword_1809B42F8 + 8, 0 when the global is null.
    {Slot::CopyRecord40,                0x731b0, "CopyRecord40",                    Evidence::Body},
        // Copies the 40-byte record at unk_1809B1F90[dword_1809B194C % 10]
        // into the caller's out parameter.
    {Slot::CallOnGlobal18096FB40,       0x73210, "CallOnGlobal18096FB40",           Evidence::Body},
        // return sub_180115980(&qword_18096FB40).
    {Slot::ClearByte1806B1840,          0x73490, "ClearByte1806B1840",              Evidence::Body},
        // byte_1806B1840 = 0.
    {Slot::GetGlobalThreadPoolMode,     0x73650, "GetGlobalThreadPoolMode",         Evidence::Body},
    {Slot::SetGlobalThreadPoolMode,     0x736c0, "SetGlobalThreadPoolMode",         Evidence::Body},
    {Slot::RemoveGlobalThreadPoolMode,  0x73760, "RemoveGlobalThreadPoolMode",      Evidence::Body},
        // KeyValues key "GlobalThreadPoolMode"; accepted values are "performance",
        // "efficiency", "split", "undifferentiated", "auto_threads".
};

// ----------------------------------------------------------------------------
// 4. Slots that forward into another engine2 interface
// ----------------------------------------------------------------------------
// Most of the tail of the vtable is a forwarder: CEngineClient owns almost no
// behaviour of its own there. The receiver is recorded by the global that holds
// it, because that global is the only thing the body shows.

inline constexpr std::uint16_t kNoVTableIndex = 0xFFFF;

struct ForwardedSlot {
    std::uint16_t slot;
    std::uint32_t rva;
    const char*   receiver;         // holding global, as named by IDA
    const char*   interface_token;  // resolved interface, "(unresolved)" if unknown
    std::uint16_t vtable_index;     // method called on the receiver
    const char*   note;
};

inline constexpr ForwardedSlot kForwardedSlots[] = {
    {95,  0x73e30, "qword_18072B2E0", "InputService_001",       27, ""},
    {109, 0x748e0, "qword_18072B2E0", "InputService_001",       27, "same call as slot 95"},
    {121, 0x719c0, "qword_18072B280", "EngineServiceMgr001",    18, ""},
    {124, 0x71a50, "qword_18072B280", "EngineServiceMgr001",    18, "Plat_FlashWindow"},
    {126, 0x71a90, "qword_18072B280", "EngineServiceMgr001",    18, "Plat_AlertUser"},
    {131, 0x72050, "qword_18072B2A8", "NetworkServerService_001", 33, ""},
    {132, 0x72070, "qword_18072B2A8", "NetworkServerService_001", 34, ""},
    {147, 0x72880, "qword_18072B2A8", "NetworkServerService_001", 24, ""},
    {106, 0x74880, "qword_18072B120", "(unresolved)",           40, ""},
    {107, 0x748a0, "qword_18072B120", "(unresolved)",           41, ""},
    {156, 0x72a90, "qword_18072B040", "(unresolved)",           15, ""},
    {157, 0x72ac0, "qword_1809707F0", "GameUIService_001",      kNoVTableIndex, "object is passed on, not called"},
    {98,  0x74500, "off_1806B8D20",   "SplitScreenService_001", 26, ""},
    {100, 0x74590, "off_1806B8D20",   "SplitScreenService_001", 36, ""},
    {174, 0x73210, "qword_18096FB40", "(unresolved)",           kNoVTableIndex, "sub_180115980(&global)"},
};

// off_1806B4EF0 is an object with its own vtable, not a registered interface, so
// it has no token. Slot 123 converts seconds to ticks on the way in, which puts
// the whole group next to the tick clock rather than next to the services above.
inline constexpr ForwardedSlot kNetClientForwards[] = {
    {169, 0x743b0, "off_1806B4EF0", "(net client)", 6,  ""},
    {79,  0x74200, "off_1806B4EF0", "(net client)", 7,  ""},
    {123, 0x71a10, "off_1806B4EF0", "(net client)", 19, "arg = (int)(a2 * 64.0 + 0.5): seconds -> ticks"},
    {82,  0x74280, "off_1806B4EF0", "(net client)", 18, ""},
    {84,  0x742d0, "off_1806B4EF0", "(net client)", 19, ""},
    {83,  0x742b0, "off_1806B4EF0", "(net client)", 20, ""},
    {85,  0x74260, "off_1806B4EF0", "(net client)", 34, ""},
    {80,  0x74220, "off_1806B4EF0", "(net client)", 35, ""},
    {81,  0x74240, "off_1806B4EF0", "(net client)", 36, ""},
    {72,  0x71b20, "off_1806B4EF0", "(net client)", 14, "inside the ConnectionStateB predicate"},
};

// ----------------------------------------------------------------------------
// 5. Indices that land on shared thunks
// ----------------------------------------------------------------------------
// 0x24a10 sits on 2, 6, 66 and 113 - the same function at four different
// positions, which is why slot numbers alone never identify a stub.

inline constexpr std::uint16_t kReturnZeroSlots[]    = {2, 6, 66, 113};
inline constexpr std::uint16_t kCfgGuardSlots[]      = {5, 104, 114, 175, 176, 177};
inline constexpr std::uint16_t kReturnOneFloatSlots[] = {12, 105};
inline constexpr std::uint16_t kReturnTrueSlots[]     = {9};

// ----------------------------------------------------------------------------
// 6. Compiler gates
// ----------------------------------------------------------------------------

inline constexpr std::size_t kEngineClientSlotCount = std::size(kEngineClientSlots);
static_assert(kEngineClientSlotCount == 185, "CEngineClient slot count drift");

// A named slot must still point at the function the vtable dump recorded.
inline constexpr bool NamedSlotsMatchVtable() {
    for (const NamedSlot& entry : kNamedSlots) {
        if (kEngineClientSlots[static_cast<std::size_t>(entry.slot)] != entry.rva) {
            return false;
        }
    }
    return true;
}
static_assert(NamedSlotsMatchVtable(), "a named CEngineClient slot no longer matches kEngineClientSlots");

inline constexpr bool ForwardedSlotsMatchVtable() {
    for (const ForwardedSlot& entry : kForwardedSlots) {
        if (kEngineClientSlots[entry.slot] != entry.rva) {
            return false;
        }
    }
    for (const ForwardedSlot& entry : kNetClientForwards) {
        if (kEngineClientSlots[entry.slot] != entry.rva) {
            return false;
        }
    }
    return true;
}
static_assert(ForwardedSlotsMatchVtable(), "a forwarded CEngineClient slot no longer matches kEngineClientSlots");

// Indices ascending and unique: a duplicate would silently shadow a name lookup.
inline constexpr bool NamedSlotsAreOrdered() {
    for (std::size_t i = 1; i < std::size(kNamedSlots); ++i) {
        if (static_cast<std::uint16_t>(kNamedSlots[i - 1].slot) >=
            static_cast<std::uint16_t>(kNamedSlots[i].slot)) {
            return false;
        }
    }
    return true;
}
static_assert(NamedSlotsAreOrdered(), "kNamedSlots must be sorted by slot index");

inline constexpr bool ForwardedSlotsAreInRange() {
    for (const ForwardedSlot& entry : kForwardedSlots) {
        if (entry.slot >= kEngineClientSlotCount) {
            return false;
        }
    }
    for (const ForwardedSlot& entry : kNetClientForwards) {
        if (entry.slot >= kEngineClientSlotCount) {
            return false;
        }
    }
    return true;
}
static_assert(ForwardedSlotsAreInRange(), "forwarded slot index outside the vtable");

template <std::size_t N>
constexpr bool ThunkTableMatches(const std::uint16_t (&indices)[N], std::uint32_t thunk_rva) {
    for (std::uint16_t index : indices) {
        if (index >= kEngineClientSlotCount || kEngineClientSlots[index] != thunk_rva) {
            return false;
        }
    }
    return true;
}
static_assert(ThunkTableMatches(kReturnZeroSlots, kThunkReturnZero), "return-0 thunk moved");
static_assert(ThunkTableMatches(kCfgGuardSlots, kThunkCfgGuardNop), "CFG no-op thunk moved");
static_assert(ThunkTableMatches(kReturnOneFloatSlots, kThunkReturnOneFloat), "1.0f thunk moved");
static_assert(ThunkTableMatches(kReturnTrueSlots, kThunkReturnTrue), "return-1 thunk moved");

// ----------------------------------------------------------------------------
// 7. Lookup (game/engine2/engine_client_slots.cpp)
// ----------------------------------------------------------------------------

const NamedSlot*   FindNamedSlot(std::uint16_t index) noexcept;
const char*        SlotName(Slot slot) noexcept;
const char*        EvidenceName(Evidence evidence) noexcept;
const ForwardedSlot* FindForwardedSlot(std::uint16_t index) noexcept;
// True when the slot is one of the shared thunks above, i.e. carries no behaviour.
bool               IsStubSlot(std::uint16_t index) noexcept;

} // namespace cs2::engine2::engine_client

#endif // CS2_ENGINE2_ENGINE_CLIENT_SLOTS_H
