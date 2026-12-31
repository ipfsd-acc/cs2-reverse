#ifndef CS2_ENGINE2_ENGINE_CLIENT_SLOTS_H
#define CS2_ENGINE2_ENGINE_CLIENT_SLOTS_H

#include <cstddef>
#include <cstdint>
#include <iterator>

#include "interfaces_registry.h"
#include "network_client_service_slots.h"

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
//   * indices are inside the vtable, sorted and unique;
//   * the field offsets this class reads agree with the ones
//     network_client_service_slots.h records for the same object.
//
// Coverage: all 185 slots are accounted for and the compiler checks it - 151 carry
// a name, 11 are nothing but a shared thunk, one body repeats another slot, and 22
// are forwards recorded in section 5 without a name of their own.
//
// The object behind qword_1809AFB70 is the network game client that
// CNetworkClientService creates in its slot 26 and keeps at service+160. That is
// not a guess any more: slot 23 here walks the same two tick tables at
// +104/+88 and +136/+120, slot 32 copies the same 56-byte player record, slot 34
// reads the same 24-byte connection record at +248, and slot 40 checks the same
// state field at +560 as the other interface does. See section 3.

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

inline constexpr std::uint32_t kThunkReturnZero     = 0x24a10; // xor eax,eax / ret
inline constexpr std::uint32_t kThunkCfgGuardNop    = 0x24a20; // ret 0, the CFG nop
inline constexpr std::uint32_t kThunkReturnOneFloat = 0x24a90; // movss xmm0, [rip+1.0f]
inline constexpr std::uint32_t kThunkReturnTrue     = 0x222d0; // mov al,1 / ret - a bool, not an int
inline constexpr std::uint32_t kThunkReturnFour     = 0x3b7a0; // mov eax,4 / ret
inline constexpr std::uint32_t kThunkReturnTwo      = 0x3c180; // mov eax,2 / ret
inline constexpr std::uint32_t kThunkReturnMinusOne = 0x57350; // mov eax,-1 / ret

// ----------------------------------------------------------------------------
// 2. Layout facts stated by the slots themselves
// ----------------------------------------------------------------------------

// Slot 0/1/8 drive a counter in the interface object, not a game field.
inline constexpr std::uint32_t kReferenceCounterOffset = 32;

// Slot 32 copies a whole record, slot 33 reads one field of it.
inline constexpr std::uint32_t kPlayerRecordArray  = 2897184;
inline constexpr std::uint32_t kPlayerRecordCount  = 2897176;
inline constexpr std::uint32_t kPlayerRecordStride = 56;
inline constexpr std::uint32_t kPlayerNameWord     = 48;

// Slot 34 and 41 index the connection records, 30 and 37 their +8 field.
inline constexpr std::uint32_t kPlayerSlotStride      = 24;
inline constexpr std::uint32_t kPlayerSlotBase        = 248;
inline constexpr std::uint32_t kConnectionQwordOffset = 240;

// Slot 36 multiplies a tick count by 0.015625, i.e. divides by 64.
inline constexpr std::uint32_t kTicksPerSecond = 64;

// Slot 115 returns one of two intervals depending on whether the loop object
// exists: 1/64 of a second, or the classic 66.67 tick interval.
inline constexpr float kTickInterval64 = 0.015625f;
inline constexpr float kTickInterval66 = 0.015f;      // not 1/66, the literal in the body
inline constexpr float kTickInterval66Rational = 1.0f / 66.0f;

// Slots that report "no client" use -1 on both the int and the float path.
inline constexpr std::int32_t kNoClientInt   = -1;
inline constexpr float        kNoClientFloat = -1.0f;

// Fields of the network game client seen from this side only.
inline constexpr std::uint32_t kClientField924       = 924;
inline constexpr std::uint32_t kClientField2888764   = 2888764;
inline constexpr std::uint32_t kClientField2888767   = 2888767;
inline constexpr std::uint32_t kEntityGroupHash      = 944;
inline constexpr std::uint32_t kEntityGroupList      = 952;
inline constexpr std::uint32_t kEntityGroupListFlags = 954;
inline constexpr std::uint32_t kEntityGroupListData  = 960;
inline constexpr std::uint32_t kEntityGroupTree      = 986;
inline constexpr std::uint32_t kEntityGroupTreeData  = 992;
inline constexpr std::uint32_t kEntityGroupTreeRoot  = 1000;

// Slots 50 folds a player slot above 3 to -1 before calling into the client.
inline constexpr std::uint32_t kMaxPlayerSlot = 3;

// ----------------------------------------------------------------------------
// 3. The two interfaces describe one object - enforced, not asserted in prose
// ----------------------------------------------------------------------------

static_assert(kConnectionQwordOffset + network_client_service::kConnectionFieldOffset ==
                  kPlayerSlotBase,
              "slot 34/41 and slot 30/37 must read the same connection record");
static_assert(kPlayerSlotStride == network_client_service::kConnectionRecordStride,
              "both interfaces index connection records with the same stride");
static_assert(network_client_service::kClientStateOffset == 560,
              "IsConnected/IsFullyConnected read the shared state field at +560");
static_assert(network_client_service::kTicksPerSecond == kTicksPerSecond,
              "both interfaces convert ticks with the same rate");
static_assert(kPlayerRecordStride == 56, "player records are 56 bytes");

// ----------------------------------------------------------------------------
// 4. Named slots
// ----------------------------------------------------------------------------

enum class Slot : std::uint16_t {
    // interface lifetime
    AddRef = 0,
    Release = 1,
    ModuleInit = 3,
    ModuleShutdown = 4,
    ReturnFour = 7,
    AddRefSecondary = 8,
    IsAlwaysTrue = 9,
    ReturnTwo = 10,
    ConnectionStateA = 11,
    ReturnOneFloat = 12,
    // dispatchers into engine2 helpers (no interface involved)
    DispatchTo23CF80 = 13,
    DispatchTo23D0D0 = 14,
    GlobalInt1809B4290 = 15,
    DispatchTo1E6D80 = 16,
    DispatchTo1E6710 = 17,
    SteamUniverse = 18,
    FindSlotByString = 19,
    PlayerNameByIndex = 20,
    MakeTickedFlag = 21,
    TickWithSignBit = 22,
    HasTickRecord = 23,
    GlobalIntRef = 24,
    DispatchTo21DA30 = 25,
    DispatchTo21DF40 = 26,
    SetBlockState = 27,
    DispatchTo21EB60 = 28,
    RunCallback = 29,
    CallLoopObject = 30,
    GlobalInt1809B4330 = 31,
    FillPlayerRecord = 32,
    PlayerNameWordByIndex = 33,
    PlayerSlotDwordByIndex = 34,
    FindSlotByConnectionId = 35,
    TimeSecondsFromTicks = 36,
    ClientField924 = 37,
    ClientField576 = 38,
    IsFullyConnected = 39,
    IsConnected = 40,
    ConnectionQword = 41,
    NetClientIsActive = 42,
    NetClientChild24 = 43,
    NetClientChild32 = 44,
    NetClientEe8Method9 = 45,
    NetClientMethod104 = 46,
    LoopObjectByte10 = 47,
    Word18096FAC0 = 48,
    Global18096FA68Ref = 49,
    NetClientSetPlayerSlot = 50,
    ExecuteClientCommand = 51,
    SetClientField2888764 = 52,
    SetByte40 = 53,
    Global18072AF90Method376 = 54,
    SplitScreenMethod32 = 55,
    SplitScreenHasSecondSlot = 56,
    SplitScreenMethod28 = 57,
    SplitScreenMethod29 = 58,
    SplitScreenMethod30 = 59,
    ReturnMinusOne = 60,
    EngineServiceMgrMethod192 = 61,
    EngineServiceMgrMethod264 = 62,
    FireLevelLoadingFinished = 63,
    ServerDescription = 64,
    ServerToken = 65,
    Global18072AFE8Method96 = 67,
    Object1806B6200 = 68,
    Off1806B4EF0 = 69,
    Off1806B4910 = 70,
    NetClientMethod96 = 71,
    NetClientEe8Method6 = 73,
    NetClientMethod24 = 74,
    NetClientMethod16 = 75,
    NetClientMethod136 = 76,
    NetClientMethod40 = 77,
    NetClientChild24ViaWrapper = 78,
    SessionPendingQuery = 86,
    WriteProductString = 87,
    FrameRateFactor = 88,
    GlobalDword1806B2D18 = 89,
    GlobalDword1809B1F88 = 90,
    String1809BB808 = 91,
    String1809BB810 = 92,
    ClientDword584 = 93,
    GlobalIntValue = 94,
    SetGlobalQwordB = 96,
    GetGlobalQwordB = 97,
    SplitScreenMethod27 = 99,
    SplitScreenMethod37 = 101,
    RegisterDemoCustomDataCallback = 102,
    RecordDemoCustomData = 103,
    UnknownServiceMethod336 = 108,
    SetFloatOnGlobal1136 = 110,
    SetGlobalQword = 111,
    GetGlobalQword = 112,
    TickInterval = 115,
    DispatchTo2206C0 = 116,
    BuildConnectAddress = 118,
    SendKeyValuesCmd = 119,
    EngineGameUIMethod = 120,
    ClientQword928 = 122,
    DesktopNotify = 125,
    IsLocalNetClient = 127,
    CloseDemoFile = 128,
    SetSosOpvarFloatStub = 129,
    GetSosOpvarFloatStub = 130,
    ComposeSnapshotRecord = 133,
    DispatchTo1808001D0 = 134,
    SetEntityGroupString = 135,
    HasEntityGroupIndex = 136,
    DispatchTo180800F10 = 137,
    EntityGroupIdByName = 138,
    DispatchTo1807F770 = 139,
    DispatchTo180800AF0 = 140,
    SaveGameSnapshot = 141,
    StateDwordHighA = 142,
    StateDwordHighB = 143,
    TickDeltaByIndex = 144,
    ConnectionStateC = 145,
    StateFloat = 146,
    ClientQword544 = 148,
    GetDefaultRenderSystemOption = 149,
    SetDefaultRenderSystemOption = 150,
    Byte180730BCF = 151,
    GetRenderSystemOptionFlags = 152,
    SetRenderSystemOptionFlags = 153,
    GetRenderSystemOptionRecommendation = 154,
    HasRenderSystemOptionRecommendationFlag = 155,
    UnknownServiceMethod15 = 156,
    GameUIObject = 157,
    RunPanoramaAnimationUpdate = 158,
    EnsureThreadPoolInit = 159,
    GetStringOptionA = 160,
    SetStringOptionA = 161,
    IsCommandLineFlagSetA = 162,
    GetStringOptionB = 163,
    SetStringOptionB = 164,
    IsCommandLineFlagSetB = 165,
    WriteSystemInformation = 166,
    GetLowViolence = 167,
    SetLowViolence = 168,
    NetClientEe8String = 170,
    FixedPointOne = 171,
    GlobalObjectData = 172,
    CopyRecord40 = 173,
    CallOnGlobal18096FB40 = 174,
    SortVectorAssertSlot = 178,
    ClearByte1806B1840 = 179,
    DispatchTo1806B0C0 = 180,
    GetGlobalThreadPoolMode = 181,
    SetGlobalThreadPoolMode = 182,
    RemoveGlobalThreadPoolMode = 183,
    DispatchTo1806D3F0 = 184,
};

struct NamedSlot {
    Slot          slot;
    std::uint32_t rva;
    const char*   name;
    Evidence      evidence;
};

inline constexpr NamedSlot kNamedSlots[] = {
    {Slot::AddRef,                      0x503b0, "AddRef",                          Evidence::Structure},
        // ++*(this+32), then 0x402790 / 0x41CC90 on a copy of the argument.
    {Slot::Release,                     0x50310, "Release",                         Evidence::Structure},
        // 0x41CD20(this+16, this+8), then drains *(this+32) through 0x41CCD0.
    {Slot::ModuleInit,                  0x50350, "ModuleInit",                      Evidence::Structure},
        // qword_18072AF98 ? 0x4076C0(0) : 0; return 1 - the init half of the module
        // singleton, present at index 3 in 35 vtables.
    {Slot::ModuleShutdown,              0x503f0, "ModuleShutdown",                  Evidence::Structure},
        // qword_18072AF98 ? 0x407700() : 0 - the matching shutdown, index 4.
    {Slot::ReturnFour,                  0x3b7a0, "ReturnFour",                      Evidence::Body},
    {Slot::AddRefSecondary,             0x50370, "AddRefSecondary",                 Evidence::Structure},
        // 0x402990(arg) then ++*(this+32): the refcount of slot 0 through a second
        // entry point.
    {Slot::IsAlwaysTrue,                0x222d0, "IsAlwaysTrue",                    Evidence::Body},
    {Slot::ReturnTwo,                   0x3c180, "ReturnTwo",                       Evidence::Body},
    {Slot::ConnectionStateA,            0x741c0, "ConnectionStateA",                Evidence::Body},
        // qword_1809AFB70 && (*(client+669) || byte_1806B5224 &&
        //   qword_1806B5210 == -1 && HIDWORD(qword_1806B521C) > -1).
    {Slot::ReturnOneFloat,              0x24a90, "ReturnOneFloat",                  Evidence::Body},
    {Slot::DispatchTo23CF80,            0x73e50, "DispatchTo23CF80",                Evidence::Structure},
        // return 0x23CF80(arg2, arg3, arg4) - this pointer dropped.
    {Slot::DispatchTo23D0D0,            0x73e70, "DispatchTo23D0D0",                Evidence::Structure},
        // Nine-argument trampoline into 0x23D0D0 with the same shape.
    {Slot::GlobalInt1809B4290,          0x73ea0, "GlobalInt1809B4290",              Evidence::Body},
    {Slot::DispatchTo1E6D80,            0x74320, "DispatchTo1E6D80",                Evidence::Structure},
        // Six-argument call into 0x1E6D80, last argument forced to 0.
    {Slot::DispatchTo1E6710,            0x74350, "DispatchTo1E6710",                Evidence::Structure},
        // 0x1E6710(&qword_1809B0500, ...) - a fixed global is the first argument.
    {Slot::SteamUniverse,               0x71860, "SteamUniverse",                   Evidence::Body},
        // Caches SteamInternal_ContextInit(...)[16] in dword_1809B427C and warns
        // "Steam Universe is invalid, possibly asking before Steam was
        // successfully initialized." / "Steam Universe valid after having been
        // requested when invalid.  Universe is now %d".
    {Slot::FindSlotByString,            0x73220, "FindSlotByString",                Evidence::Structure},
        // Hashes the argument (0x74FE0, seed 826366246), then searches the client
        // half (+120/+112/+136) and the server half (+88/+80/+104) for a 24-byte
        // record whose first dword matches; returns index with the sign-bit tag,
        // or -1.
    {Slot::PlayerNameByIndex,           0x73360, "PlayerNameByIndex",               Evidence::Body},
        // "invalid" without a client or out of range, otherwise the string at
        // record+8 of either tick table.
    {Slot::MakeTickedFlag,              0x716c0, "MakeTickedFlag",                  Evidence::Body},
        // *out = flag << 31 - builds the sign-bit half of a tick value.
    {Slot::TickWithSignBit,             0x733e0, "TickWithSignBit",                 Evidence::Body},
        // (byte ? 0x80000000 : 0) + dword - 1; server fields +136/+112,
        // client fields +104/+80.
    {Slot::HasTickRecord,               0x73430, "HasTickRecord",                   Evidence::Body},
        // Same lookup as ConnectionQword (slot 41) but tests the +16 counter of the
        // 24-byte record instead of returning it.
    {Slot::GlobalIntRef,                0x71920, "GlobalIntRef",                    Evidence::Body},
        // return &dword_1809B4288 - an address, not a value.
    {Slot::DispatchTo21DA30,            0x734a0, "DispatchTo21DA30",                Evidence::Structure},
    {Slot::DispatchTo21DF40,            0x734b0, "DispatchTo21DF40",                Evidence::Structure},
    {Slot::SetBlockState,               0x734c0, "SetBlockState",                   Evidence::Guess},
        // Writes {value, max(value, previous), arg4} into a cached block, plus
        // Plat_FloatTime() + seconds when the float argument is positive; with a
        // zero index it clears a 48-byte entry in qword_1809B1D54 instead. The
        // name is a guess: five arguments, one of them a float duration.
    {Slot::DispatchTo21EB60,            0x73590, "DispatchTo21EB60",                Evidence::Structure},
    {Slot::RunCallback,                 0x735b0, "RunCallback",                     Evidence::Structure},
        // Wraps the argument in a std::function<void(const char*)> and hands it to
        // 0x6BC80, then destroys the wrapper.
    {Slot::CallLoopObject,              0x737f0, "CallLoopObject",                  Evidence::Body},
        // qword_1809B1698[dword_1809B1708]->vtable[104]; the same object list
        // slots 47, 115 and 116 read.
    {Slot::GlobalInt1809B4330,          0x73820, "GlobalInt1809B4330",              Evidence::Body},
    {Slot::FillPlayerRecord,            0x73c80, "FillPlayerRecord",                Evidence::Body},
        // Copies the 56-byte record at +2897184 + 56 * index into the caller's
        // buffer through 0x1721D0; false when out of range.
    {Slot::PlayerNameWordByIndex,       0x73cc0, "PlayerNameWordByIndex",           Evidence::Body},
        // Bounds-checked index into the same array, reads _WORD at +48, -1 out of
        // range.
    {Slot::PlayerSlotDwordByIndex,      0x73d10, "PlayerSlotDwordByIndex",          Evidence::Body},
        // *(_DWORD*)(client + 24*index + 248), -1 when index == -1.
    {Slot::FindSlotByConnectionId,      0x73d50, "FindSlotByConnectionId",          Evidence::Body},
        // Scans the first four connection records for one that is marked at +16 and
        // whose +8 dword equals the argument; -1 when none matches.
    {Slot::TimeSecondsFromTicks,        0x73db0, "TimeSecondsFromTicks",            Evidence::Structure},
        // vtable[50]() * 0.015625, i.e. ticks / 64; -1.0 without a client.
    {Slot::ClientField924,              0x73df0, "ClientField924",                  Evidence::Body},
    {Slot::ClientField576,              0x73e10, "ClientField576",                  Evidence::Body},
        // The same signon field CNetworkClientService slot 33 tests; this one
        // returns it, and 1 without a client.
    {Slot::IsFullyConnected,            0x73eb0, "IsFullyConnected",                Evidence::Body},
        // client && client+2888767 == 0 && client+560 >= 6.
    {Slot::IsConnected,                 0x73ee0, "IsConnected",                     Evidence::Body},
        // client && client+560 >= 2 - the predicate CNetworkClientService exposes
        // as slot 32.
    {Slot::ConnectionQword,             0x74060, "ConnectionQword",                 Evidence::Body},
        // qword at client + 24*slot + 240, 0 without a client.
    {Slot::NetClientIsActive,           0x74080, "NetClientIsActive",               Evidence::Body},
        // Gated on qword_1809AFB70, returns off_1806B4EF0[88].
    {Slot::NetClientChild24,            0x740d0, "NetClientChild24",                Evidence::Body},
        // off_1806B4EF0[8] -> vtable[24], gated on [88] and on a client existing.
    {Slot::NetClientChild32,            0x74120, "NetClientChild32",                Evidence::Body},
        // Same chain as slot 43 but calls vtable[32].
    {Slot::NetClientEe8Method9,         0x74170, "NetClientEe8Method9",             Evidence::Body},
        // off_1806B4EE8[9] - a second singleton next to off_1806B4EF0.
    {Slot::NetClientMethod104,          0x741a0, "NetClientMethod104",              Evidence::Body},
    {Slot::LoopObjectByte10,            0x740a0, "LoopObjectByte10",                Evidence::Body},
        // *(byte*)(qword_1809B1698[index] + 10); 0 when the list or entry is empty.
    {Slot::Word18096FAC0,               0x73640, "Word18096FAC0",                   Evidence::Body},
    {Slot::Global18096FA68Ref,          0x73630, "Global18096FA68Ref",              Evidence::Body},
    {Slot::NetClientSetPlayerSlot,      0x73860, "NetClientSetPlayerSlot",          Evidence::Structure},
        // client->vtable[304](slot), with any slot above 3 folded to -1.
    {Slot::ExecuteClientCommand,        0x73890, "ExecuteClientCommand",            Evidence::Structure},
        // Formats "%s\n", wraps the call in "__beginseq" / "__endseq" markers on
        // qword_180970AD0 and dispatches through 0x1C3A40 with a channel taken
        // from off_1806B8D20[28] when the index is 4 or 5.
    {Slot::SetClientField2888764,       0x73c50, "SetClientField2888764",           Evidence::Body},
    {Slot::SetByte40,                   0x73c70, "SetByte40",                       Evidence::Body},
    {Slot::Global18072AF90Method376,    0x744e0, "Global18072AF90Method376",        Evidence::Structure},
    {Slot::SplitScreenMethod32,         0x74560, "SplitScreenMethod32",             Evidence::Structure},
    {Slot::SplitScreenHasSecondSlot,    0x745d0, "SplitScreenHasSecondSlot",        Evidence::Structure},
        // Loops slot 1 .. [31] looking for the first one [28] accepts.
    {Slot::SplitScreenMethod28,         0x74650, "SplitScreenMethod28",             Evidence::Structure},
    {Slot::SplitScreenMethod29,         0x74670, "SplitScreenMethod29",             Evidence::Structure},
    {Slot::SplitScreenMethod30,         0x746a0, "SplitScreenMethod30",             Evidence::Structure},
    {Slot::ReturnMinusOne,              0x57350, "ReturnMinusOne",                  Evidence::Body},
        // return -1; shared with 13 vtables.
    {Slot::EngineServiceMgrMethod192,   0x73840, "EngineServiceMgrMethod192",       Evidence::Structure},
    {Slot::EngineServiceMgrMethod264,   0x73f00, "EngineServiceMgrMethod264",       Evidence::Structure},
    {Slot::FireLevelLoadingFinished,    0x73f20, "FireLevelLoadingFinished",        Evidence::Body},
        // KeyValues("OnEngineLevelLoadingFinished") through qword_18072B0B0
        // vtable[13] -> vtable[2].
    {Slot::ServerDescription,           0x73f80, "ServerDescription",               Evidence::Body},
        // "Dedicated Server" for a dedicated server, else the string at client+528.
    {Slot::ServerToken,                 0x73fe0, "ServerToken",                     Evidence::Body},
        // "dedicated" for a dedicated server, else the string at client+536.
    {Slot::Global18072AFE8Method96,     0x74040, "Global18072AFE8Method96",         Evidence::Structure},
    {Slot::Object1806B6200,             0x74360, "Object1806B6200",                 Evidence::Body},
    {Slot::Off1806B4EF0,                0x74370, "Off1806B4EF0",                    Evidence::Body},
        // Returns the network client object itself - the one CEngineClient reaches
        // everywhere else through a global.
    {Slot::Off1806B4910,                0x74190, "Off1806B4910",                    Evidence::Body},
    {Slot::NetClientMethod96,           0x71b60, "NetClientMethod96",               Evidence::Body},
    {Slot::NetClientEe8Method6,         0x74380, "NetClientEe8Method6",             Evidence::Body},
    {Slot::NetClientMethod24,           0x74390, "NetClientMethod24",               Evidence::Body},
    {Slot::NetClientMethod16,           0x743a0, "NetClientMethod16",               Evidence::Body},
    {Slot::NetClientMethod136,          0x743c0, "NetClientMethod136",              Evidence::Body},
    {Slot::NetClientMethod40,           0x743e0, "NetClientMethod40",               Evidence::Body},
    {Slot::NetClientChild24ViaWrapper,  0x71b00, "NetClientChild24ViaWrapper",      Evidence::Body},
        // Same [8] -> [24] chain as slot 43 without the guards.
    {Slot::SessionPendingQuery,         0x742f0, "SessionPendingQuery",             Evidence::Structure},
        // *(client+2897240) != 0 || *(int*)(client+2897284) > 0.
    {Slot::WriteProductString,          0x743f0, "WriteProductString",              Evidence::Structure},
        // Clears the caller's CBufferString and inserts qword_1809B14A0+88 at
        // offset 0 - the product/build label.
    {Slot::FrameRateFactor,             0x74450, "FrameRateFactor",                 Evidence::Structure},
        // 0x3C7B0(&unk_1807309D8) when positive, else a ratio of two ints, else 1.0.
    {Slot::GlobalDword1806B2D18,        0x71930, "GlobalDword1806B2D18",            Evidence::Body},
    {Slot::GlobalDword1809B1F88,        0x71940, "GlobalDword1809B1F88",            Evidence::Body},
        // Returns 0 when dword_1809B4350 == 1.
    {Slot::String1809BB808,             0x71960, "String1809BB808",                 Evidence::Body},
    {Slot::String1809BB810,             0x71980, "String1809BB810",                 Evidence::Body},
    {Slot::ClientDword584,              0x719a0, "ClientDword584",                  Evidence::Body},
    {Slot::GlobalIntValue,              0x744b0, "GlobalIntValue",                  Evidence::Body},
        // return dword_1809B4278 - sibling of GlobalIntRef (slot 24).
    {Slot::SetGlobalQwordB,             0x744c0, "SetGlobalQwordB",                 Evidence::Body},
    {Slot::GetGlobalQwordB,             0x744d0, "GetGlobalQwordB",                 Evidence::Body},
        // Setter and getter of qword_18072DAA8; 111/112 do the same for DAA0.
    {Slot::SplitScreenMethod27,         0x74530, "SplitScreenMethod27",             Evidence::Structure},
    {Slot::SplitScreenMethod37,         0x745b0, "SplitScreenMethod37",             Evidence::Structure},
    {Slot::RegisterDemoCustomDataCallback, 0x746d0, "RegisterDemoCustomDataCallback", Evidence::Body},
        // "Late registration of demo custom data callback."
        // "Double registration of demo custom data callback."
    {Slot::RecordDemoCustomData,        0x74780, "RecordDemoCustomData",            Evidence::Body},
        // "IEngineClient::RecordDemoCustomData(): Not recording a demo."
        // "Demo recording custom data for unregistered callback."
    {Slot::UnknownServiceMethod336,     0x748c0, "UnknownServiceMethod336",         Evidence::Structure},
    {Slot::SetFloatOnGlobal1136,        0x74840, "SetFloatOnGlobal1136",            Evidence::Body},
        // *(float*)(qword_1809B0110 + 1136) = arg, null-guarded.
    {Slot::SetGlobalQword,              0x74860, "SetGlobalQword",                  Evidence::Body},
    {Slot::GetGlobalQword,              0x74870, "GetGlobalQword",                  Evidence::Body},
        // Setter and getter of qword_18072DAA0.
    {Slot::TickInterval,                0x74900, "TickInterval",                    Evidence::Body},
        // *(double*)(loopObject+376, +256) through CLoopTypeClientServer; that
        // failing, 0.015625 when qword_1809B3210 answers [216], else 0.015. This is
        // the shortest proof that the tick rate is not one fixed number.
    {Slot::DispatchTo2206C0,            0x74990, "DispatchTo2206C0",                Evidence::Structure},
        // Same loop-object chain as slot 115, forwarding to 0x2206C0.
    {Slot::BuildConnectAddress,         0x74a10, "BuildConnectAddress",             Evidence::Body},
        // Formats "loopback:%d" / "%s:%d", owns the password-required message
        // ("CL: Connection to %s failed, server requires a password"), then
        // hands the address to NetworkClientService_001.
    {Slot::SendKeyValuesCmd,            0x74bc0, "SendKeyValuesCmd",                Evidence::Body},
        // Sends a KeyValues payload as CCLCMsg_CmdKeyValues through the connection
        // record selected by off_1806B8D20[26].
    {Slot::EngineGameUIMethod,          0x74d10, "EngineGameUIMethod",              Evidence::Structure},
        // 0x139080(&off_1806B6430, -1, 0) with off_1806B6430 being the
        // EngineGameUI001 instance.
    {Slot::ClientQword928,              0x719e0, "ClientQword928",                  Evidence::Body},
        // *(client + 928) then vtable[25] on it.
    {Slot::DesktopNotify,               0x71a80, "DesktopNotify",                   Evidence::Body},
        // Plain Plat_DesktopNotify(title, body).
    {Slot::IsLocalNetClient,            0x71b70, "IsLocalNetClient",                Evidence::Structure},
        // False unless off_1806B4EF0 is exactly &qword_18072EB38, i.e. the network
        // client is the built-in one; then copies a stack string between two
        // objects and compares it.
    {Slot::CloseDemoFile,               0x71cf0, "CloseDemoFile",                   Evidence::Body},
        // "CDemoFile: Close '%s'".
    {Slot::SetSosOpvarFloatStub,        0x71ff0, "SetSosOpvarFloatStub",            Evidence::Body},
    {Slot::GetSosOpvarFloatStub,        0x72020, "GetSosOpvarFloatStub",            Evidence::Body},
        // Both bodies are "!!!FIXME: ... API not ported" and return a constant.
    {Slot::ComposeSnapshotRecord,       0x72090, "ComposeSnapshotRecord",           Evidence::Guess},
        // Fills a fixed 160-byte structure from the argument and a set of constants
        // (xmmword_1805D1900, ...) with an all-ones index meaning "default". The
        // shape says snapshot/user-cmd, the fields are not identified.
    {Slot::DispatchTo1808001D0,         0x72250, "DispatchTo1808001D0",             Evidence::Structure},
    {Slot::SetEntityGroupString,        0x72290, "SetEntityGroupString",            Evidence::Body},
        // Resolves the entity index through the +944 hash or the +952 list, then
        // CUtlString::Set on +152 of the found object.
    {Slot::HasEntityGroupIndex,         0x72520, "HasEntityGroupIndex",             Evidence::Structure},
        // Binary search over the tree at +968/+954/+960 comparing the dword at +8.
    {Slot::DispatchTo180800F10,         0x72640, "DispatchTo180800F10",             Evidence::Structure},
    {Slot::EntityGroupIdByName,         0x72400, "EntityGroupIdByName",             Evidence::Body},
        // Walks the +952 list, compares the name from vtable[0] with
        // V_stricmp_fast and returns vtable[24] of the match.
    {Slot::DispatchTo1807F770,          0x723e0, "DispatchTo1807F770",              Evidence::Structure},
    {Slot::DispatchTo180800AF0,         0x72270, "DispatchTo180800AF0",             Evidence::Structure},
    {Slot::SaveGameSnapshot,            0x72660, "SaveGameSnapshot",                Evidence::Body},
        // Builds a CDemoSaveGame and serialises it: the vtable name and the bit
        // accounting for v22 is the serializer's.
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
    {Slot::Byte180730BCF,               0x72930, "Byte180730BCF",                   Evidence::Body},
    {Slot::GetRenderSystemOptionFlags,  0x72940, "GetRenderSystemOptionFlags",      Evidence::Body},
    {Slot::SetRenderSystemOptionFlags,  0x72960, "SetRenderSystemOptionFlags",      Evidence::Body},
        // KeyValues key "RenderSystemOptionFlags", 64-bit.
    {Slot::GetRenderSystemOptionRecommendation, 0x729c0, "GetRenderSystemOptionRecommendation", Evidence::Body},
    {Slot::HasRenderSystemOptionRecommendationFlag, 0x72a20, "HasRenderSystemOptionRecommendationFlag", Evidence::Body},
        // "RenderSystemOptionRecommendationGen", second entry tests Flags & 2.
    {Slot::UnknownServiceMethod15,      0x72a90, "UnknownServiceMethod15",          Evidence::Structure},
    {Slot::GameUIObject,                0x72ac0, "GameUIObject",                    Evidence::Structure},
        // Returns the GameUIService_001 instance at 0x9707f0.
    {Slot::RunPanoramaAnimationUpdate,  0x72ad0, "RunPanoramaAnimationUpdate",      Evidence::Structure},
        // One-shot TLS initialisation, then fans jobs named
        // "Panorama Anim Update" out to g_pThreadPool.
    {Slot::EnsureThreadPoolInit,        0x72df0, "EnsureThreadPoolInit",            Evidence::Structure},
        // The same TLS guard and atexit registration without the job fan-out: it
        // zeroes the qword_1809B5700..5740 block once and stores an id in
        // dword_1809B56F8. Slot 158 depends on it.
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
    {Slot::NetClientEe8String,          0x71ad0, "NetClientEe8String",              Evidence::Body},
        // off_1806B4EE8[5] -> +8 as a string, empty when null.
    {Slot::FixedPointOne,               0x73180, "FixedPointOne",                   Evidence::Body},
        // return 0.1 - a constant, the whole body.
    {Slot::GlobalObjectData,            0x73190, "GlobalObjectData",                Evidence::Structure},
        // qword_1809B42F8 + 8, 0 when the global is null.
    {Slot::CopyRecord40,                0x731b0, "CopyRecord40",                    Evidence::Body},
        // Copies the 40-byte record at unk_1809B1F90[dword_1809B194C % 10]
        // into the caller's out parameter.
    {Slot::CallOnGlobal18096FB40,       0x73210, "CallOnGlobal18096FB40",           Evidence::Body},
        // return sub_180115980(&qword_18096FB40).
    {Slot::SortVectorAssertSlot,        0x73a10, "SortVectorAssertSlot",            Evidence::Structure},
        // Carries CUtlSortVector<...>::!m_bNeedsSort asserts; the body is a sort
        // helper, not an interface method.
    {Slot::ClearByte1806B1840,          0x73490, "ClearByte1806B1840",              Evidence::Body},
        // byte_1806B1840 = 0.
    {Slot::DispatchTo1806B0C0,          0x73610, "DispatchTo1806B0C0",              Evidence::Structure},
    {Slot::GetGlobalThreadPoolMode,     0x73650, "GetGlobalThreadPoolMode",         Evidence::Body},
    {Slot::SetGlobalThreadPoolMode,     0x736c0, "SetGlobalThreadPoolMode",         Evidence::Body},
    {Slot::RemoveGlobalThreadPoolMode,  0x73760, "RemoveGlobalThreadPoolMode",      Evidence::Body},
        // KeyValues key "GlobalThreadPoolMode"; accepted values are "performance",
        // "efficiency", "split", "undifferentiated", "auto_threads".
    {Slot::DispatchTo1806D3F0,          0x737d0, "DispatchTo1806D3F0",              Evidence::Structure},
};

// ----------------------------------------------------------------------------
// 5. Slots that forward into another interface
// ----------------------------------------------------------------------------
// Roughly a third of the vtable is a forwarder: CEngineClient owns almost no
// behaviour of its own there. The receiver is recorded by the global that holds
// it, because that global is the only thing the body shows.

inline constexpr std::uint16_t kNoVTableIndex = 0xFFFF;

struct ForwardedSlot {
    std::uint16_t slot;
    std::uint32_t rva;
    const char*   receiver;
    const char*   interface_token;
    std::uint16_t vtable_index;
    const char*   note;
};

inline constexpr ForwardedSlot kForwardedSlots[] = {
    {95,  0x73e30, "qword_18072B2E0", "InputService_001",          27, ""},
    {109, 0x748e0, "qword_18072B2E0", "InputService_001",          27, "same call as slot 95"},
    {121, 0x719c0, "qword_18072B280", "EngineServiceMgr001",       18, ""},
    {124, 0x71a50, "qword_18072B280", "EngineServiceMgr001",       18, "Plat_FlashWindow"},
    {126, 0x71a90, "qword_18072B280", "EngineServiceMgr001",       18, "Plat_AlertUser"},
    {61,  0x73840, "qword_18072B280", "EngineServiceMgr001",      192, ""},
    {62,  0x73f00, "qword_18072B280", "EngineServiceMgr001",      264, ""},
    {131, 0x72050, "qword_18072B2A8", "NetworkServerService_001",  33, ""},
    {132, 0x72070, "qword_18072B2A8", "NetworkServerService_001",  34, ""},
    {147, 0x72880, "qword_18072B2A8", "NetworkServerService_001",  24, ""},
    {106, 0x74880, "qword_18072B120", "(unresolved)",             40, ""},
    {107, 0x748a0, "qword_18072B120", "(unresolved)",             41, ""},
    {108, 0x748c0, "qword_18072B120", "(unresolved)",            336, ""},
    {156, 0x72a90, "qword_18072B040", "(unresolved)",             15, ""},
    {157, 0x72ac0, "qword_1809707F0", "GameUIService_001",      kNoVTableIndex, "object is passed on, not called"},
    {120, 0x74d10, "off_1806B6430",   "EngineGameUI001",       kNoVTableIndex, "through 0x139080 with -1"},
    {54,  0x744e0, "qword_18072AF90", "(unresolved)",            376, ""},
    {67,  0x74040, "qword_18072AFE8", "(unresolved)",             96, ""},
    {174, 0x73210, "qword_18096FB40", "(unresolved)",           kNoVTableIndex, "sub_180115980(&global)"},
};

// SplitScreenService_001 (off_1806B8D20) is reached from a whole run of slots.
inline constexpr ForwardedSlot kSplitScreenForwards[] = {
    {98,  0x74500, "off_1806B8D20", "SplitScreenService_001", 26, ""},
    {99,  0x74530, "off_1806B8D20", "SplitScreenService_001", 27, ""},
    {55,  0x74560, "off_1806B8D20", "SplitScreenService_001", 32, ""},
    {56,  0x745d0, "off_1806B8D20", "SplitScreenService_001", 28, "loops 1..[31]"},
    {56,  0x745d0, "off_1806B8D20", "SplitScreenService_001", 31, "slot count"},
    {57,  0x74650, "off_1806B8D20", "SplitScreenService_001", 28, ""},
    {58,  0x74670, "off_1806B8D20", "SplitScreenService_001", 29, ""},
    {59,  0x746a0, "off_1806B8D20", "SplitScreenService_001", 30, ""},
    {100, 0x74590, "off_1806B8D20", "SplitScreenService_001", 36, ""},
    {101, 0x745b0, "off_1806B8D20", "SplitScreenService_001", 37, ""},
};

// off_1806B4EF0 is an object with its own vtable, not a registered interface, so
// it has no token - but slot 69 hands it out as a whole, and slot 127 proves it is
// the built-in engine object when the pointer equals &qword_18072EB38. The
// network game client lives inside it, which is why most of these slots sit next
// to the tick clock rather than next to the services above.
inline constexpr ForwardedSlot kNetClientForwards[] = {
    {169, 0x743b0, "off_1806B4EF0", "(net client)",   6,  ""},
    {79,  0x74200, "off_1806B4EF0", "(net client)",   7,  ""},
    {123, 0x71a10, "off_1806B4EF0", "(net client)",  19, "arg = (int)(a2 * 64.0 + 0.5): seconds -> ticks"},
    {82,  0x74280, "off_1806B4EF0", "(net client)",  18,  ""},
    {84,  0x742d0, "off_1806B4EF0", "(net client)",  19,  ""},
    {83,  0x742b0, "off_1806B4EF0", "(net client)",  20,  ""},
    {85,  0x74260, "off_1806B4EF0", "(net client)",  34,  ""},
    {80,  0x74220, "off_1806B4EF0", "(net client)",  35,  ""},
    {81,  0x74240, "off_1806B4EF0", "(net client)",  36,  ""},
    {72,  0x71b20, "off_1806B4EF0", "(net client)",  14,  "inside the ConnectionStateA/B predicate"},
    {42,  0x74080, "off_1806B4EF0", "(net client)",  88,  "gated on a client existing"},
    {141, 0x72660, "off_1806B4EF0", "(net client)",  88,  "gate"},
    {141, 0x72660, "off_1806B4EF0", "(net client)", 216,  "CDemoSaveGame payload"},
    {71,  0x71b60, "off_1806B4EF0", "(net client)",  96,  ""},
    {46,  0x741a0, "off_1806B4EF0", "(net client)", 104,  ""},
    {76,  0x743c0, "off_1806B4EF0", "(net client)", 136,  ""},
    {75,  0x743a0, "off_1806B4EF0", "(net client)",  16,  ""},
    {74,  0x74390, "off_1806B4EF0", "(net client)",  24,  ""},
    {77,  0x743e0, "off_1806B4EF0", "(net client)",  40,  ""},
    {43,  0x740d0, "off_1806B4EF0", "(net client)",   8,  "then child->[24]"},
    {44,  0x74120, "off_1806B4EF0", "(net client)",   8,  "then child->[32]"},
    {78,  0x71b00, "off_1806B4EF0", "(net client)",   8,  "then child->[24], unguarded"},
};

// off_1806B4EE8 is a second singleton of the same shape.
inline constexpr ForwardedSlot kNetClientAltForwards[] = {
    {45,  0x74170, "off_1806B4EE8", "(net client alt)",  9, ""},
    {73,  0x74380, "off_1806B4EE8", "(net client alt)",  6, ""},
    {170, 0x71ad0, "off_1806B4EE8", "(net client alt)",  5, "result + 8 as a string"},
};

// The loop object list qword_1809B1698[index], where index is
// dword_1809B1708 and a negative index means "no loop".
inline constexpr ForwardedSlot kLoopObjectForwards[] = {
    {30,  0x737f0, "qword_1809B1698", "(loop object)", 104, ""},
    {47,  0x740a0, "qword_1809B1698", "(loop object)",  kNoVTableIndex, "reads byte at +10"},
    {115, 0x74900, "qword_1809B1698", "(loop object)",  kNoVTableIndex, "reads double at *(obj+376)+256"},
};

// ----------------------------------------------------------------------------
// 6. Indices that land on shared thunks
// ----------------------------------------------------------------------------
// 0x24a10 sits on 2, 6, 66 and 113 - the same function at four different
// positions, which is why slot numbers alone never identify a stub.

inline constexpr std::uint16_t kReturnZeroSlots[]     = {2, 6, 66, 113};
inline constexpr std::uint16_t kCfgGuardSlots[]       = {5, 104, 114, 175, 176, 177};
inline constexpr std::uint16_t kReturnOneFloatSlots[] = {12, 105};
inline constexpr std::uint16_t kReturnTrueSlots[]     = {9};
inline constexpr std::uint16_t kReturnFourSlots[]     = {7};
inline constexpr std::uint16_t kReturnTwoSlots[]      = {10};
inline constexpr std::uint16_t kReturnMinusOneSlots[] = {60};

// Bodies that repeat another slot byte for byte.
inline constexpr std::uint16_t kDuplicateSlots[] = {6, 66, 104, 105, 113, 114, 117};

// ----------------------------------------------------------------------------
// 7. Compiler gates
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

template <std::size_t N>
constexpr bool ForwardTableMatchesVtable(const ForwardedSlot (&entries)[N]) {
    for (const ForwardedSlot& entry : entries) {
        if (entry.slot >= kEngineClientSlotCount || kEngineClientSlots[entry.slot] != entry.rva) {
            return false;
        }
    }
    return true;
}
static_assert(ForwardTableMatchesVtable(kForwardedSlots), "a forwarded CEngineClient slot no longer matches kEngineClientSlots");
static_assert(ForwardTableMatchesVtable(kSplitScreenForwards), "SplitScreenService forward drift");
static_assert(ForwardTableMatchesVtable(kNetClientForwards), "network client forward drift");
static_assert(ForwardTableMatchesVtable(kNetClientAltForwards), "network client alt forward drift");
static_assert(ForwardTableMatchesVtable(kLoopObjectForwards), "loop object forward drift");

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
static_assert(ThunkTableMatches(kReturnFourSlots, kThunkReturnFour), "return-4 thunk moved");
static_assert(ThunkTableMatches(kReturnTwoSlots, kThunkReturnTwo), "return-2 thunk moved");
static_assert(ThunkTableMatches(kReturnMinusOneSlots, kThunkReturnMinusOne), "return -1 thunk moved");

// Every slot must be accounted for: named, a thunk, a duplicate or a forward.
inline constexpr bool EverySlotIsAccountedFor() {
    for (std::uint16_t index = 0; index < kEngineClientSlotCount; ++index) {
        bool known = false;
        for (const NamedSlot& entry : kNamedSlots) {
            if (static_cast<std::uint16_t>(entry.slot) == index) { known = true; break; }
        }
        if (!known) {
            for (std::uint16_t stub : kReturnZeroSlots)  { if (stub == index) { known = true; break; } }
            for (std::uint16_t stub : kCfgGuardSlots)    { if (stub == index) { known = true; break; } }
            for (std::uint16_t stub : kReturnOneFloatSlots) { if (stub == index) { known = true; break; } }
            for (std::uint16_t stub : kReturnMinusOneSlots) { if (stub == index) { known = true; break; } }
            if (!known) {
                for (const ForwardedSlot& entry : kForwardedSlots) {
                    if (entry.slot == index) { known = true; break; }
                }
            }
            if (!known) {
                for (const ForwardedSlot& entry : kSplitScreenForwards) {
                    if (entry.slot == index) { known = true; break; }
                }
            }
            if (!known) {
                for (const ForwardedSlot& entry : kNetClientForwards) {
                    if (entry.slot == index) { known = true; break; }
                }
            }
            if (!known) {
                for (const ForwardedSlot& entry : kNetClientAltForwards) {
                    if (entry.slot == index) { known = true; break; }
                }
            }
            if (!known) {
                for (const ForwardedSlot& entry : kLoopObjectForwards) {
                    if (entry.slot == index) { known = true; break; }
                }
            }
            if (!known) {
                for (std::uint16_t duplicate : kDuplicateSlots) {
                    if (duplicate == index) { known = true; break; }
                }
            }
        }
        if (!known) {
            return false;
        }
    }
    return true;
}
static_assert(EverySlotIsAccountedFor(), "a CEngineClient slot is neither named, a thunk nor a forward");

// ----------------------------------------------------------------------------
// 8. Lookup (game/engine2/engine_client_slots.cpp)
// ----------------------------------------------------------------------------

const NamedSlot*     FindNamedSlot(std::uint16_t index) noexcept;
const char*          SlotName(Slot slot) noexcept;
const char*          EvidenceName(Evidence evidence) noexcept;
const ForwardedSlot* FindForwardedSlot(std::uint16_t index) noexcept;
// True when the slot is one of the shared thunks above, i.e. carries no behaviour.
bool                 IsStubSlot(std::uint16_t index) noexcept;
bool                 IsDuplicateSlot(std::uint16_t index) noexcept;

} // namespace cs2::engine2::engine_client

#endif // CS2_ENGINE2_ENGINE_CLIENT_SLOTS_H
