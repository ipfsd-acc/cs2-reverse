#ifndef CS2_SERVER_SOURCE2_SERVER_SLOTS_H
#define CS2_SERVER_SOURCE2_SERVER_SLOTS_H

#include <cstddef>
#include <cstdint>
#include <iterator>

#include "interfaces_registry.h"

// ============================================================================
// server.dll :: CSource2Server (Source2Server001)
// Reconstructed from server.dll (Build 27459479, imagebase 0x180000000)
// Source of truth: tools/ida/dump_server_slots.py - data/server_slots_pseudocode.txt
// ============================================================================
//
// vtable 0x19848f0, 104 slots. No name is read out of the binary: each entry
// records how much its body proves, and every named slot is checked against
// kSource2ServerSlots by the compiler.
//
// This class is the reason the work moved to server.dll at all. engine2 keeps it
// in qword_1809B0110 and 75 of the 123 CEngineServer slots touch it: 14 dispatch
// through its vtable (+56 slot 7 through +536 slot 67) and the rest read its
// fields - the player array at +624 bounded by +616, the handler pointer at
// +928, the counters deeper in the object. Naming it names those forwards too.
//
// Coverage: all 104 slots carry a name and the compiler checks it.

namespace cs2::server::source2_server {

// How much the body justifies the label.
enum class Evidence : std::uint8_t {
    Body,       // literal, log text, assert text or a named API pins it
    Structure,  // follows from the shape of the code; one of a few readings
    Guess,      // direction only, unconfirmed by a caller
};

// ----------------------------------------------------------------------------
// 1. Layout facts stated by the slots themselves
// ----------------------------------------------------------------------------

// The shared reference counter, the same +32 the engine interfaces use.
inline constexpr std::uint32_t kReferenceCounterOffset = 32;
// Slot 23 writes a flag byte; slots 85 and 86 hand over to the storage at +80.
inline constexpr std::uint32_t kFlagByteOffset = 64;
inline constexpr std::uint32_t kStorageOffset = 80;
// The player array engine2 reaches through its own handle: count at +616, entries
// at +624, the per-player payload one indirection further.
inline constexpr std::uint32_t kClientCountOffset = 616;
inline constexpr std::uint32_t kClientArrayOffset = 624;
// The handler slot 12 installs and slot 28 reads.
inline constexpr std::uintptr_t kHandlerGlobal = 0x181E20590;
// The match system slots 51/52/54/58-62/64/65 go through.
inline constexpr std::uintptr_t kMatchSystemGlobal = 0x182175E98;
inline constexpr std::uint32_t  kMatchSystemOffset = 8552;
inline constexpr std::uint32_t  kMatchSystemAltOffset = 8560;

// ----------------------------------------------------------------------------
// 2. Named slots
// ----------------------------------------------------------------------------

enum class Slot : std::uint16_t {
    ConnectTierLibraries = 0,
    Release = 1,
    ReturnZero = 2,
    Init = 3,
    Shutdown = 4,
    ReportEdictHighWaterMark = 5,
    GlobalE20E00 = 6,
    ReturnFive = 7,
    AddRef = 8,
    ReturnOne = 9,
    ReturnTwo = 10,
    ReturnZeroAlt = 11,
    InstallGlobalHandler = 12,
    ForceS1NetworkStringTable = 13,
    ForwardGlobalE420 = 14,
    WriteSignonMessages = 15,
    PrepareSignonBuffers = 16,
    Global8560Vt16 = 17,
    Global8560Vt8 = 18,
    ApplyGameSettings = 19,
    GameFrame = 20,
    ReturnZeroServer = 21,
    Noop = 22,
    SetByte64 = 23,
    ReturnZeroClients = 24,
    BuildGameTypeString = 25,
    Global46E0Vt480 = 26,
    Global46E0Vt360 = 27,
    IsServerPaused = 28,
    Global46E0Vt368 = 29,
    Global8560Vt40 = 30,
    GetLevelName = 31,
    Global46A0Vt88 = 32,
    HasGlobal335428 = 33,
    NoopRestore = 34,
    AddStartupCallback = 35,
    RemoveStartupCallback = 36,
    ForwardCF20D0 = 37,
    GlobalE3D4D8 = 38,
    NoopThird = 39,
    FormatConnectionSummary = 40,
    NoopFourth = 41,
    GameServerSteamAPIActivated = 42,
    GameServerSteamAPIDeactivated = 43,
    OnHostnameChanged = 44,
    Global46E0Vt728 = 45,
    ReportFrameTiming = 46,
    ReturnZeroSwap = 47,
    OnServerCvarChanged = 48,
    RefreshSuppressedProperties = 49,
    StartupTiming = 50,
    GetStringFromService = 51,
    QueryServiceRecord = 52,
    GetLevelsFromSaveFile = 53,
    Global8552Vt88 = 54,
    ForwardGlobalTable33 = 55,
    NotifyIfEnabledVt16 = 56,
    NotifyIfEnabledVt40 = 57,
    SaveNoRestore = 58,
    Global8552Vt312 = 59,
    Global8552Vt328 = 60,
    Global8552Vt320 = 61,
    Global8552Vt336 = 62,
    LookupByIndex = 63,
    CompareMatchValue = 64,
    CompareMatchValueAlt = 65,
    Forward540200 = 66,
    Forward540290 = 67,
    Forward540320 = 68,
    Forward546AB0 = 69,
    CheckUptimeLimit = 70,
    Forward53FD40 = 71,
    ForwardNullsub1424 = 72,
    ReturnZeroContext = 73,
    Global46E0Vt912 = 74,
    ForwardBAF1D0 = 75,
    FindEntityByName = 76,
    ForwardEntityLookup = 77,
    FindEntityAndCompare = 78,
    ReturnZeroEffects = 79,
    NoopFifth = 80,
    ReportTimedEvent = 81,
    ForwardEntityVtable = 82,
    ForwardEntityVtableAlt = 83,
    FormatClientSummary = 84,
    ForwardStorage = 85,
    ForwardStorageAlt = 86,
    ForwardB66A00 = 87,
    NoopSixth = 88,
    ForwardA991C0 = 89,
    NotifyGlobalServer = 90,
    ReturnZeroStream = 91,
    DumpStringTables = 92,
    Forward2AAB90 = 93,
    NoopSeventh = 94,
    NoopEighth = 95,
    NoopNinth = 96,
    NoopTenth = 97,
    Forward5A8460 = 98,
    QueryAndReleaseString = 99,
    ReturnZeroFinal = 100,
    NoopEleventh = 101,
    WalkGlobalArray = 102,
    ReadDword88 = 103,
};

struct NamedSlot {
    Slot          slot;
    std::uint32_t rva;
    const char*   name;
    Evidence      evidence;
};

inline constexpr NamedSlot kNamedSlots[] = {
    {Slot::ConnectTierLibraries,             0xdcf010,  "ConnectTierLibraries",            Evidence::Body},
        // logs 'ConnectTier1/2/3Libraries - Start' and '- Finish' around the connect
    {Slot::Release,                          0xdcf490,  "Release",                         Evidence::Structure},
        // 0x1816A48C0(this+16, this+8) then drains the counter at this+32
    {Slot::ReturnZero,                       0xdcf4e0,  "ReturnZero",                      Evidence::Body},
        // return 0
    {Slot::Init,                             0xdcf4f0,  "Init",                            Evidence::Body},
        // MathLib_Init, gameeventmanager->Init(), RegisterEngineServices and RegisterLoopModes
    {Slot::Shutdown,                         0xdcf780,  "Shutdown",                        Evidence::Structure},
        // runs a fixed chain of teardown calls through function pointers
    {Slot::ReportEdictHighWaterMark,         0xdcf8a0,  "ReportEdictHighWaterMark",        Evidence::Body},
        // logs 'CSharedEdictChangeInfo high water mark %u\n'
    {Slot::GlobalE20E00,                     0xdcf4d0,  "GlobalE20E00",                    Evidence::Body},
        // return off_181E20E00 - an address, not a value
    {Slot::ReturnFive,                       0xdcefa0,  "ReturnFive",                      Evidence::Body},
        // return 5
    {Slot::AddRef,                           0xdcefb0,  "AddRef",                          Evidence::Structure},
        // 0x18167CC80 on the argument, ++*(this+32) - the shared counter again
    {Slot::ReturnOne,                        0xdcef50,  "ReturnOne",                       Evidence::Body},
        // return 1
    {Slot::ReturnTwo,                        0xdcef60,  "ReturnTwo",                       Evidence::Body},
        // return 2
    {Slot::ReturnZeroAlt,                    0x1b28b0,  "ReturnZeroAlt",                   Evidence::Body},
        // return 0, second entry point
    {Slot::InstallGlobalHandler,             0xdcf920,  "InstallGlobalHandler",            Evidence::Structure},
        // stores a2 into off_181E20590 and writes 0x180CA5F50 into a2[5]
    {Slot::ForceS1NetworkStringTable,        0xdcf960,  "ForceS1NetworkStringTable",       Evidence::Body},
        // logs 'Forcing S1 g_pNetworkStringTable to use version from engine.dll\n'
    {Slot::ForwardGlobalE420,                0xdcf9e0,  "ForwardGlobalE420",               Evidence::Body},
        // off_181E0E420[1](off_181E0E420)
    {Slot::WriteSignonMessages,              0xdcf9f0,  "WriteSignonMessages",             Evidence::Body},
        // logs 'CSource2Server::WriteSignonMessages: Failed to serialize Source1LegacyGameEventList_t\n'
    {Slot::PrepareSignonBuffers,             0xdcfaf0,  "PrepareSignonBuffers",            Evidence::Structure},
        // calls 0x180C56640, then builds the per-thread signon scratch buffers
    {Slot::Global8560Vt16,                   0xdcfbd0,  "Global8560Vt16",                  Evidence::Body},
        // calls (*(qword_182175E98+8560))[16]
    {Slot::Global8560Vt8,                    0xdcfbf0,  "Global8560Vt8",                   Evidence::Body},
        // calls (*(qword_182175E98+8560))[8]
    {Slot::ApplyGameSettings,                0x1ac9a0,  "ApplyGameSettings",               Evidence::Body},
        // logs 'CSource2Server::ApplyGameSettings game settings payload received:\n' and reads the 'game/map' key
    {Slot::GameFrame,                        0xdcfcf0,  "GameFrame",                       Evidence::Body},
        // the frame body: 'GameFrame', beside the gameinterface.cpp __FILE__ string
    {Slot::ReturnZeroServer,                 0xdd0330,  "ReturnZeroServer",                Evidence::Body},
        // return 0
    {Slot::Noop,                             0xdd0340,  "Noop",                            Evidence::Body},
        // empty body, no return value
    {Slot::SetByte64,                        0xdd0350,  "SetByte64",                       Evidence::Body},
        // *(u8*)(this+64) = value
    {Slot::ReturnZeroClients,                0xdd0360,  "ReturnZeroClients",               Evidence::Body},
        // return 0
    {Slot::BuildGameTypeString,              0x1b0660,  "BuildGameTypeString",             Evidence::Body},
        // formats 'g:cs2,gt:%u,gm:%u,sk:%u,%s' through CBufferString
    {Slot::Global46E0Vt480,                  0xdd0370,  "Global46E0Vt480",                 Evidence::Body},
        // qword_1821A46E0[480], or 0
    {Slot::Global46E0Vt360,                  0xdd0390,  "Global46E0Vt360",                 Evidence::Body},
        // qword_1821A46E0[360], or 0
    {Slot::IsServerPaused,                   0xdd03b0,  "IsServerPaused",                  Evidence::Structure},
        // true when the byte at qword_18218ED58+88 is set, 0x180C565B0 reports, or the handler at off_181E20590 is busy
    {Slot::Global46E0Vt368,                  0xdd03f0,  "Global46E0Vt368",                 Evidence::Body},
        // qword_1821A46E0[368] when both arguments are non-null
    {Slot::Global8560Vt40,                   0xdd0410,  "Global8560Vt40",                  Evidence::Body},
        // calls (*(qword_182175E98+8560))[40]
    {Slot::GetLevelName,                     0xdd0430,  "GetLevelName",                    Evidence::Structure},
        // goes through qword_181FDF740 and 0x18058AD60 / 0x18058DD00
    {Slot::Global46A0Vt88,                   0xdd0470,  "Global46A0Vt88",                  Evidence::Body},
        // qword_1821A46A0[88], or 0
    {Slot::HasGlobal335428,                  0xdd0490,  "HasGlobal335428",                 Evidence::Body},
        // return qword_182335428 != 0
    {Slot::NoopRestore,                      0xdd04a0,  "NoopRestore",                     Evidence::Body},
        // empty body
    {Slot::AddStartupCallback,               0xdd04b0,  "AddStartupCallback",              Evidence::Structure},
        // appends the argument to qword_18220F6F0 while dword_18220F6E4 < 16
    {Slot::RemoveStartupCallback,            0xdd04c0,  "RemoveStartupCallback",           Evidence::Structure},
        // linear removal from the same array
    {Slot::ForwardCF20D0,                    0xdd04d0,  "ForwardCF20D0",                   Evidence::Body},
        // return 0x180CF20D0(a2, a3, a4, a5)
    {Slot::GlobalE3D4D8,                     0xdd04f0,  "GlobalE3D4D8",                    Evidence::Body},
        // return off_181E3D4D8 - an address
    {Slot::NoopThird,                        0xdd0500,  "NoopThird",                       Evidence::Body},
        // empty body
    {Slot::FormatConnectionSummary,          0xdd0510,  "FormatConnectionSummary",         Evidence::Structure},
        // walks the connection array and formats through CUtlString::Set
    {Slot::NoopFourth,                       0xdd06c0,  "NoopFourth",                      Evidence::Body},
        // empty body
    {Slot::GameServerSteamAPIActivated,      0xdd06d0,  "GameServerSteamAPIActivated",     Evidence::Body},
        // logs 'CSource2Server::GameServerSteamAPIActivated()\n'
    {Slot::GameServerSteamAPIDeactivated,    0xdd0710,  "GameServerSteamAPIDeactivated",   Evidence::Body},
        // logs 'CSource2Server::GameServerSteamAPIDeactivated()\n'
    {Slot::OnHostnameChanged,                0xdd0760,  "OnHostnameChanged",               Evidence::Body},
        // fires the 'hostname_changed' event
    {Slot::Global46E0Vt728,                  0xdd0840,  "Global46E0Vt728",                 Evidence::Body},
        // qword_1821A46E0[728], or 0
    {Slot::ReportFrameTiming,                0xdd0860,  "ReportFrameTiming",               Evidence::Structure},
        // packs a float and the thread id through the logging path
    {Slot::ReturnZeroSwap,                   0xdd0970,  "ReturnZeroSwap",                  Evidence::Body},
        // return 0
    {Slot::OnServerCvarChanged,              0xdd0980,  "OnServerCvarChanged",             Evidence::Body},
        // fires 'server_cvar' with the 'cvarname' key
    {Slot::RefreshSuppressedProperties,      0xdd0b60,  "RefreshSuppressedProperties",     Evidence::Structure},
        // re-walks the property list, 'MPropertySuppressEnumerator' marks the suppressed branch
    {Slot::StartupTiming,                    0xdd0f10,  "StartupTiming",                   Evidence::Body},
        // logs the 'startup_ServerModuleInit' and 'startup_GameRulesCreated' marks
    {Slot::GetStringFromService,             0xdd10c0,  "GetStringFromService",            Evidence::Structure},
        // takes a CUtlString back from (qword_182175E98+8552)[112]
    {Slot::QueryServiceRecord,               0xdd1160,  "QueryServiceRecord",              Evidence::Structure},
        // calls (qword_182175E98+8552)[56] and purges the CUtlStrings
    {Slot::GetLevelsFromSaveFile,            0xdcfc10,  "GetLevelsFromSaveFile",           Evidence::Body},
        // 'CSource2Server::GetLevelsFromSaveFile' beside the gameinterface.cpp __FILE__ string
    {Slot::Global8552Vt88,                   0xdcfcd0,  "Global8552Vt88",                  Evidence::Body},
        // calls (qword_182175E98+8552)[88]
    {Slot::ForwardGlobalTable33,             0xdd02e0,  "ForwardGlobalTable33",            Evidence::Body},
        // off_181E0BD00[33](..., qword_182395DB8[192])
    {Slot::NotifyIfEnabledVt16,              0xdd0a80,  "NotifyIfEnabledVt16",             Evidence::Structure},
        // only when the argument reports vtable[16] does it call on
    {Slot::NotifyIfEnabledVt40,              0xdd0af0,  "NotifyIfEnabledVt40",             Evidence::Structure},
        // the same guard through vtable[40]
    {Slot::SaveNoRestore,                    0xdd0df0,  "SaveNoRestore",                   Evidence::Body},
        // logs "SV:  can't save, no IEntity2SaveRestore\n"
    {Slot::Global8552Vt312,                  0xdd0e50,  "Global8552Vt312",                 Evidence::Body},
        // calls (qword_182175E98+8552)[312], or 0
    {Slot::Global8552Vt328,                  0xdd0eb0,  "Global8552Vt328",                 Evidence::Body},
        // calls (qword_182175E98+8552)[328], or 0
    {Slot::Global8552Vt320,                  0xdd0e80,  "Global8552Vt320",                 Evidence::Body},
        // calls (qword_182175E98+8552)[320], or 0
    {Slot::Global8552Vt336,                  0xdd0ee0,  "Global8552Vt336",                 Evidence::Body},
        // calls (qword_182175E98+8552)[336]
    {Slot::LookupByIndex,                    0xdd11d0,  "LookupByIndex",                   Evidence::Structure},
        // index >> 9 selects one of 64 pages at qword_182175E98, then the entry inside it
    {Slot::CompareMatchValue,                0xdd1240,  "CompareMatchValue",               Evidence::Structure},
        // compares the value 0x180540A90 reports with the caller's
    {Slot::CompareMatchValueAlt,             0xdd12c0,  "CompareMatchValueAlt",            Evidence::Structure},
        // the same comparison against 0x18053ED60
    {Slot::Forward540200,                    0xdd1340,  "Forward540200",                   Evidence::Body},
        // return 0x180540200(0x180540A90(), a2)
    {Slot::Forward540290,                    0xdd1360,  "Forward540290",                   Evidence::Body},
        // return 0x180540290(0x180540A90(), a2)
    {Slot::Forward540320,                    0xdd13a0,  "Forward540320",                   Evidence::Body},
        // return 0x180540320(0x180540A90(), a2)
    {Slot::Forward546AB0,                    0xdd13c0,  "Forward546AB0",                   Evidence::Body},
        // return 0x180546AB0(0x180540A90(), a2)
    {Slot::CheckUptimeLimit,                 0x1b4d40,  "CheckUptimeLimit",                Evidence::Body},
        // computes uptime against sv_maxuptimelimit and logs the hours left
    {Slot::Forward53FD40,                    0xdd1380,  "Forward53FD40",                   Evidence::Body},
        // return 0x18053FD40(0x180540A90(), a2)
    {Slot::ForwardNullsub1424,               0xdd13e0,  "ForwardNullsub1424",              Evidence::Body},
        // return nullsub_1424(0x180540A90(), a2, a3)
    {Slot::ReturnZeroContext,                0x1b3920,  "ReturnZeroContext",               Evidence::Body},
        // return 0
    {Slot::Global46E0Vt912,                  0xdd0940,  "Global46E0Vt912",                 Evidence::Body},
        // qword_1821A46E0[912], or 0
    {Slot::ForwardBAF1D0,                    0xdd0960,  "ForwardBAF1D0",                   Evidence::Body},
        // return 0x180BAF1D0()
    {Slot::FindEntityByName,                 0xdd1410,  "FindEntityByName",                Evidence::Structure},
        // 0x181378DB0 against the entity system at qword_18231C1C0
    {Slot::ForwardEntityLookup,              0xdd1450,  "ForwardEntityLookup",             Evidence::Body},
        // return 0x181378C30(qword_18231C1C0, a2)
    {Slot::FindEntityAndCompare,             0xdd1460,  "FindEntityAndCompare",            Evidence::Structure},
        // resolves through the same entity system and compares a field
    {Slot::ReturnZeroEffects,                0x1b43f0,  "ReturnZeroEffects",               Evidence::Body},
        // return 0
    {Slot::NoopFifth,                        0xdd14e0,  "NoopFifth",                       Evidence::Body},
        // empty body
    {Slot::ReportTimedEvent,                 0xdd14f0,  "ReportTimedEvent",                Evidence::Structure},
        // packs a float and calls out through a function pointer
    {Slot::ForwardEntityVtable,              0xdd1640,  "ForwardEntityVtable",             Evidence::Structure},
        // 0x180CB4930(a2) then a call through its vtable
    {Slot::ForwardEntityVtableAlt,           0xdd1670,  "ForwardEntityVtableAlt",          Evidence::Structure},
        // the same resolve against another vtable offset
    {Slot::FormatClientSummary,              0xdd16a0,  "FormatClientSummary",             Evidence::Structure},
        // '%d (s/n %d)' and '[-1] -> empty' format the player summary
    {Slot::ForwardStorage,                   0xdd1af0,  "ForwardStorage",                  Evidence::Structure},
        // when this+80 is set, hands over to 0x180DE51C0
    {Slot::ForwardStorageAlt,                0xdd1b00,  "ForwardStorageAlt",               Evidence::Structure},
        // the same guard, 0x180DED3D0
    {Slot::ForwardB66A00,                    0xdd1b50,  "ForwardB66A00",                   Evidence::Body},
        // return 0x180B66A00(a2, a3, a4)
    {Slot::NoopSixth,                        0x1b0e40,  "NoopSixth",                       Evidence::Body},
        // empty body
    {Slot::ForwardA991C0,                    0x1b3fc0,  "ForwardA991C0",                   Evidence::Structure},
        // 0x180CB4970(a2) then 0x180A991C0 on the result
    {Slot::NotifyGlobalServer,               0x1ad340,  "NotifyGlobalServer",              Evidence::Structure},
        // drives qword_1821A46E0 through its callbacks when it is set
    {Slot::ReturnZeroStream,                 0x1b4420,  "ReturnZeroStream",                Evidence::Body},
        // return 0
    {Slot::DumpStringTables,                 0x1ae9a0,  "DumpStringTables",                Evidence::Structure},
        // 399 lines of CBufferString::Insert over the CUtlSymbolTable
    {Slot::Forward2AAB90,                    0x1b2a30,  "Forward2AAB90",                   Evidence::Body},
        // return 0x1802AAB90(0x1802A5D30(), a2)
    {Slot::NoopSeventh,                      0xdd1c50,  "NoopSeventh",                     Evidence::Body},
        // empty body
    {Slot::NoopEighth,                       0xdd1ca0,  "NoopEighth",                      Evidence::Body},
        // empty body
    {Slot::NoopNinth,                        0xdd1cb0,  "NoopNinth",                       Evidence::Body},
        // empty body
    {Slot::NoopTenth,                        0xdd1cc0,  "NoopTenth",                       Evidence::Body},
        // empty body
    {Slot::Forward5A8460,                    0xdd1cd0,  "Forward5A8460",                   Evidence::Body},
        // return 0x1805A8460(a2, a3, a4)
    {Slot::QueryAndReleaseString,            0xdd1cf0,  "QueryAndReleaseString",           Evidence::Structure},
        // 0x1801B14D0 fills a CUtlString that is freed again at the end
    {Slot::ReturnZeroFinal,                  0xdd1d30,  "ReturnZeroFinal",                 Evidence::Body},
        // return 0
    {Slot::NoopEleventh,                     0xdd1d40,  "NoopEleventh",                    Evidence::Body},
        // empty body
    {Slot::WalkGlobalArray,                  0xdd1d50,  "WalkGlobalArray",                 Evidence::Structure},
        // walks the array behind off_181E20590 until the count runs out
    {Slot::ReadDword88,                      0x1b2430,  "ReadDword88",                     Evidence::Body},
        // return *(u32*)(qword_181F40260+88)
};

// ----------------------------------------------------------------------------
// 3. Compiler gates
// ----------------------------------------------------------------------------

inline constexpr std::size_t kSlotCount = std::size(kSource2ServerSlots);
static_assert(kSlotCount == 104, "CSource2Server slot count drift");

inline constexpr bool NamedSlotsMatchVtable() {
    for (const NamedSlot& entry : kNamedSlots) {
        if (kSource2ServerSlots[static_cast<std::size_t>(entry.slot)] != entry.rva) {
            return false;
        }
    }
    return true;
}
static_assert(NamedSlotsMatchVtable(), "a named CSource2Server slot does not match the vtable");

inline constexpr bool SlotsAreUnique() {
    for (std::size_t i = 0; i < std::size(kNamedSlots); ++i) {
        for (std::size_t j = i + 1; j < std::size(kNamedSlots); ++j) {
            if (kNamedSlots[i].slot == kNamedSlots[j].slot) {
                return false;
            }
        }
    }
    return true;
}
static_assert(SlotsAreUnique(), "a CSource2Server slot is named twice");

inline constexpr bool EverySlotIsAccountedFor() {
    for (std::uint16_t index = 0; index < kSlotCount; ++index) {
        bool known = false;
        for (const NamedSlot& entry : kNamedSlots) {
            if (static_cast<std::uint16_t>(entry.slot) == index) { known = true; break; }
        }
        if (!known) {
            return false;
        }
    }
    return true;
}
static_assert(EverySlotIsAccountedFor(), "a CSource2Server slot has no name");

// ----------------------------------------------------------------------------
// 4. Lookup (game/server/source2_server_slots.cpp)
// ----------------------------------------------------------------------------

const NamedSlot* FindNamedSlot(std::uint16_t index) noexcept;
const char*      SlotName(Slot slot) noexcept;
const char*      EvidenceName(Evidence evidence) noexcept;

} // namespace cs2::server::source2_server

#endif // CS2_SERVER_SOURCE2_SERVER_SLOTS_H
