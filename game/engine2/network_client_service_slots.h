#ifndef CS2_ENGINE2_NETWORK_CLIENT_SERVICE_SLOTS_H
#define CS2_ENGINE2_NETWORK_CLIENT_SERVICE_SLOTS_H

#include <cstddef>
#include <cstdint>
#include <iterator>

#include "interfaces_registry.h"

// ============================================================================
// engine2.dll :: CNetworkClientService (NetworkClientService_001)
// Reconstructed from engine2.dll (Build 27459479, imagebase 0x180000000)
// Source of truth: tools/ida/dump_engine2_slots.py - one Hex-Rays body per slot,
// written to data/engine2_slots_pseudocode.txt
// ============================================================================
//
// vtable 0x60ea50, 64 slots, instance 0x9afad0 (reached by the init write at
// 0x1d0e5c). Same rules as engine_client_slots.h: no name is read out of the
// binary, each entry records how much its body proves, and every named slot is
// checked against kNetworkClientServiceSlots by the compiler.
//
// Why this class mattered: the slots below own the object that CEngineClient
// only observes. Slot 26 allocates it (2 937 456 bytes) and stores it at
// this+160; slot 24 walks its two tick tables, slot 30 and 37 index its
// connection records at 24 * player + 248, slot 61 formats its state. Those are
// the same offsets CEngineClient reads through qword_1809AFB70 (slot 22 uses
// +104/+80 and +136/+112, slot 34 uses 24 * index + 248), so the network game
// client is a single object seen from two interfaces. Every field named in
// section 3 is evidence for that.
//
// Out of scope: none. All 64 slots are accounted for: 55 carry a name, 2 more
// (the return-4 and return-2 stubs) are named but are thunks, 7 are thunks only
// (2, 5, 11, 13, 14, 44, 57) and 4 bodies repeat a named slot (11, 13, 14, 44).

namespace cs2::engine2::network_client_service {

// How much the body justifies the label. Same scale as engine_client_slots.h.
enum class Evidence : std::uint8_t {
    Body,       // literal, fixed KeyValues key, assert text or a named API pins it
    Structure,  // follows from the shape of the code; one of a few readings
    Guess,      // direction only, unconfirmed by a caller
};

// ----------------------------------------------------------------------------
// 1. Shared thunks
// ----------------------------------------------------------------------------
// 0x24a00 is a second "return 0" helper, distinct from 0x24a10: 117 other slots
// reach it, so it is a stub of its own rather than a duplicate.

inline constexpr std::uint32_t kThunkReturnZero    = 0x24a10; // xor eax,eax / ret
inline constexpr std::uint32_t kThunkReturnZeroAlt = 0x24a00; // xor al,al / ret - bool form
inline constexpr std::uint32_t kThunkCfgGuardNop   = 0x24a20; // ret 0, the CFG nop
inline constexpr std::uint32_t kThunkReturnTrue    = 0x222d0; // mov al,1 / ret - a bool, not an int
inline constexpr std::uint32_t kThunkReturnFour    = 0x3b7a0; // mov eax,4 / ret
inline constexpr std::uint32_t kThunkReturnTwo     = 0x3c180; // mov eax,2 / ret

// ----------------------------------------------------------------------------
// 2. Layout facts of the service object itself
// ----------------------------------------------------------------------------

inline constexpr std::uint32_t kReferenceCounterOffset = 32;   // slots 0/1/8
inline constexpr std::uint32_t kStreamHandleOffset     = 152;  // slots 15/25/27/51/52
inline constexpr std::uint32_t kNetworkClientOffset    = 160;  // every slot below
inline constexpr std::uint32_t kLocalClientOffset      = 240;  // slots 53/54/55/61
inline constexpr std::uint32_t kDisconnectedFlagOffset = 106;  // slot 35
inline constexpr std::uint32_t kSessionSlotOffset      = 108;  // slot 28
inline constexpr std::uint32_t kSessionAddressOffset   = 112;  // slot 28, CUtlString
inline constexpr std::uint32_t kAddressVectorCount     = 120;  // slot 28
inline constexpr std::uint32_t kAddressVectorCapacity  = 124;
inline constexpr std::uint32_t kAddressVectorData      = 128;
inline constexpr std::uint32_t kPendingQueueOffset     = 176;  // slot 50
inline constexpr std::uint32_t kConnectionVectorCount  = 272;  // slot 60
inline constexpr std::uint32_t kConnectionVectorData   = 280;
inline constexpr std::uint32_t kConnectionVectorCap    = 288;
inline constexpr std::uint32_t kConnectionVectorFlags  = 292;
inline constexpr std::uint32_t kConnectionRecordSize   = 64;   // slot 60 allocates this

// ----------------------------------------------------------------------------
// 3. Fields of the network game client (this+160)
// ----------------------------------------------------------------------------
// Slot 26 allocates 2 937 456 bytes and stores the pointer at this+160, so every
// offset here belongs to that one object. Two of them are corroborated by
// CEngineClient: the connection record layout (24 * player + 240, field at +8)
// and the pair of tick tables.

inline constexpr std::uint32_t kClientObjectSize       = 2937456;

inline constexpr std::uint32_t kClientTickByteA        = 104;  // server half: sign bit
inline constexpr std::uint32_t kClientTickCountA       = 80;
inline constexpr std::uint32_t kClientTickListA        = 88;
inline constexpr std::uint32_t kClientTickByteB        = 136;  // client half: sign bit
inline constexpr std::uint32_t kClientTickCountB       = 112;
inline constexpr std::uint32_t kClientTickListB        = 120;
inline constexpr std::uint32_t kTickRecordStride       = 24;
inline constexpr std::uint32_t kTickRecordCountField   = 16;

inline constexpr std::uint32_t kClientFlag208          = 208;  // slot 45
inline constexpr std::uint32_t kClientStateOffset      = 560;  // >= 2 connected, >= 6 ready
inline constexpr std::uint32_t kClientSignonField      = 576;  // slot 33
inline constexpr std::uint32_t kClientFlag669          = 669;  // slots 34/47
inline constexpr std::uint32_t kClientTickOffset       = 920;  // slot 45/46
inline constexpr std::uint32_t kClientSnapshotHost     = 936;  // slots 24/62
inline constexpr std::uint32_t kClientMaxTickSentinel  = 2888744; // set to 0x80000000
inline constexpr std::uint32_t kClientField2888752     = 2888752;
inline constexpr std::uint32_t kClientTimeFractionA    = 2897244; // slot 45/46, float bits
inline constexpr std::uint32_t kClientTimeFractionB    = 2897252; // slot 47, float bits

// Connection records: qword at 24 * slot + 240, dword at 24 * slot + 248.
inline constexpr std::uint32_t kConnectionRecordStride = 24;
inline constexpr std::uint32_t kConnectionRecordBase   = 240;
inline constexpr std::uint32_t kConnectionFieldOffset  = 8;

inline constexpr std::uint32_t kTicksPerSecond         = 64;   // slot 45/46 divide by it
inline constexpr std::int32_t  kNoPlayer               = -1;
inline constexpr std::uint32_t kServerCmdLimit         = 1024; // slot 38 crops to this

// ----------------------------------------------------------------------------
// 4. Named slots
// ----------------------------------------------------------------------------

enum class Slot : std::uint16_t {
    AddRef = 0,
    Release = 1,
    InitNetworkChannels = 3,
    TeardownConnection = 4,
    Global1806B8C90 = 6,
    ReturnFour = 7,
    AddRefSecondary = 8,
    ReturnTrue = 9,
    ReturnTwo = 10,
    GetQwordAt40 = 12,
    ReleaseStreamHandle = 15,
    GetByte48 = 16,
    SetByte48 = 17,
    SetQwordAt40 = 18,
    ApplyHardwareAffinity = 19,
    GetWord50 = 20,
    SetWord50 = 21,
    DeletingDestructor = 22,
    GetQwordAt160 = 23,
    ApplySnapshotToEntityLists = 24,
    CreateGameSession = 25,
    ConnectToServer = 26,
    TeardownSession = 27,
    SetAddressAndSlot = 28,
    LoadEntityGroups = 29,
    SendToPlayerChannel = 30,
    IsFullyConnected = 31,
    IsConnected = 32,
    IsConnectedWithSignonData = 33,
    IsConnectionActive = 34,
    IsDisconnected = 35,
    ServerShuttingDown = 36,
    GetPlayerSlotField = 37,
    ServerCmd = 38,
    FinishSignon = 39,
    SplitScreenConnect = 40,
    GetClientField2888752 = 41,
    GetPlayerConnection = 42,
    ClampTime = 43,
    GetServerTime = 45,
    GetSimulationTime = 46,
    GetFrameTime = 47,
    GetByte105 = 48,
    GetQwordAt136 = 49,
    SendMessageToPlayer = 50,
    HandleGameSessionManifest = 51,
    GetGameSessionManifestData = 52,
    CreateLocalClient = 53,
    DestroyLocalClient = 54,
    HasLocalClient = 55,
    GetDwordAt144 = 56,
    ResetNetworkServices = 58,
    GetSubObject296 = 59,
    AddConnectionRecord = 60,
    PrintClientStatus = 61,
    GetClientSnapshotHost = 62,
    SendKeyValuesReport = 63,
};

struct NamedSlot {
    Slot          slot;
    std::uint32_t rva;
    const char*   name;
    Evidence      evidence;
};

inline constexpr NamedSlot kNamedSlots[] = {
    {Slot::AddRef,                      0x503b0, "AddRef",                          Evidence::Structure},
        // ++*(this+32), 0x402790 / 0x41CC90 on a copy of the argument - the same
        // pair CEngineClient slots 0/1 land on.
    {Slot::Release,                     0x50310, "Release",                         Evidence::Structure},
        // 0x41CD20(this+16, this+8), then drains *(this+32) through 0x41CCD0.
    {Slot::InitNetworkChannels,         0x1d28f0, "InitNetworkChannels",             Evidence::Body},
        // Registers channel 2 "ClientToServer" and channel 4 "Connectionless" on
        // qword_18072B1A0, then installs ~40 message handlers.
    {Slot::TeardownConnection,          0x1d33b0, "TeardownConnection",              Evidence::Structure},
        // qword_18072B1A8[248](this+360), release this+152, drop the client at
        // this+160, then qword_18072B198[136](this+148).
    {Slot::Global1806B8C90,             0x1d28e0, "Global1806B8C90",                 Evidence::Body},
        // return off_1806B8C90 - an address, not a value.
    {Slot::ReturnFour,                  0x3b7a0, "ReturnFour",                      Evidence::Body},
        // return 4, shared with 49 of the 32 vtables' slots.
    {Slot::AddRefSecondary,             0x50370, "AddRefSecondary",                 Evidence::Structure},
        // 0x402990(arg) then ++*(this+32): the same counter as slot 0 through a
        // second entry point.
    {Slot::ReturnTrue,                  0x222d0, "ReturnTrue",                      Evidence::Body},
    {Slot::ReturnTwo,                   0x3c180, "ReturnTwo",                       Evidence::Body},
        // return 2 - the widest stub in engine2 (84 vtables).
    {Slot::GetQwordAt40,                0x109b30, "GetQwordAt40",                    Evidence::Body},
    {Slot::ReleaseStreamHandle,         0x1d26f0, "ReleaseStreamHandle",             Evidence::Body},
        // vtable[16] on this+152, then clears it.
    {Slot::GetByte48,                   0x1a5f30, "GetByte48",                       Evidence::Body},
    {Slot::SetByte48,                   0x1a5ef0, "SetByte48",                       Evidence::Body},
    {Slot::SetQwordAt40,                0x1a5f00, "SetQwordAt40",                    Evidence::Body},
        // *(this+40) = arg; IDA types the body as std::swfun because of the shape.
    {Slot::ApplyHardwareAffinity,       0x1cd420, "ApplyHardwareAffinity",            Evidence::Body},
        // IDA resolves it to Concurrency::details::HardwareAffinity::ApplyTo;
        // forwards to 0x1d0080(arg, this).
    {Slot::GetWord50,                   0x1a5f20, "GetWord50",                       Evidence::Body},
    {Slot::SetWord50,                   0x1a5f10, "SetWord50",                       Evidence::Body},
    {Slot::DeletingDestructor,          0x1d1570, "DeletingDestructor",              Evidence::Structure},
        // 0x1d15b0(), then g_pMemAlloc[24](this) when (arg & 1) - scalar deleting
        // destructor.
    {Slot::GetQwordAt160,               0x1d19b0, "GetQwordAt160",                   Evidence::Body},
        // return *(this+160): hands out the network game client.
    {Slot::ApplySnapshotToEntityLists,  0x1d19c0, "ApplySnapshotToEntityLists",      Evidence::Structure},
        // client+2888744 = 0x80000000, client+552 = 0, client+936 = arg, then walks
        // both 24-byte tick tables (+88/+80 and +120/+112) and calls
        // (*(client+936))[152] for every entry with a positive count.
    {Slot::CreateGameSession,           0x1d1c90, "CreateGameSession",               Evidence::Structure},
        // Drops this+152, allocates 176 bytes via g_pMemAlloc[8], builds it with
        // 0x1CF440, vtable[8] on the result, 0x1CFD80, then reports it through the
        // caller's callback.
    {Slot::ConnectToServer,             0x1d1b10, "ConnectToServer",                 Evidence::Body},
        // KeyValues input: "address" (default "loopback"), "reservationid",
        // "hltv". Allocates the 2 937 456-byte client, stores it at this+160,
        // calls its vtable[1048], then 0x53F30(addr, hltv, reservationid) and
        // 0x891E0. The only slot that creates the network game client.
    {Slot::TeardownSession,             0x1d3850, "TeardownSession",                 Evidence::Structure},
        // Slot 4 without the server-side notify: releases this+152, drops
        // this+160 via 0x67550, then qword_18072B198[136](this+148).
    {Slot::SetAddressAndSlot,           0x1d3900, "SetAddressAndSlot",               Evidence::Guess},
        // Gated on qword_18072B2A8[128]; writes this+108 = int, this+112 = CUtlString,
        // sets this+106, pokes off_1806B4EF0[240], frees the +120/+128 vector and
        // refills it through qword_18072AF90[312]. Reads as "adopt address for slot",
        // but the vector contents are unknown.
    {Slot::LoadEntityGroups,            0x1d4760, "LoadEntityGroups",                Evidence::Body},
        // "%s:  Entity Group loaded\n", "CL:  Loading groups %d\n",
        // "No client connection\n"; walks the +952 handle list with 0x90E80.
    {Slot::SendToPlayerChannel,         0x1d4920, "SendToPlayerChannel",             Evidence::Structure},
        // qword_18072B218[624](*(client + 24*slot + 248), slot, arg).
    {Slot::IsFullyConnected,            0x1d4970, "IsFullyConnected",                Evidence::Body},
        // client && client+560 >= 6.
    {Slot::IsConnected,                 0x1d4990, "IsConnected",                     Evidence::Body},
        // client && client+560 >= 2.
    {Slot::IsConnectedWithSignonData,   0x1d49b0, "IsConnectedWithSignonData",       Evidence::Body},
        // client && client+560 >= 2 && *(int*)(client+576) > 0.
    {Slot::IsConnectionActive,          0x1d4ed0, "IsConnectionActive",              Evidence::Body},
        // client && (client+669 || byte_1806B5224 && qword_1806B5210 == -1 &&
        // SHIDWORD(qword_1806B521C) > -1) - the same predicate as CEngineClient
        // slots 11 and 145.
    {Slot::IsDisconnected,              0x1d3ae0, "IsDisconnected",                  Evidence::Body},
        // this+106 != 0 || *(this+160) == 0.
    {Slot::ServerShuttingDown,          0x1d38f0, "ServerShuttingDown",              Evidence::Body},
        // returns the literal "Server Shutting Down".
    {Slot::GetPlayerSlotField,          0x1d49e0, "GetPlayerSlotField",              Evidence::Body},
        // Out-param: *(client + 24*slot + 248) when client+560 >= 2, else -1;
        // -1 is folded to slot 0 on the way in.
    {Slot::ServerCmd,                   0x1d4a20, "ServerCmd",                       Evidence::Body},
        // Joins the command arguments into one CUtlString (skipping a leading
        // "cmd"), crops to 1024 with "ServerCmd called with %d bytes, cropping
        // to %d\n", then sends.
    {Slot::FinishSignon,                0x1d4c10, "FinishSignon",                    Evidence::Structure},
        // Only when client+560 >= 2: calls 0x7F090().
    {Slot::SplitScreenConnect,          0x1d4c50, "SplitScreenConnect",              Evidence::Body},
        // 0x88740() when connected, otherwise "Can't SplitScreenConnect, not
        // connected to server\n".
    {Slot::GetClientField2888752,       0x1d4cb0, "GetClientField2888752",           Evidence::Body},
        // client+2888752 when connected, else 1.
    {Slot::GetPlayerConnection,         0x1d4ce0, "GetPlayerConnection",             Evidence::Body},
        // qword at client + 24*(slot+10), 0 without a client, -1 folded to 0.
    {Slot::ClampTime,                   0x1d4dc0, "ClampTime",                       Evidence::Structure},
        // Returns 0x68220() with a client, otherwise echoes its own argument - the
        // shape of a clamp/quantise helper applied to a float.
    {Slot::GetServerTime,               0x1d4df0, "GetServerTime",                   Evidence::Body},
        // (client+920) / 64, plus (client+2897244) / 64 when client+208 is clear;
        // 0.0 without a client.
    {Slot::GetSimulationTime,           0x1d4e40, "GetSimulationTime",               Evidence::Body},
        // (client+920) / 64 + (client+2897244) / 64, always both terms.
    {Slot::GetFrameTime,                0x1d4e80, "GetFrameTime",                    Evidence::Structure},
        // 0.0 when there is no client or the connection is inactive, otherwise the
        // raw bits of client+2897252.
    {Slot::GetByte105,                  0x1d4f20, "GetByte105",                      Evidence::Body},
    {Slot::GetQwordAt136,               0x1d4f10, "GetQwordAt136",                   Evidence::Body},
        // *((QWORD*)this + 17), i.e. this+136.
    {Slot::SendMessageToPlayer,         0x1d4d10, "SendMessageToPlayer",             Evidence::Structure},
        // On the main thread: (*(connection))[312](msg, flag). Off it: queue the
        // message on this+176 with 0x1D5EA0 and report success.
    {Slot::HandleGameSessionManifest,   0x1d5380, "HandleGameSessionManifest",       Evidence::Body},
        // Sets the flag at stream+104, resolves "Client GameSessionManifest"
        // through 0x1CD430, then off_1806B8B10[39] with
        // "Client GameSessionManifest received from server".
    {Slot::GetGameSessionManifestData,  0x1d5420, "GetGameSessionManifestData",      Evidence::Structure},
        // this+152 -> +136 -> +48; 0 at either hop.
    {Slot::CreateLocalClient,           0x1d5450, "CreateLocalClient",               Evidence::Structure},
        // this+240 = 0x899D0() when there is a network client and no local one yet.
    {Slot::DestroyLocalClient,          0x1d5490, "DestroyLocalClient",              Evidence::Structure},
        // 0x89C20(client), clear this+240, 0x8BEB0(client); without a client it
        // calls 0x1D54F0 instead.
    {Slot::HasLocalClient,              0x1d55b0, "HasLocalClient",                  Evidence::Body},
    {Slot::GetDwordAt144,               0x1d55c0, "GetDwordAt144",                   Evidence::Body},
        // *((DWORD*)this + 36); IDA names it Concurrency::details::WorkQueue::Id
        // because of the shape, not because it is one.
    {Slot::ResetNetworkServices,        0x1d3470, "ResetNetworkServices",            Evidence::Structure},
        // qword_18072B218[328] then [320], qword_18072B2A8[272](0), and finally
        // qword_18072B2A8[280] as the result.
    {Slot::GetSubObject296,             0x1d34c0, "GetSubObject296",                 Evidence::Body},
        // return this+296.
    {Slot::AddConnectionRecord,         0x1d34d0, "AddConnectionRecord",             Evidence::Structure},
        // qword_18072B1A0[8](connection, slot+1), then a 64-byte record is created
        // via g_pMemAlloc, filled with this/connection, tagged from
        // qword_18072B1A0[64] and appended to the vector at this+272/280/288/292.
        // Duplicate connections are matched by the qword at record+48.
    {Slot::PrintClientStatus,           0x1d3b00, "PrintClientStatus",               Evidence::Body},
        // "Running [%s]" / "Inactive" for the server side, "Connected [%s]
        // [last packet %.3f sec ago]" / "Connected" / "Disconnected" for the
        // client side, printed as "Server:  %s" / "Client:  %s", then a
        // CCLCMsg_ServerStatus is queued.
    {Slot::GetClientSnapshotHost,       0x1d1af0, "GetClientSnapshotHost",           Evidence::Body},
        // *(client+936), 0 without a client.
    {Slot::SendKeyValuesReport,         0x1d57d0, "SendKeyValuesReport",             Evidence::Structure},
        // Gated on qword_18072B198[416]; walks the 60-byte records at this+256,
        // builds a KeyValues3, SaveKV3()s it and sends message 1313166405 through
        // qword_18072B0B8[128]. "Stack depth limit hit (%d)" comes from the KV3
        // writer, not from this slot.
};

// ----------------------------------------------------------------------------
// 5. Slots that forward into another interface
// ----------------------------------------------------------------------------

inline constexpr std::uint16_t kNoVTableIndex = 0xFFFF;

struct ForwardedSlot {
    std::uint16_t slot;
    std::uint32_t rva;
    const char*   receiver;         // holding global, as named by IDA
    const char*   interface_token;  // resolved interface, "(unresolved)" if unknown
    std::uint16_t vtable_index;
    const char*   note;
};

inline constexpr ForwardedSlot kForwardedSlots[] = {
    {4,  0x1d33b0, "qword_18072B1A8", "(unresolved)",           248, "teardown"},
    {4,  0x1d33b0, "qword_18072B198", "(unresolved)",           136, "notify after teardown"},
    {26, 0x1d1b10, "qword_18072B290", "(unresolved)",           184, ""},
    {26, 0x1d1b10, "qword_18072AF90", "(unresolved)",           280, "state test == 2"},
    {27, 0x1d3850, "qword_18072B198", "(unresolved)",           136, "same notify as slot 4"},
    {28, 0x1d3900, "qword_18072B2A8", "NetworkServerService_001", 128, "gate"},
    {28, 0x1d3900, "off_1806B4EF0",   "(net client)",           240, "the object CEngineClient also forwards to"},
    {28, 0x1d3900, "qword_18072AF90", "(unresolved)",           312, ""},
    {30, 0x1d4920, "qword_18072B218", "(unresolved)",           624, ""},
    {51, 0x1d5380, "off_1806B8B10",   "GameResourceServiceClientV001", 39, "manifest resource"},
    {58, 0x1d3470, "qword_18072B218", "(unresolved)",           328, ""},
    {58, 0x1d3470, "qword_18072B218", "(unresolved)",           320, ""},
    {58, 0x1d3470, "qword_18072B2A8", "NetworkServerService_001", 272, "with argument 0"},
    {58, 0x1d3470, "qword_18072B2A8", "NetworkServerService_001", 280, ""},
    {60, 0x1d34d0, "qword_18072B1A0", "(unresolved)",             8, "register connection"},
    {60, 0x1d34d0, "qword_18072B1A0", "(unresolved)",            64, "per-connection tag"},
    {61, 0x1d3b00, "qword_18072B2A8", "NetworkServerService_001", 232, "is server running"},
    {61, 0x1d3b00, "qword_18072B2A8", "NetworkServerService_001", 256, "server address"},
    {61, 0x1d3b00, "qword_18072B198", "(unresolved)",           272, "port lookup"},
    {61, 0x1d3b00, "qword_18072B280", "EngineServiceMgr001",     248, ""},
    {63, 0x1d57d0, "qword_18072B198", "(unresolved)",           416, "gate"},
    {63, 0x1d57d0, "qword_18072B0B8", "(unresolved)",           128, "sends message 1313166405"},
};

// ----------------------------------------------------------------------------
// 6. Indices that land on shared thunks
// ----------------------------------------------------------------------------

inline constexpr std::uint16_t kReturnZeroSlots[]    = {2, 11};
inline constexpr std::uint16_t kReturnZeroAltSlots[] = {57};
inline constexpr std::uint16_t kCfgGuardSlots[]      = {5, 14, 44};
inline constexpr std::uint16_t kReturnTrueSlots[]     = {9};
inline constexpr std::uint16_t kReturnFourSlots[]     = {7};
inline constexpr std::uint16_t kReturnTwoSlots[]      = {10, 13};

// Slots whose body is byte-identical to a named one.
inline constexpr std::uint16_t kDuplicateSlots[] = {11, 13, 14, 44};

// ----------------------------------------------------------------------------
// 7. Compiler gates
// ----------------------------------------------------------------------------

inline constexpr std::size_t kSlotCount = std::size(kNetworkClientServiceSlots);
static_assert(kSlotCount == 64, "CNetworkClientService slot count drift");

inline constexpr bool NamedSlotsMatchVtable() {
    for (const NamedSlot& entry : kNamedSlots) {
        if (kNetworkClientServiceSlots[static_cast<std::size_t>(entry.slot)] != entry.rva) {
            return false;
        }
    }
    return true;
}
static_assert(NamedSlotsMatchVtable(), "a named CNetworkClientService slot no longer matches kNetworkClientServiceSlots");

inline constexpr bool ForwardedSlotsMatchVtable() {
    for (const ForwardedSlot& entry : kForwardedSlots) {
        if (kNetworkClientServiceSlots[entry.slot] != entry.rva) {
            return false;
        }
    }
    return true;
}
static_assert(ForwardedSlotsMatchVtable(), "a forwarded CNetworkClientService slot no longer matches kNetworkClientServiceSlots");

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
        if (index >= kSlotCount || kNetworkClientServiceSlots[index] != thunk_rva) {
            return false;
        }
    }
    return true;
}
static_assert(ThunkTableMatches(kReturnZeroSlots, kThunkReturnZero), "return-0 thunk moved");
static_assert(ThunkTableMatches(kReturnZeroAltSlots, kThunkReturnZeroAlt), "return-0 alt thunk moved");
static_assert(ThunkTableMatches(kCfgGuardSlots, kThunkCfgGuardNop), "CFG no-op thunk moved");
static_assert(ThunkTableMatches(kReturnTrueSlots, kThunkReturnTrue), "return-1 thunk moved");
static_assert(ThunkTableMatches(kReturnFourSlots, kThunkReturnFour), "return-4 thunk moved");
static_assert(ThunkTableMatches(kReturnTwoSlots, kThunkReturnTwo), "return-2 thunk moved");

// ----------------------------------------------------------------------------
// 8. Lookup (game/engine2/network_client_service_slots.cpp)
// ----------------------------------------------------------------------------

const NamedSlot*     FindNamedSlot(std::uint16_t index) noexcept;
const char*          SlotName(Slot slot) noexcept;
const char*          EvidenceName(Evidence evidence) noexcept;
bool                 IsStubSlot(std::uint16_t index) noexcept;
bool                 IsDuplicateSlot(std::uint16_t index) noexcept;

} // namespace cs2::engine2::network_client_service

#endif // CS2_ENGINE2_NETWORK_CLIENT_SERVICE_SLOTS_H
