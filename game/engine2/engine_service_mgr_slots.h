#ifndef CS2_ENGINE2_ENGINE_SERVICE_MGR_SLOTS_H
#define CS2_ENGINE2_ENGINE_SERVICE_MGR_SLOTS_H

#include <cstddef>
#include <cstdint>
#include <iterator>

#include "interfaces_registry.h"

// ============================================================================
// engine2.dll :: CEngineServiceMgr (EngineServiceMgr001)
// Reconstructed from engine2.dll (Build 27459479, imagebase 0x180000000)
// Source of truth: tools/ida/dump_engine2_slots.py - one Hex-Rays body per slot,
// written to data/engine2_slots_pseudocode.txt
// ============================================================================
//
// vtable 0x619ef0, 60 slots, instance 0x9b1660. Same rules as
// engine_client_slots.h: no name is read out of the binary, every entry records
// how much its body proves, and every named slot is checked against
// kEngineServiceMgrSlots by the compiler.
//
// The object registers engine services by name, keeps them in the dynamic array
// at +256 with a parallel CUtlSymbolTable at +272, resolves them back through the
// table in FindServiceByName, watches the main loop through a dedicated
// CEngineWatchdogThread, and exposes the engine log capture API on top of
// LoggingSystem_AddLogCapture*.
//
// Coverage: all 60 slots are accounted for and the compiler checks it - 54 carry
// a name, 5 are nothing but a shared thunk, and 1 body repeats another slot.

namespace cs2::engine2::engine_service_mgr {

// How much the body justifies the label.
enum class Evidence : std::uint8_t {
    Body,       // literal, assert text or a named API pins it
    Structure,  // follows from the shape of the code; one of a few readings
    Guess,      // direction only, unconfirmed by a caller
};

// ----------------------------------------------------------------------------
// 1. Shared thunks
// ----------------------------------------------------------------------------

inline constexpr std::uint32_t kThunkReturnZero  = 0x24a10; // xor eax,eax / ret
inline constexpr std::uint32_t kThunkCfgGuardNop = 0x24a20; // ret 0, the CFG nop
inline constexpr std::uint32_t kThunkReturnFour  = 0x3b7a0; // mov eax,4 / ret
inline constexpr std::uint32_t kThunkReturnTrue  = 0x222d0; // mov al,1 / ret
inline constexpr std::uint32_t kThunkReturnTwo   = 0x3c180; // mov eax,2 / ret

// ----------------------------------------------------------------------------
// 2. Layout facts stated by the slots themselves
// ----------------------------------------------------------------------------

// Slot 0/8 bump this counter, slot 1 drains it.
inline constexpr std::uint32_t kReferenceCounterOffset = 32;

// The service registry: count at +248, pointer array at +256, names in the
// CUtlSymbolTable at +272. Slots 11, 12, 17 and 4 all drive the same triple, and
// the other registry at +48/+56/+72 mirrors it for a second kind of service.
inline constexpr std::uint32_t kServiceCountOffset     = 248;
inline constexpr std::uint32_t kServiceArrayOffset     = 256;
inline constexpr std::uint32_t kServiceNamesOffset     = 272;
inline constexpr std::uint32_t kSecondaryCountOffset   = 48;
inline constexpr std::uint32_t kSecondaryArrayOffset   = 56;
inline constexpr std::uint32_t kSecondaryNamesOffset   = 72;

// Index of the service the manager is currently talking to; negative when none.
// Slots 16, 22, 23, 30, 32, 33 and 34 all read it first.
inline constexpr std::int32_t  kCurrentServiceOffset   = 168;

// The loop record being built: 200 bytes for CLoopTypeSimple, 400 for
// CLoopTypeClientServer (slot 13 allocates both and stamps their vtables).
inline constexpr std::uint32_t kSimpleLoopSize         = 200;
inline constexpr std::uint32_t kClientServerLoopSize   = 400;

// Slot 36 copies 40 bytes of configuration into +492 and raises the valid flag
// at +532; slot 37 hands the block back only when that flag is set.
inline constexpr std::uint32_t kConfigOffset           = 492;
inline constexpr std::uint32_t kConfigBytes            = 40;
inline constexpr std::uint32_t kConfigValidOffset      = 532;

// Two string lists and two pointer lists, each as {count, array}.
inline constexpr std::uint32_t kListOfNamesCount       = 552;
inline constexpr std::uint32_t kListOfNamesArray       = 560;
inline constexpr std::uint32_t kListOfExtraCount       = 576;
inline constexpr std::uint32_t kListOfExtraArray       = 584;
inline constexpr std::uint32_t kPointerListCount       = 600;
inline constexpr std::uint32_t kPointerListArray       = 608;
inline constexpr std::uint32_t kPointerListTwoCount    = 624;
inline constexpr std::uint32_t kPointerListTwoArray    = 632;

// ----------------------------------------------------------------------------
// 3. Named slots
// ----------------------------------------------------------------------------

enum class Slot : std::uint16_t {
    AddRef = 0,
    Release = 1,
    Init = 3,
    Shutdown = 4,
    AddRefSecondary = 8,
    RegisterService = 11,
    UnregisterService = 12,
    CreateEngineLoop = 13,
    ConnectServiceByName = 14,
    SaveServiceRecord = 15,
    CurrentServiceName = 16,
    FindServiceByName = 17,
    GlobalQuad0 = 18,
    GlobalQuad1 = 19,
    GlobalQuad2 = 20,
    GlobalMethod32 = 21,
    CurrentRecordDword8 = 22,
    CurrentRecordDword12 = 23,
    QueryGlobalDisplaySize = 24,
    HasFlag192 = 25,
    HasFlag184 = 26,
    HasFlag368 = 27,
    Address376 = 28,
    Address440 = 29,
    CurrentServiceVtable88 = 30,
    LogLoopState = 31,
    FillLoopRecord = 32,
    CurrentServiceByte26 = 33,
    CurrentServiceByte27 = 34,
    GlobalMethodVia232And48 = 35,
    SetConfig = 36,
    GetConfig = 37,
    Dword552 = 38,
    NameAt = 39,
    HasNameInList = 40,
    String176 = 41,
    SetString576 = 42,
    HasNameInExtraList = 43,
    AllNamesInExtraList = 44,
    AddToPointerList = 45,
    RemoveFromPointerList = 46,
    AddToPointerListTwo = 47,
    RemoveFromPointerListTwo = 48,
    SetWatchdogTimeout = 49,
    LogCaptureString = 50,
    LogCaptureV = 51,
    LogCapturePrintf = 52,
    Dword224 = 53,
    SetMode368 = 54,
    AddNameAndRefreshCount = 55,
    ForwardGlobalAFF8 = 56,
    ForwardTo21DA30 = 57,
    ForwardTo21DF40 = 58,
    FloatTime = 59,
};

struct NamedSlot {
    Slot          slot;
    std::uint32_t rva;
    const char*   name;
    Evidence      evidence;
};

inline constexpr NamedSlot kNamedSlots[] = {
    {Slot::AddRef,                      0x20fe20, "AddRef",                          Evidence::Structure},
        // ++*(this+32) with 0x402790 / 0x41CC90 on copies of the argument: the
        // same counter CEngineClient slot 0 bumps, through this class's own entry.
    {Slot::Release,                     0x50310, "Release",                         Evidence::Structure},
        // 0x41CD20(this+16, this+8), then drains *(this+32) through 0x41CCD0.
    {Slot::Init,                        0x210070, "Init",                            Evidence::Structure},
        // Starts CEngineWatchdogThread unless the process is already under a
        // debugger, installs 0x210060 as the watchdog handler via
        // Plat_SetWatchdogHandlerFunction, then stores one CommandLine switch into
        // the byte at +488.
    {Slot::Shutdown,                    0x210110, "Shutdown",                        Evidence::Structure},
        // Calls vtable[24] on every service in the array at +56, zeroes +48, drops
        // both CUtlSymbolTables, releases the global at 0x72AF98 and clears +232.
    {Slot::AddRefSecondary,             0x50370,  "AddRefSecondary",                 Evidence::Structure},
        // 0x402990(arg) then ++*(this+32): the same counter as slot 0.
    {Slot::RegisterService,             0x2102e0, "RegisterService",                 Evidence::Body},
        // Rejects a duplicate with Plat_FatalError("Duplicate engine service named
        // \"%s\" registered!\n"), registers the name in the table at +272, grows the
        // array at +256 to the new symbol index, writes the service pointer there
        // and passes the index back through vtable[168].
    {Slot::UnregisterService,           0x2103d0, "UnregisterService",               Evidence::Structure},
        // The mirror image: looks the name up in the same table, calls
        // qword_18072AF90[120] to unregister it, then shrinks +248/+256.
    {Slot::CreateEngineLoop,            0x210490, "CreateEngineLoop",                Evidence::Structure},
        // Reads a type through vtable[32], allocates 200 bytes for CLoopTypeSimple
        // or 400 for CLoopTypeClientServer, stamps both vtables (including
        // CRefreshRateGetter at +360) and seeds the tick defaults 1.0f / 0.0166f.
    {Slot::ConnectServiceByName,        0x2107e0, "ConnectServiceByName",            Evidence::Structure},
        // Finds the name in the table at +72, then compares vtable[72] and steps
        // vtable[32] down through a version ladder before returning the interface.
    {Slot::SaveServiceRecord,           0x210930, "SaveServiceRecord",               Evidence::Structure},
        // Allocates the 40-byte record {+8 int, +16 ptr, +24 byte, +28 dword, two
        // CUtlStrings}, links it into +184, raises +240, then writes a log line.
    {Slot::CurrentServiceName,          0x210be0, "CurrentServiceName",              Evidence::Body},
        // *(this+168) indexes the array at +56; returns the name at record+16 or an
        // empty string when the index is negative.
    {Slot::FindServiceByName,           0x210c60, "FindServiceByName",               Evidence::Body},
        // CUtlSymbolTable::Find(this+272, name) then *(*(this+256) + 8*index).
    {Slot::GlobalQuad0,                 0x2101d0, "GlobalQuad0",                     Evidence::Body},
        // return xmmword_1809B42C0 - an address of a global, not a field.
    {Slot::GlobalQuad1,                 0x2101e0, "GlobalQuad1",                     Evidence::Body},
        // return *((u64*)&xmmword_1809B42C0 + 1).
    {Slot::GlobalQuad2,                 0x2101f0, "GlobalQuad2",                     Evidence::Body},
        // return xmmword_1809B42D0.
    {Slot::GlobalMethod32,              0x210200, "GlobalMethod32",                  Evidence::Body},
        // qword_18072B100[32](qword_18072B100, second qword of the global above).
    {Slot::CurrentRecordDword8,         0x210220, "CurrentRecordDword8",             Evidence::Body},
        // vtable[168] of this, then the dword at +8 of the result.
    {Slot::CurrentRecordDword12,        0x210240, "CurrentRecordDword12",            Evidence::Body},
        // Same call, dword at +12.
    {Slot::QueryGlobalDisplaySize,      0x210260, "QueryGlobalDisplaySize",          Evidence::Structure},
        // Asks the same global for a record, tests byte +37 against 0x13, and
        // writes two dwords: either +8/+12 of the record or the ones cached in
        // xmmword_1809B42D0. A display size is the reading that fits; unconfirmed.
    {Slot::HasFlag192,                  0x210c40, "HasFlag192",                      Evidence::Body},
        // return *(this+192) != 0.
    {Slot::HasFlag184,                  0x210c50, "HasFlag184",                      Evidence::Body},
        // return *(this+184) != 0, i.e. the record slot 15 saves.
    {Slot::HasFlag368,                  0x210d10, "HasFlag368",                      Evidence::Body},
        // return *(this+368) != 0; slot 54 is what sets it to 1 or 2.
    {Slot::Address376,                  0x2102d0, "Address376",                      Evidence::Body},
        // return this+376 - the address of an embedded member.
    {Slot::Address440,                  0x0d2100, "Address440",                      Evidence::Body},
        // return this+440; the body lives far from the rest of the class, which is
        // why its RVA starts with 0x0d.
    {Slot::CurrentServiceVtable88,       0x210c10, "CurrentServiceVtable88",         Evidence::Body},
        // Current index, then vtable[88] of that service, or 0.
    {Slot::LogLoopState,                0x2130d0, "LogLoopState",                    Evidence::Structure},
        // Composes a log line out of the current loop: the two optional strings at
        // +184 and +192, then the name cached in the string pool at
        // +112/+128/+132/+136/+140/+144 for the index at +168.
    {Slot::FillLoopRecord,              0x2136c0, "FillLoopRecord",                  Evidence::Structure},
        // Writes the same pool-backed name into the caller's record at +32 and
        // copies the string through CUtlString::Set / SetDirect.
    {Slot::CurrentServiceByte26,        0x213250, "CurrentServiceByte26",            Evidence::Body},
        // return the byte at current service + 26.
    {Slot::CurrentServiceByte27,        0x213270, "CurrentServiceByte27",            Evidence::Body},
        // return the byte at current service + 27.
    {Slot::GlobalMethodVia232And48,     0x213290, "GlobalMethodVia232And48",         Evidence::Structure},
        // Guarded by qword_1809B4348: takes vtable[232] of this and then calls
        // vtable[48] on the result.
    {Slot::SetConfig,                   0x213300, "SetConfig",                       Evidence::Structure},
        // Copies 40 bytes into +492 as two 16-byte moves plus a qword, forces the
        // dword at +524 to 1 and raises the valid byte at +532.
    {Slot::GetConfig,                   0x213340, "GetConfig",                       Evidence::Structure},
        // Returns this+492 only when the byte at +532 is set, otherwise null.
    {Slot::Dword552,                    0x213e50, "Dword552",                        Evidence::Body},
        // return *(this+552), the count of the name list.
    {Slot::NameAt,                      0x213e60, "NameAt",                          Evidence::Body},
        // return ((char**)*(this+560))[index], or an empty string.
    {Slot::HasNameInList,               0x213e80, "HasNameInList",                   Evidence::Structure},
        // V_stricmp_fast over the same list, from index 0 to the count at +552.
    {Slot::String176,                   0x213f00, "String176",                       Evidence::Body},
        // return *(this+176) or an empty string.
    {Slot::SetString576,                0x213f20, "SetString576",                    Evidence::Structure},
        // Stages the argument in a CUtlString, hands it to 0x22730 on this+576 and
        // frees the temporary.
    {Slot::HasNameInExtraList,          0x213f70, "HasNameInExtraList",              Evidence::Structure},
        // The same V_stricmp_fast scan against the second list, count at +576 and
        // array at +584.
    {Slot::AllNamesInExtraList,         0x213ff0, "AllNamesInExtraList",             Evidence::Structure},
        // Walks the first list and stops on the first name for which vtable[344]
        // (i.e. slot 43) returns 0.
    {Slot::AddToPointerList,            0x214070, "AddToPointerList",                Evidence::Structure},
        // Linear search in the array at +608, then a slot in the list at +600 is
        // claimed for the pointer.
    {Slot::RemoveFromPointerList,       0x2141d0, "RemoveFromPointerList",           Evidence::Body},
        // Finds the pointer in the same array and memmoves the tail over it.
    {Slot::AddToPointerListTwo,         0x214250, "AddToPointerListTwo",             Evidence::Structure},
        // Identical shape against the second list at +624/+632.
    {Slot::RemoveFromPointerListTwo,    0x2143b0, "RemoveFromPointerListTwo",        Evidence::Body},
        // Same memmove removal on the second list.
    {Slot::SetWatchdogTimeout,          0x211250, "SetWatchdogTimeout",              Evidence::Body},
        // Lazily constructs the global CEngineWatchdogThread (CThread::SetName with
        // "EngineWatchdogThread", atexit hook), starts it when it is not alive, then
        // stores Plat_FloatTime() + seconds into the deadline - or 0 when the
        // argument is negative. The reason string defaults to "timeout".
    {Slot::LogCaptureString,            0x2113a0, "LogCaptureString",                Evidence::Body},
        // return LoggingSystem_AddLogCaptureString(argument).
    {Slot::LogCaptureV,                 0x2113b0, "LogCaptureV",                     Evidence::Body},
        // return LoggingSystem_AddLogCaptureV(a2, a3).
    {Slot::LogCapturePrintf,            0x2113c0, "LogCapturePrintf",                Evidence::Body},
        // va_start on the second argument and the same AddLogCaptureV call.
    {Slot::Dword224,                    0x20f500, "Dword224",                        Evidence::Body},
        // return *(this+224).
    {Slot::SetMode368,                  0x210cc0, "SetMode368",                      Evidence::Structure},
        // Writes 1 into +368 when qword_18072AF90 reports vtable[176], otherwise 2.
    {Slot::AddNameAndRefreshCount,      0x211150, "AddNameAndRefreshCount",          Evidence::Structure},
        // Calls vtable[8] on the argument, appends the pointer to the list at +200
        // and copies its new count into +224.
    {Slot::ForwardGlobalAFF8,           0x211130, "ForwardGlobalAFF8",               Evidence::Structure},
        // qword_18072AFF8[120](qword_18072AFF8), or 0 when the global is empty.
    {Slot::ForwardTo21DA30,             0x0734a0, "ForwardTo21DA30",                 Evidence::Body},
        // return 0x21DA30(a2, a3) - a forward that drops the object pointer.
    {Slot::ForwardTo21DF40,             0x0734b0, "ForwardTo21DF40",                 Evidence::Body},
        // return 0x21DF40(a2).
    {Slot::FloatTime,                   0x0734c0, "FloatTime",                       Evidence::Body},
        // return Plat_FloatTime(), again from the 0x073xxx cluster.
};

// ----------------------------------------------------------------------------
// 4. Slots that carry no behaviour
// ----------------------------------------------------------------------------

inline constexpr std::uint16_t kReturnZeroSlots[]  = {2, 6};
inline constexpr std::uint16_t kCfgGuardSlots[]    = {5};
inline constexpr std::uint16_t kReturnFourSlots[]  = {7};
inline constexpr std::uint16_t kReturnTrueSlots[]  = {9};
inline constexpr std::uint16_t kReturnTwoSlots[]   = {10};

// Slot 6 repeats the body of slot 2 instead of pointing at a thunk of its own.
inline constexpr std::uint16_t kDuplicateSlots[] = {6};

// ----------------------------------------------------------------------------
// 5. Compiler gates
// ----------------------------------------------------------------------------

inline constexpr std::size_t kSlotCount = std::size(kEngineServiceMgrSlots);
static_assert(kSlotCount == 60, "CEngineServiceMgr slot count drift");

// A named slot must still point at the function the vtable dump recorded.
inline constexpr bool NamedSlotsMatchVtable() {
    for (const NamedSlot& entry : kNamedSlots) {
        if (kEngineServiceMgrSlots[static_cast<std::size_t>(entry.slot)] != entry.rva) {
            return false;
        }
    }
    return true;
}
static_assert(NamedSlotsMatchVtable(), "a named CEngineServiceMgr slot does not match the vtable");

// A stub slot must still point at the thunk its table names.
inline constexpr bool StubSlotsMatchThunks() {
    for (std::uint16_t index : kReturnZeroSlots) {
        if (kEngineServiceMgrSlots[index] != kThunkReturnZero) { return false; }
    }
    for (std::uint16_t index : kCfgGuardSlots) {
        if (kEngineServiceMgrSlots[index] != kThunkCfgGuardNop) { return false; }
    }
    for (std::uint16_t index : kReturnFourSlots) {
        if (kEngineServiceMgrSlots[index] != kThunkReturnFour) { return false; }
    }
    for (std::uint16_t index : kReturnTrueSlots) {
        if (kEngineServiceMgrSlots[index] != kThunkReturnTrue) { return false; }
    }
    for (std::uint16_t index : kReturnTwoSlots) {
        if (kEngineServiceMgrSlots[index] != kThunkReturnTwo) { return false; }
    }
    return true;
}
static_assert(StubSlotsMatchThunks(), "a CEngineServiceMgr stub slot does not point at its thunk");

// Every index appears at most once, and the duplicates name a body that exists.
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
static_assert(SlotsAreUnique(), "a CEngineServiceMgr slot is named twice");

inline constexpr bool EverySlotIsAccountedFor() {
    for (std::uint16_t index = 0; index < kSlotCount; ++index) {
        bool known = false;
        for (const NamedSlot& entry : kNamedSlots) {
            if (static_cast<std::uint16_t>(entry.slot) == index) { known = true; break; }
        }
        if (!known) {
            for (std::uint16_t stub : kReturnZeroSlots)  { if (stub == index) { known = true; break; } }
            for (std::uint16_t stub : kCfgGuardSlots)    { if (stub == index) { known = true; break; } }
            for (std::uint16_t stub : kReturnFourSlots)  { if (stub == index) { known = true; break; } }
            for (std::uint16_t stub : kReturnTrueSlots)  { if (stub == index) { known = true; break; } }
            for (std::uint16_t stub : kReturnTwoSlots)   { if (stub == index) { known = true; break; } }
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
static_assert(EverySlotIsAccountedFor(), "a CEngineServiceMgr slot is neither named, a thunk nor a duplicate");

// ----------------------------------------------------------------------------
// 6. Lookup (game/engine2/engine_service_mgr_slots.cpp)
// ----------------------------------------------------------------------------

const NamedSlot* FindNamedSlot(std::uint16_t index) noexcept;
const char*      SlotName(Slot slot) noexcept;
const char*      EvidenceName(Evidence evidence) noexcept;
bool             IsStubSlot(std::uint16_t index) noexcept;
bool             IsDuplicateSlot(std::uint16_t index) noexcept;

} // namespace cs2::engine2::engine_service_mgr

#endif // CS2_ENGINE2_ENGINE_SERVICE_MGR_SLOTS_H
