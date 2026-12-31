#ifndef CS2_ENGINE2_GAME_RESOURCE_SERVICE_SLOTS_H
#define CS2_ENGINE2_GAME_RESOURCE_SERVICE_SLOTS_H

#include <cstddef>
#include <cstdint>
#include <iterator>

#include "interfaces_registry.h"

// ============================================================================
// engine2.dll :: CGameResourceService (GameResourceServiceClientV001)
// Reconstructed from engine2.dll (Build 27459479, imagebase 0x180000000)
// Source of truth: tools/ida/dump_engine2_slots.py - one Hex-Rays body per slot,
// written to data/engine2_slots_pseudocode.txt
// ============================================================================
//
// vtable 0x6096a0, 44 slots. Same rules as engine_client_slots.h: no name is read
// out of the binary, every entry records how much its body proves, and every
// named slot is checked against kGameResourceServiceSlots by the compiler.
//
// The class is the resource manifest service: it builds resource manifests out of
// name groups or out of a callback, hands out opaque handles of 168 bytes whose
// first member sits at +8 of a record copied somewhere else, describes and frees
// those handles, and logs through the COM timestamped channel.
//
// Coverage: all 44 slots are accounted for and the compiler checks it - 35 carry a
// name, 5 are nothing but a shared thunk, and 4 repeat a body another slot owns.

namespace cs2::engine2::game_resource_service {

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

// Slot 0/8 bump this counter, slot 1 drains it, the four accessors below read the
// fields next to it. These are the same offsets and the same bodies
// network_client_service_slots.h records, so the two classes share a base.
inline constexpr std::uint32_t kReferenceCounterOffset = 32;
inline constexpr std::uint32_t kQwordAt40Offset        = 40;
inline constexpr std::uint32_t kByteAt48Offset         = 48;
inline constexpr std::uint32_t kWordAt50Offset         = 50;

// A manifest handle is 168 bytes: slots 27/38/39 allocate exactly that through
// g_pMemAlloc[8], slot 22 frees it through g_pMemAlloc[24].
inline constexpr std::uint32_t kManifestHandleSize = 168;

// Inside a handle the payload starts at +160 and the name at +152; the flags byte
// sits at +344 of the payload (slot 40 raises 8, slot 31 raises 0x20).
inline constexpr std::uint32_t kHandlePayloadOffset = 160;
inline constexpr std::uint32_t kHandleNameOffset    = 152;
inline constexpr std::uint32_t kPayloadFlagsOffset  = 344;
inline constexpr std::uint32_t kPayloadGroupCount   = 80;
inline constexpr std::uint32_t kPayloadGroupArray   = 88;

// The resource system itself is the interface at qword_18072B070; slots 15, 25,
// 30 and 43 all call into it by fixed vtable offsets 192/216/336.
inline constexpr std::uintptr_t kResourceSystemGlobal = 0x18072B070;

// ----------------------------------------------------------------------------
// 3. Named slots
// ----------------------------------------------------------------------------

enum class Slot : std::uint16_t {
    AddRef = 0,
    Release = 1,
    ModuleInit = 3,
    ModuleShutdown = 4,
    AddRefSecondary = 8,
    GetQwordAt40 = 12,
    ForwardResourceSystem336 = 15,
    GetByte48 = 16,
    SetByte48 = 17,
    SetQwordAt40 = 18,
    ApplyHardwareAffinity = 19,
    GetWord50 = 20,
    SetWord50 = 21,
    Destroy = 22,
    BuildManifestFromVrnmdGroups = 23,
    BuildManifestFromVrgrpGroups = 24,
    BuildResourceRequest = 25,
    BuildManifestFromCallback = 26,
    BuildManifestFromGroupNames = 27,
    ForwardTo1AB270 = 28,
    IsManifestEmpty = 29,
    ReleaseHandlePayload = 30,
    FreeHandle = 31,
    ManifestHandleName = 32,
    ManifestHasPendingGroups = 33,
    SetResourceList = 34,
    PrecacheEntitiesAndConfirmResources = 35,
    DescribeContents = 36,
    ForwardTo1AAB90 = 37,
    CreateHandle = 38,
    CreateHandleFromObject = 39,
    AppendResource = 40,
    PurgeStringPool = 41,
    WalkResourceTree = 42,
    BuildResourceRequestFiltered = 43,
};

struct NamedSlot {
    Slot          slot;
    std::uint32_t rva;
    const char*   name;
    Evidence      evidence;
};

inline constexpr NamedSlot kNamedSlots[] = {
    {Slot::AddRef,                       0x1add90, "AddRef",                          Evidence::Structure},
        // ++*(this+32) with 0x402790 / 0x41CC90 on copies of the argument, then
        // returns 1 - the class's own entry point on the shared counter.
    {Slot::Release,                      0x50310,  "Release",                         Evidence::Structure},
        // 0x41CD20(this+16, this+8), then drains *(this+32) through 0x41CCD0.
    {Slot::ModuleInit,                   0x50350,  "ModuleInit",                      Evidence::Structure},
        // Shared with CEngineClient slot 2: the module-level init hook.
    {Slot::ModuleShutdown,               0x503f0,  "ModuleShutdown",                  Evidence::Structure},
        // Shared with CEngineClient slot 3: 0x407700 releases the module object.
    {Slot::AddRefSecondary,              0x50370,  "AddRefSecondary",                 Evidence::Structure},
        // 0x402990(arg) then ++*(this+32).
    {Slot::GetQwordAt40,                 0x109b30, "GetQwordAt40",                    Evidence::Body},
        // return *(this+40); the same body network_client_service_slots.h records.
    {Slot::ForwardResourceSystem336,     0x1af390, "ForwardResourceSystem336",        Evidence::Body},
        // return qword_18072B070[336](qword_18072B070) - a forward into the resource
        // system interface by a fixed vtable offset.
    {Slot::GetByte48,                    0x1a5f30, "GetByte48",                       Evidence::Body},
        // return *(u8*)(this+48).
    {Slot::SetByte48,                    0x1a5ef0, "SetByte48",                       Evidence::Body},
        // *(u8*)(this+48) = value.
    {Slot::SetQwordAt40,                 0x1a5f00, "SetQwordAt40",                    Evidence::Body},
        // *(u64*)(this+40) = value.
    {Slot::ApplyHardwareAffinity,        0x1a9ef0, "ApplyHardwareAffinity",           Evidence::Body},
        // Concurrency::details::HardwareAffinity::ApplyTo forwarded to 0x1AD9F0 - the
        // PPL symbol survives in the dump, so the label is not an inference.
    {Slot::GetWord50,                    0x1a5f20, "GetWord50",                       Evidence::Body},
        // return *(u16*)(this+50).
    {Slot::SetWord50,                    0x1a5f10, "SetWord50",                       Evidence::Body},
        // *(u16*)(this+50) = value.
    {Slot::Destroy,                      0x1adc60, "Destroy",                         Evidence::Structure},
        // Scalar deleting destructor: 0x1ADCA0 first, then g_pMemAlloc[24] when the
        // low bit of the argument is set, and the object pointer comes back.
    {Slot::BuildManifestFromVrnmdGroups, 0x1ae3e0, "BuildManifestFromVrnmdGroups",    Evidence::Body},
        // Logs "CGameResourceService::BuildResourceManifest(start) [manifest group
        // %s]" around the build and writes the group tag "vrnmd" into it.
    {Slot::BuildManifestFromVrgrpGroups, 0x1ae600, "BuildManifestFromVrgrpGroups",    Evidence::Body},
        // The same pair of log lines, group tag "vrgrp".
    {Slot::BuildResourceRequest,         0x1adfa0, "BuildResourceRequest",            Evidence::Structure},
        // Packs a 168-byte request out of the payload behind the handle at +160 -
        // name from +152, the two bytes at +312/+313, the group list - then calls
        // qword_18072B070[72]/[80] on it and dispatches.
    {Slot::BuildManifestFromCallback,    0x1ae9e0, "BuildManifestFromCallback",       Evidence::Body},
        // Logs "...BuildResourceManifest(start) [callback 0x%p]".
    {Slot::BuildManifestFromGroupNames,  0x1ae820, "BuildManifestFromGroupNames",     Evidence::Structure},
        // No log strings of its own, same shape as the three above: allocates a
        // handle through 0x1AA4A0 and walks a group-name array passed by the caller.
    {Slot::ForwardTo1AB270,              0x1af1c0, "ForwardTo1AB270",                 Evidence::Body},
        // return 0x1AB270(a2, ..., a9) - nine arguments, the object pointer dropped.
    {Slot::IsManifestEmpty,              0x1af200, "IsManifestEmpty",                 Evidence::Body},
        // return handle == null || *(handle+160) == null.
    {Slot::ReleaseHandlePayload,         0x1af220, "ReleaseHandlePayload",            Evidence::Structure},
        // Walks the group array at payload+80/+88 and calls qword_18072B070[192]
        // and [216] for every entry - a release path for the payload, not the handle.
    {Slot::FreeHandle,                   0x1aeef0, "FreeHandle",                      Evidence::Structure},
        // Marks the payload with 0x20 at +344 when 0x10 is already set, otherwise
        // runs 0x1AA5E0 and frees the handle through g_pMemAlloc[24].
    {Slot::ManifestHandleName,           0x1af2a0, "ManifestHandleName",              Evidence::Body},
        // Returns "GAME_RESOURCE_MANIFEST_HANDLE_INVALID" for a null handle, else the
        // string at handle+152.
    {Slot::ManifestHasPendingGroups,     0x1af190, "ManifestHasPendingGroups",        Evidence::Structure},
        // False for a null handle or payload; otherwise compares the counters at
        // payload+316 and +248 and falls back to the dword at handle+56.
    {Slot::SetResourceList,              0x1addd0, "SetResourceList",                 Evidence::Body},
        // *(this+88) = argument - the list the build paths check for null first.
    {Slot::PrecacheEntitiesAndConfirmResources, 0x1ae320, "PrecacheEntitiesAndConfirmResources", Evidence::Body},
        // Runs 0x1AA4A0 under the scope name
        // "PrecacheEntitiesAndConfirmResourcesAreLoaded" with 160 bytes of scratch.
    {Slot::DescribeContents,             0x1af3d0, "DescribeContents",                Evidence::Body},
        // Logs "CGameResourceService::DescribeContents:  manifest handle ==
        // GAME_RESOURCE_MANIFEST_HANDLE_INVALID\n" and otherwise describes the handle.
    {Slot::ForwardTo1AAB90,              0x1af3b0, "ForwardTo1AAB90",                 Evidence::Body},
        // return 0x1AAB90(a2, a3) or the handle untouched when it is null.
    {Slot::CreateHandle,                 0x1adf20, "CreateHandle",                    Evidence::Structure},
        // Needs this+88, allocates 168 bytes, then 0x1AA4A0 fills the handle in.
    {Slot::CreateHandleFromObject,       0x1aebc0, "CreateHandleFromObject",          Evidence::Structure},
        // Rejects the object through 0x997A0 first, then allocates the same 168 bytes.
    {Slot::AppendResource,               0x1aecb0, "AppendResource",                  Evidence::Structure},
        // Raises the payload flag 8 at +344 and logs "%s appended" after pushing the
        // entry through 0x1AA9A0.
    {Slot::PurgeStringPool,              0x1aef50, "PurgeStringPool",                 Evidence::Structure},
        // The longest body in the class: walks the string array and frees every
        // entry with CUtlString::FreeMemoryBlock.
    {Slot::WalkResourceTree,             0x1ae0d0, "WalkResourceTree",                Evidence::Structure},
        // Recurses into itself, and calls vtable[72] of the object at handle+160
        // with a context block at +96 that it fills from the caller's record.
    {Slot::BuildResourceRequestFiltered, 0x1ae1b0, "BuildResourceRequestFiltered",    Evidence::Structure},
        // BuildResourceRequest with an extra 0x1ADDE0 pass over the caller's ranges
        // before the request goes out.
};

// ----------------------------------------------------------------------------
// 4. Slots that carry no behaviour
// ----------------------------------------------------------------------------

inline constexpr std::uint16_t kReturnZeroSlots[] = {2};
inline constexpr std::uint16_t kCfgGuardSlots[]   = {5};
inline constexpr std::uint16_t kReturnFourSlots[] = {7};
inline constexpr std::uint16_t kReturnTrueSlots[] = {9};
inline constexpr std::uint16_t kReturnTwoSlots[]  = {10};

// Slots 6 and 11 point at the return-zero thunk through a body the dump already
// recorded at slot 2; slot 13 repeats slot 10 and slot 14 repeats slot 5.
inline constexpr std::uint16_t kDuplicateSlots[] = {6, 11, 13, 14};

// ----------------------------------------------------------------------------
// 5. Compiler gates
// ----------------------------------------------------------------------------

inline constexpr std::size_t kSlotCount = std::size(kGameResourceServiceSlots);
static_assert(kSlotCount == 44, "CGameResourceService slot count drift");

inline constexpr bool NamedSlotsMatchVtable() {
    for (const NamedSlot& entry : kNamedSlots) {
        if (kGameResourceServiceSlots[static_cast<std::size_t>(entry.slot)] != entry.rva) {
            return false;
        }
    }
    return true;
}
static_assert(NamedSlotsMatchVtable(), "a named CGameResourceService slot does not match the vtable");

inline constexpr bool StubSlotsMatchThunks() {
    for (std::uint16_t index : kReturnZeroSlots) {
        if (kGameResourceServiceSlots[index] != kThunkReturnZero) { return false; }
    }
    for (std::uint16_t index : kCfgGuardSlots) {
        if (kGameResourceServiceSlots[index] != kThunkCfgGuardNop) { return false; }
    }
    for (std::uint16_t index : kReturnFourSlots) {
        if (kGameResourceServiceSlots[index] != kThunkReturnFour) { return false; }
    }
    for (std::uint16_t index : kReturnTrueSlots) {
        if (kGameResourceServiceSlots[index] != kThunkReturnTrue) { return false; }
    }
    for (std::uint16_t index : kReturnTwoSlots) {
        if (kGameResourceServiceSlots[index] != kThunkReturnTwo) { return false; }
    }
    return true;
}
static_assert(StubSlotsMatchThunks(), "a CGameResourceService stub slot does not point at its thunk");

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
static_assert(SlotsAreUnique(), "a CGameResourceService slot is named twice");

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
static_assert(EverySlotIsAccountedFor(), "a CGameResourceService slot is neither named, a thunk nor a duplicate");

// ----------------------------------------------------------------------------
// 6. Lookup (game/engine2/game_resource_service_slots.cpp)
// ----------------------------------------------------------------------------

const NamedSlot* FindNamedSlot(std::uint16_t index) noexcept;
const char*      SlotName(Slot slot) noexcept;
const char*      EvidenceName(Evidence evidence) noexcept;
bool             IsStubSlot(std::uint16_t index) noexcept;
bool             IsDuplicateSlot(std::uint16_t index) noexcept;

} // namespace cs2::engine2::game_resource_service

#endif // CS2_ENGINE2_GAME_RESOURCE_SERVICE_SLOTS_H
