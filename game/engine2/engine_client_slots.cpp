#include "engine_client_slots.h"

namespace cs2::engine2::engine_client {

const NamedSlot* FindNamedSlot(std::uint16_t index) noexcept {
    for (const NamedSlot& entry : kNamedSlots) {
        if (static_cast<std::uint16_t>(entry.slot) == index) {
            return &entry;
        }
    }
    return nullptr;
}

const char* SlotName(Slot slot) noexcept {
    const NamedSlot* entry = FindNamedSlot(static_cast<std::uint16_t>(slot));
    return entry != nullptr ? entry->name : "unnamed";
}

const char* EvidenceName(Evidence evidence) noexcept {
    switch (evidence) {
    case Evidence::Body:      return "body";
    case Evidence::Structure: return "structure";
    case Evidence::Guess:     return "guess";
    }
    return "unknown";
}

namespace {

template <std::size_t N>
const ForwardedSlot* FindIn(const ForwardedSlot (&entries)[N], std::uint16_t index) noexcept {
    for (const ForwardedSlot& entry : entries) {
        if (entry.slot == index) {
            return &entry;
        }
    }
    return nullptr;
}

} // namespace

const ForwardedSlot* FindForwardedSlot(std::uint16_t index) noexcept {
    if (const ForwardedSlot* entry = FindIn(kForwardedSlots, index)) {
        return entry;
    }
    if (const ForwardedSlot* entry = FindIn(kSplitScreenForwards, index)) {
        return entry;
    }
    if (const ForwardedSlot* entry = FindIn(kNetClientForwards, index)) {
        return entry;
    }
    if (const ForwardedSlot* entry = FindIn(kNetClientAltForwards, index)) {
        return entry;
    }
    return FindIn(kLoopObjectForwards, index);
}

bool IsStubSlot(std::uint16_t index) noexcept {
    const std::uint32_t rva = index < kEngineClientSlotCount ? kEngineClientSlots[index] : 0;
    return rva == kThunkReturnZero
        || rva == kThunkCfgGuardNop
        || rva == kThunkReturnOneFloat
        || rva == kThunkReturnTrue
        || rva == kThunkReturnFour
        || rva == kThunkReturnTwo
        || rva == kThunkReturnMinusOne;
}

bool IsDuplicateSlot(std::uint16_t index) noexcept {
    for (std::uint16_t duplicate : kDuplicateSlots) {
        if (duplicate == index) {
            return true;
        }
    }
    return false;
}

} // namespace cs2::engine2::engine_client
