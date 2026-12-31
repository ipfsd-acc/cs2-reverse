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

const ForwardedSlot* FindForwardedSlot(std::uint16_t index) noexcept {
    for (const ForwardedSlot& entry : kForwardedSlots) {
        if (entry.slot == index) {
            return &entry;
        }
    }
    for (const ForwardedSlot& entry : kNetClientForwards) {
        if (entry.slot == index) {
            return &entry;
        }
    }
    return nullptr;
}

bool IsStubSlot(std::uint16_t index) noexcept {
    const std::uint32_t rva = index < kEngineClientSlotCount ? kEngineClientSlots[index] : 0;
    return rva == kThunkReturnZero
        || rva == kThunkCfgGuardNop
        || rva == kThunkReturnOneFloat
        || rva == kThunkReturnTrue;
}

} // namespace cs2::engine2::engine_client
