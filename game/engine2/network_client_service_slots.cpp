#include "network_client_service_slots.h"

namespace cs2::engine2::network_client_service {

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

bool IsStubSlot(std::uint16_t index) noexcept {
    const std::uint32_t rva = index < kSlotCount ? kNetworkClientServiceSlots[index] : 0;
    return rva == kThunkReturnZero
        || rva == kThunkReturnZeroAlt
        || rva == kThunkCfgGuardNop
        || rva == kThunkReturnTrue
        || rva == kThunkReturnFour
        || rva == kThunkReturnTwo;
}

bool IsDuplicateSlot(std::uint16_t index) noexcept {
    for (std::uint16_t duplicate : kDuplicateSlots) {
        if (duplicate == index) {
            return true;
        }
    }
    return false;
}

} // namespace cs2::engine2::network_client_service
