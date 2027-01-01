#include "source2_server_slots.h"

namespace cs2::server::source2_server {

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

} // namespace cs2::server::source2_server
