#include "interfaces_registry.h"

#include <cstring>

namespace cs2::engine2 {

const RegistrationEntry* FindRegistration(const char* token) noexcept {
    if (token == nullptr) {
        return nullptr;
    }
    for (const RegistrationEntry& entry : kRegistrationShims) {
        if (std::strcmp(entry.token, token) == 0) {
            return &entry;
        }
    }
    return nullptr;
}

const DirectoryEntry* FindInterfaceDirectory(const char* token) noexcept {
    if (token == nullptr) {
        return nullptr;
    }
    for (const DirectoryEntry& entry : kInterfaceDirectory) {
        if (std::strcmp(entry.token, token) == 0) {
            return &entry;
        }
    }
    return nullptr;
}

const InterfaceVTable* FindInterfaceVTable(const char* token) noexcept {
    if (token == nullptr) {
        return nullptr;
    }
    for (const InterfaceVTable& entry : kInterfaceVtables) {
        if (std::strcmp(entry.token, token) == 0) {
            return &entry;
        }
    }
    return nullptr;
}

} // namespace cs2::engine2
