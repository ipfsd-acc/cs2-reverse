#ifndef CS2_SERVER_INTERFACES_REGISTRY_H
#define CS2_SERVER_INTERFACES_REGISTRY_H

#include <cstddef>
#include <cstdint>
#include <iterator>

// ============================================================================
// server.dll :: the registrations behind CreateInterface
// Reconstructed from server.dll (Build 27459479, imagebase 0x180000000)
// Source of truth: tools/ida/dump_server_slots.py - data/server_interfaces.txt
// Check: tools/win/verify_server.py (reads these tables, compares to the bytes)
// ============================================================================
//
// Nine interfaces are registered by name in this module. Only Source2Server001
// is modelled so far: it is the object engine2 keeps in qword_1809B0110, and
// 75 of the 123 CEngineServer slots read it directly or dispatch through it.
//
// The vtable RVAs below are the ones the shim scan resolved; the slot counts are
// the length of the code-pointer run the scan walked, not a guess.

namespace cs2::server {

struct InterfaceEntry {
    const char*   token;
    std::uint32_t vtable_rva;
    std::uint32_t slot_count;
};

inline constexpr InterfaceEntry kInterfaceDirectory[] = {
    {"Source2GameDirector001", 0x1780f30, 65},
    {"customnavsystem001", 0x17bc198, 14},
    {"EntitySubclassUtilsV001", 0x17f3ae8, 13},
    {"Source2ServerConfig001", 0x18ad410, 34},
    {"ServerToolsInfo_001", 0x1983e48, 12},
    {"Source2GameClients001", 0x1986310, 46},
    {"Source2GameEntities001", 0x1984c48, 18},
    {"Source2Server001", 0x19848f0, 104},
    {"NavGameTest001", 0x1a0f340, 12},
};
static_assert(std::size(kInterfaceDirectory) == 9, "server.dll registration count drift");

// Source2Server001 (CSource2Server): vtable 0x19848f0, 104 slots, the server interface
inline constexpr std::uint32_t kSource2ServerSlots[] = {
    0xdcf010, 0xdcf490, 0xdcf4e0, 0xdcf4f0,
    0xdcf780, 0xdcf8a0, 0xdcf4d0, 0xdcefa0,
    0xdcefb0, 0xdcef50, 0xdcef60, 0x1b28b0,
    0xdcf920, 0xdcf960, 0xdcf9e0, 0xdcf9f0,
    0xdcfaf0, 0xdcfbd0, 0xdcfbf0, 0x1ac9a0,
    0xdcfcf0, 0xdd0330, 0xdd0340, 0xdd0350,
    0xdd0360, 0x1b0660, 0xdd0370, 0xdd0390,
    0xdd03b0, 0xdd03f0, 0xdd0410, 0xdd0430,
    0xdd0470, 0xdd0490, 0xdd04a0, 0xdd04b0,
    0xdd04c0, 0xdd04d0, 0xdd04f0, 0xdd0500,
    0xdd0510, 0xdd06c0, 0xdd06d0, 0xdd0710,
    0xdd0760, 0xdd0840, 0xdd0860, 0xdd0970,
    0xdd0980, 0xdd0b60, 0xdd0f10, 0xdd10c0,
    0xdd1160, 0xdcfc10, 0xdcfcd0, 0xdd02e0,
    0xdd0a80, 0xdd0af0, 0xdd0df0, 0xdd0e50,
    0xdd0eb0, 0xdd0e80, 0xdd0ee0, 0xdd11d0,
    0xdd1240, 0xdd12c0, 0xdd1340, 0xdd1360,
    0xdd13a0, 0xdd13c0, 0x1b4d40, 0xdd1380,
    0xdd13e0, 0x1b3920, 0xdd0940, 0xdd0960,
    0xdd1410, 0xdd1450, 0xdd1460, 0x1b43f0,
    0xdd14e0, 0xdd14f0, 0xdd1640, 0xdd1670,
    0xdd16a0, 0xdd1af0, 0xdd1b00, 0xdd1b50,
    0x1b0e40, 0x1b3fc0, 0x1ad340, 0x1b4420,
    0x1ae9a0, 0x1b2a30, 0xdd1c50, 0xdd1ca0,
    0xdd1cb0, 0xdd1cc0, 0xdd1cd0, 0xdd1cf0,
    0xdd1d30, 0xdd1d40, 0xdd1d50, 0x1b2430,
};
static_assert(std::size(kSource2ServerSlots) == 104, "CSource2Server slot count drift");

} // namespace cs2::server

#endif // CS2_SERVER_INTERFACES_REGISTRY_H
