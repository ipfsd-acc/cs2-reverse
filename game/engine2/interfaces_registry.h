#ifndef CS2_ENGINE2_INTERFACES_REGISTRY_H
#define CS2_ENGINE2_INTERFACES_REGISTRY_H

#include <cstddef>
#include <cstdint>
#include <iterator>

// ============================================================================
// engine2.dll :: CreateInterface registry and interface vtables
// Reconstructed from engine2.dll (Build 27459479, imagebase 0x180000000)
// Source of truth: tools/ida/dump_engine2_vtables.py
// ============================================================================
//
// Why the chain cannot be read from the file image:
//   s_pInterfaceRegs (RVA 0x72baf8) holds 0xFFFFFFFFFFFFFFFF on disk, and every
//   node slot in .data (0x72b0e8 .. 0x72b350) is uninitialised. The list is built
//   at load time by InterfaceReg::InterfaceReg @ RVA 0x407710:
//
//       48 89 11        mov [rcx],    rdx     ; m_CreateFn = rdx
//       4C 89 41 08     mov [rcx+8],  r8      ; m_pName    = r8
//       48 8B 05 ..     mov rax, [s_pInterfaceRegs]
//       48 89 41 10     mov [rcx+0x10], rax   ; m_pNext   = s_pInterfaceRegs
//       48 89 0D ..     mov [s_pInterfaceRegs], rcx
//
//   Each interface therefore leaves a static registration shim in .text:
//
//       lea r8,  [rip+..]   ; "Source2EngineToClient001"
//       lea rdx, [rip+..]   ; create_fn
//       lea rcx, [rip+..]   ; node slot in .data
//       jmp InterfaceReg::InterfaceReg
//
//   and the shims are what kRegistrationShims records. engine2!CreateInterface
//   itself confirms the node layout: it loads [r9+8] and compares that string
//   byte by byte against the requested name.
//
// How a vtable is reached: create_fn returns the singleton, `lea rax,[instance]`
// followed by `ret`; the instance's first qword is its vtable pointer. Some
// classes keep their instance in the uninitialised part of .data, so the vtable
// pointer is written there by a static initialiser instead - resolved_via in
// kInterfaceDirectory records which route applies.
//
// Scope: kInterfaceDirectory covers all 34 registered interfaces with address and
// slot count. Per-slot function RVAs are recorded for the five classes this tree
// actually models; the remaining 27 are addresses only.

namespace cs2::engine2 {

#define CS2_PAD(bytes, name) private: [[maybe_unused]] std::uint8_t name[bytes]; public:

using InstantiateInterfaceFn = void* (*)();

// Node layout is fixed by the compiler, not by this comment.
struct InterfaceReg {
    InstantiateInterfaceFn m_CreateFn;  // +0x00
    const char*            m_pName;     // +0x08
    InterfaceReg*          m_pNext;     // +0x10
};
static_assert(sizeof(InterfaceReg) == 0x18, "InterfaceReg must be 0x18 bytes");
static_assert(offsetof(InterfaceReg, m_CreateFn) == 0x00, "m_CreateFn offset drift");
static_assert(offsetof(InterfaceReg, m_pName)    == 0x08, "m_pName offset drift");
static_assert(offsetof(InterfaceReg, m_pNext)    == 0x10, "m_pNext offset drift");

// ============================================================================
// 1. Registration shims found in .text
// ============================================================================

struct RegistrationEntry {
    const char*   token;         // m_pName
    std::uint32_t create_fn_rva; // m_CreateFn
    std::uint32_t node_rva;      // &node in .data (filled at load time)
    std::uint32_t shim_rva;      // the lea/jmp stub itself
};

inline constexpr RegistrationEntry kRegistrationShims[] = {
    {"Source2EngineToClient001", 0x73830, 0x7309e8, 0x52f0},
    {"Source2EngineToClientStringTable001", 0x99510, 0x730af0, 0x5c90},
    {"Source2EngineToServer001", 0x9ff70, 0x96ef98, 0x6760},
    {"Source2EngineToServerStringTable001", 0xb8960, 0x96f180, 0x7a90},
    {"INETSUPPORT_001", 0x104490, 0x96f9b8, 0xb9f0},
    {"EngineGameUI001", 0x138940, 0x970168, 0xf6d0},
    {"VENGINE_GAMEUIFUNCS_VERSION005", 0x139640, 0x970180, 0xf700},
    {"BenchmarkService001", 0x1a53a0, 0x970360, 0x10e50},
    {"BugService001", 0x1a6400, 0x9705a8, 0x10f70},
    {"BugBugService001", 0x1a9bc0, 0x9705d8, 0x10fc0},
    {"GameResourceServiceClientV001", 0x1ad9d0, 0x970610, 0x11090},
    {"GameResourceServiceServerV001", 0x1ad9e0, 0x970640, 0x110d0},
    {"GameUIService_001", 0x1b0f40, 0x970a98, 0x114b0},
    {"InputService_001", 0x1b5160, 0x9af7c0, 0x117f0},
    {"MapListService_001", 0x1c89d0, 0x9afa88, 0x12720},
    {"NetworkClientService_001", 0x1d0070, 0x9afdd0, 0x128f0},
    {"NetworkP2PService_001", 0x1d7c90, 0x9aff50, 0x129f0},
    {"NetworkServerService_001", 0x1dc8e0, 0x9b0190, 0x12d80},
    {"NetworkService_001", 0x1e2fa0, 0x9b0200, 0x130c0},
    {"RenderService_001", 0x1e3830, 0x9b0400, 0x13150},
    {"ScreenshotService001", 0x1e65e0, 0x9b0680, 0x13a20},
    {"SoundService_001", 0x1eb5a0, 0x9b09d0, 0x13a80},
    {"SplitScreenService_001", 0x1f2630, 0x9b0bb0, 0x14f80},
    {"StatsService_001", 0x1f51b0, 0x9b1278, 0x15050},
    {"ToolService_001", 0x1f9730, 0x9b12c8, 0x15200},
    {"VProfService_001", 0x1fb490, 0x9b1330, 0x15790},
    {"ClientServerSharedHandleSystem001", 0x1fdab0, 0x9b1410, 0x15b60},
    {"EngineServiceMgr001", 0x20fb30, 0x9b18e8, 0x17740},
    {"GameEventSystemClientV001", 0x215280, 0x9b1bb0, 0x17b10},
    {"GameEventSystemServerV001", 0x215290, 0x9b1bc8, 0x17b30},
    {"HostStateMgr001", 0x219950, 0x9b1bf0, 0x17c80},
    {"KeyValueCache001", 0x21bff0, 0x9b1c08, 0x17cb0},
    {"ClientServerEngineLoopService_001", 0x2228f0, 0x9b1ee8, 0x18c40},
    {"SimpleEngineLoopService_001", 0x232260, 0x9b2120, 0x19180},
};
static_assert(std::size(kRegistrationShims) == 34, "engine2.dll registers 34 interfaces");

// ============================================================================
// 2. Directory: token -> create_fn -> instance -> vtable -> slot count
// ============================================================================

struct DirectoryEntry {
    const char*   token;
    std::uint32_t create_fn_rva;
    std::uint32_t node_rva;
    std::uint32_t instance_rva;   // singleton returned by create_fn, 0 if unknown
    std::uint32_t vtable_rva;     // first slot, 0 if not resolved
    std::uint16_t slot_count;
    const char*   resolved_via;   // "instance[0]" / "init write @rva" / why not
};

inline constexpr DirectoryEntry kInterfaceDirectory[] = {
    {"Source2EngineToClient001", 0x73830, 0x7309e8, 0x6b5d40, 0x5d1338, 185, "instance[0]"},
    {"Source2EngineToClientStringTable001", 0x99510, 0x730af0, 0x6b5da0, 0x5e64f0, 18, "instance[0]"},
    {"Source2EngineToServer001", 0x9ff70, 0x96ef98, 0x6b5e18, 0x5d82d0, 123, "instance[0]"},
    {"Source2EngineToServerStringTable001", 0xb8960, 0x96f180, 0x6b5e40, 0x5e64f0, 18, "instance[0]"},
    {"INETSUPPORT_001", 0x104490, 0x96f9b8, 0x6b1980, 0x5e6370, 22, "instance[0]"},
    {"EngineGameUI001", 0x138940, 0x970168, 0x6b6430, 0x5efea0, 15, "instance[0]"},
    {"VENGINE_GAMEUIFUNCS_VERSION005", 0x139640, 0x970180, 0x6b64c0, 0x5eff40, 17, "instance[0]"},
    {"BenchmarkService001", 0x1a53a0, 0x970360, 0x6b89d0, 0x608358, 24, "instance[0]"},
    {"BugService001", 0x1a6400, 0x9705a8, 0x9703a0, 0x608608, 23, "init write @0x1a646c"},
    {"BugBugService001", 0x1a9bc0, 0x9705d8, 0x6b8ad0, 0x608500, 23, "instance[0]"},
    {"GameResourceServiceClientV001", 0x1ad9d0, 0x970610, 0x6b8b10, 0x6096a0, 44, "instance[0]"},
    {"GameResourceServiceServerV001", 0x1ad9e0, 0x970640, 0x6b8b70, 0x6096a0, 44, "instance[0]"},
    {"GameUIService_001", 0x1b0f40, 0x970a98, 0x9707f0, 0x60a130, 40, "init write @0x1b152c"},
    {"InputService_001", 0x1b5160, 0x9af7c0, 0x970ad0, 0x60c8b8, 63, "init write @0x1b65cb"},
    {"MapListService_001", 0x1c89d0, 0x9afa88, 0x9af940, 0x60d7b0, 26, "init write @0x1c8a3c"},
    {"NetworkClientService_001", 0x1d0070, 0x9afdd0, 0x9afad0, 0x60ea50, 64, "init write @0x1d0e5c"},
    {"NetworkP2PService_001", 0x1d7c90, 0x9aff50, 0x9afe10, 0x60f800, 33, "init write @0x1d8088"},
    {"NetworkServerService_001", 0x1dc8e0, 0x9b0190, 0x9affc0, 0x60fb50, 51, "init write @0x1dd5cb"},
    {"NetworkService_001", 0x1e2fa0, 0x9b0200, 0x6b8ce0, 0x610a18, 24, "instance[0]"},
    {"RenderService_001", 0x1e3830, 0x9b0400, 0x9b0230, 0x6112e0, 39, "init write @0x1e3d4c"},
    {"ScreenshotService001", 0x1e65e0, 0x9b0680, 0x9b0500, 0x611658, 23, "init write @0x1e60bc"},
    {"SoundService_001", 0x1eb5a0, 0x9b09d0, 0x9b06b0, 0x612cb8, 37, "init write @0x1eb925"},
    {"SplitScreenService_001", 0x1f2630, 0x9b0bb0, 0x6b8d20, 0x613030, 43, "instance[0]"},
    {"StatsService_001", 0x1f51b0, 0x9b1278, 0x9b0bf0, 0x6140c0, 27, "init write @0x1f5207"},
    {"ToolService_001", 0x1f9730, 0x9b12c8, 0x6b8e20, 0x614548, 91, "instance[0]"},
    {"VProfService_001", 0x1fb490, 0x9b1330, 0x6b8e60, 0x614e58, 26, "instance[0]"},
    {"ClientServerSharedHandleSystem001", 0x1fdab0, 0x9b1410, 0x9b13b0, 0x6151c0, 14, "init write @0x1fdaff"},
    {"EngineServiceMgr001", 0x20fb30, 0x9b18e8, 0x9b1660, 0x619ef0, 60, "init write @0x20fb58"},
    {"GameEventSystemClientV001", 0x215280, 0x9b1bb0, 0x9b1950, 0x0, 0, "unresolved: instance head 0xffffffffffffffff is not a data pointer"},
    {"GameEventSystemServerV001", 0x215290, 0x9b1bc8, 0x9b1a80, 0x0, 0, "unresolved: instance head 0xffffffffffffffff is not a data pointer"},
    {"HostStateMgr001", 0x219950, 0x9b1bf0, 0x6b8fb0, 0x61aad0, 25, "instance[0]"},
    {"KeyValueCache001", 0x21bff0, 0x9b1c08, 0x6b9060, 0x61b040, 17, "instance[0]"},
    {"ClientServerEngineLoopService_001", 0x2228f0, 0x9b1ee8, 0x9b1dc0, 0x61e2f8, 23, "init write @0x221a52"},
    {"SimpleEngineLoopService_001", 0x232260, 0x9b2120, 0x6b90c0, 0x61e470, 23, "instance[0]"},
};
static_assert(std::size(kInterfaceDirectory) == 34, "directory must cover every shim");

// Counted by the compiler, so a dropped vtable_rva breaks the build.
inline constexpr std::size_t kResolvedInterfaces = [] {
    std::size_t count = 0;
    for (const DirectoryEntry& entry : kInterfaceDirectory) {
        count += entry.vtable_rva != 0 ? 1 : 0;
    }
    return count;
}();
static_assert(kResolvedInterfaces == 32, "32 of 34 interfaces resolve to a vtable");

inline constexpr std::size_t kDirectorySlots = [] {
    std::size_t count = 0;
    for (const DirectoryEntry& entry : kInterfaceDirectory) {
        count += entry.slot_count;
    }
    return count;
}();
static_assert(kDirectorySlots == 1305, "engine2 exposes 1305 virtual slots in total");

// CEngineClient (Source2EngineToClient001): vtable RVA 0x5d1338, 185 slots, resolved via instance[0]
inline constexpr std::uint32_t kEngineClientSlots[] = {
    0x503b0, 0x50310, 0x24a10, 0x50350,
    0x503f0, 0x24a20, 0x24a10, 0x3b7a0,
    0x50370, 0x222d0, 0x3c180, 0x741c0,
    0x24a90, 0x73e50, 0x73e70, 0x73ea0,
    0x74320, 0x74350, 0x71860, 0x73220,
    0x73360, 0x716c0, 0x733e0, 0x73430,
    0x71920, 0x734a0, 0x734b0, 0x734c0,
    0x73590, 0x735b0, 0x737f0, 0x73820,
    0x73c80, 0x73cc0, 0x73d10, 0x73d50,
    0x73db0, 0x73df0, 0x73e10, 0x73eb0,
    0x73ee0, 0x74060, 0x74080, 0x740d0,
    0x74120, 0x74170, 0x741a0, 0x740a0,
    0x73640, 0x73630, 0x73860, 0x73890,
    0x73c50, 0x73c70, 0x744e0, 0x74560,
    0x745d0, 0x74650, 0x74670, 0x746a0,
    0x57350, 0x73840, 0x73f00, 0x73f20,
    0x73f80, 0x73fe0, 0x24a10, 0x74040,
    0x74360, 0x74370, 0x74190, 0x71b60,
    0x71b20, 0x74380, 0x74390, 0x743a0,
    0x743c0, 0x743e0, 0x71b00, 0x74200,
    0x74220, 0x74240, 0x74280, 0x742b0,
    0x742d0, 0x74260, 0x742f0, 0x743f0,
    0x74450, 0x71930, 0x71940, 0x71960,
    0x71980, 0x719a0, 0x744b0, 0x73e30,
    0x744c0, 0x744d0, 0x74500, 0x74530,
    0x74590, 0x745b0, 0x746d0, 0x74780,
    0x24a20, 0x24a90, 0x74880, 0x748a0,
    0x748c0, 0x748e0, 0x74840, 0x74860,
    0x74870, 0x24a10, 0x24a20, 0x74900,
    0x74990, 0x73f00, 0x74a10, 0x74bc0,
    0x74d10, 0x719c0, 0x719e0, 0x71a10,
    0x71a50, 0x71a80, 0x71a90, 0x71b70,
    0x71cf0, 0x71ff0, 0x72020, 0x72050,
    0x72070, 0x72090, 0x72250, 0x72290,
    0x72520, 0x72640, 0x72400, 0x723e0,
    0x72270, 0x72660, 0x71c50, 0x71c60,
    0x71c70, 0x71cb0, 0x71ce0, 0x72880,
    0x728a0, 0x728c0, 0x72910, 0x72930,
    0x72940, 0x72960, 0x729c0, 0x72a20,
    0x72a90, 0x72ac0, 0x72ad0, 0x72df0,
    0x72f00, 0x72f60, 0x72f90, 0x72ff0,
    0x73050, 0x73080, 0x730c0, 0x73120,
    0x73160, 0x743b0, 0x71ad0, 0x73180,
    0x73190, 0x731b0, 0x73210, 0x24a20,
    0x24a20, 0x24a20, 0x73a10, 0x73490,
    0x73610, 0x73650, 0x736c0, 0x73760,
    0x737d0,
};
static_assert(std::size(kEngineClientSlots) == 185, "CEngineClient slot count drift");

// CNetworkClientService (NetworkClientService_001): vtable RVA 0x60ea50, 64 slots, resolved via init write @0x1d0e5c
inline constexpr std::uint32_t kNetworkClientServiceSlots[] = {
    0x503b0, 0x50310, 0x24a10, 0x1d28f0,
    0x1d33b0, 0x24a20, 0x1d28e0, 0x3b7a0,
    0x50370, 0x222d0, 0x3c180, 0x24a10,
    0x109b30, 0x3c180, 0x24a20, 0x1d26f0,
    0x1a5f30, 0x1a5ef0, 0x1a5f00, 0x1cd420,
    0x1a5f20, 0x1a5f10, 0x1d1570, 0x1d19b0,
    0x1d19c0, 0x1d1c90, 0x1d1b10, 0x1d3850,
    0x1d3900, 0x1d4760, 0x1d4920, 0x1d4970,
    0x1d4990, 0x1d49b0, 0x1d4ed0, 0x1d3ae0,
    0x1d38f0, 0x1d49e0, 0x1d4a20, 0x1d4c10,
    0x1d4c50, 0x1d4cb0, 0x1d4ce0, 0x1d4dc0,
    0x24a20, 0x1d4df0, 0x1d4e40, 0x1d4e80,
    0x1d4f20, 0x1d4f10, 0x1d4d10, 0x1d5380,
    0x1d5420, 0x1d5450, 0x1d5490, 0x1d55b0,
    0x1d55c0, 0x24a00, 0x1d3470, 0x1d34c0,
    0x1d34d0, 0x1d3b00, 0x1d1af0, 0x1d57d0,
};
static_assert(std::size(kNetworkClientServiceSlots) == 64, "CNetworkClientService slot count drift");

// CGameResourceService (GameResourceServiceClientV001): vtable RVA 0x6096a0, 44 slots, resolved via instance[0]
inline constexpr std::uint32_t kGameResourceServiceSlots[] = {
    0x1add90, 0x50310, 0x24a10, 0x50350,
    0x503f0, 0x24a20, 0x24a10, 0x3b7a0,
    0x50370, 0x222d0, 0x3c180, 0x24a10,
    0x109b30, 0x3c180, 0x24a20, 0x1af390,
    0x1a5f30, 0x1a5ef0, 0x1a5f00, 0x1a9ef0,
    0x1a5f20, 0x1a5f10, 0x1adc60, 0x1ae3e0,
    0x1ae600, 0x1adfa0, 0x1ae9e0, 0x1ae820,
    0x1af1c0, 0x1af200, 0x1af220, 0x1aeef0,
    0x1af2a0, 0x1af190, 0x1addd0, 0x1ae320,
    0x1af3d0, 0x1af3b0, 0x1adf20, 0x1aebc0,
    0x1aecb0, 0x1aef50, 0x1ae0d0, 0x1ae1b0,
};
static_assert(std::size(kGameResourceServiceSlots) == 44, "CGameResourceService slot count drift");

// CEngineServiceMgr (EngineServiceMgr001): vtable RVA 0x619ef0, 60 slots, resolved via init write @0x20fb58
inline constexpr std::uint32_t kEngineServiceMgrSlots[] = {
    0x20fe20, 0x50310, 0x24a10, 0x210070,
    0x210110, 0x24a20, 0x24a10, 0x3b7a0,
    0x50370, 0x222d0, 0x3c180, 0x2102e0,
    0x2103d0, 0x210490, 0x2107e0, 0x210930,
    0x210be0, 0x210c60, 0x2101d0, 0x2101e0,
    0x2101f0, 0x210200, 0x210220, 0x210240,
    0x210260, 0x210c40, 0x210c50, 0x210d10,
    0x2102d0, 0xd2100, 0x210c10, 0x2130d0,
    0x2136c0, 0x213250, 0x213270, 0x213290,
    0x213300, 0x213340, 0x213e50, 0x213e60,
    0x213e80, 0x213f00, 0x213f20, 0x213f70,
    0x213ff0, 0x214070, 0x2141d0, 0x214250,
    0x2143b0, 0x211250, 0x2113a0, 0x2113b0,
    0x2113c0, 0x20f500, 0x210cc0, 0x211150,
    0x211130, 0x734a0, 0x734b0, 0x734c0,
};
static_assert(std::size(kEngineServiceMgrSlots) == 60, "CEngineServiceMgr slot count drift");

// CEngineServer (Source2EngineToServer001): vtable RVA 0x5d82d0, 123 slots, resolved via instance[0]
inline constexpr std::uint32_t kEngineServerSlots[] = {
    0x503b0, 0x50310, 0x24a10, 0x50350,
    0x503f0, 0x24a20, 0x24a10, 0x3b7a0,
    0x50370, 0x222d0, 0x3c180, 0x9dd30,
    0x9dd50, 0x73e50, 0x73e70, 0x73ea0,
    0x74320, 0x74350, 0x71860, 0x9f5e0,
    0x9f6a0, 0x716c0, 0x9f700, 0x9f750,
    0x71920, 0x734a0, 0x734b0, 0x734c0,
    0x73590, 0x735b0, 0x737f0, 0x73820,
    0x9dd70, 0x9def0, 0x9df30, 0x9df40,
    0x9dfa0, 0x9ec40, 0x9ec90, 0x9e080,
    0x9e0e0, 0x9e5e0, 0x9e620, 0x9e680,
    0x9e5c0, 0x9e6c0, 0x9e6e0, 0x9e2f0,
    0x744e0, 0x9e920, 0x9e9f0, 0x9eda0,
    0x9ec00, 0x9e340, 0x9e5a0, 0x9e5b0,
    0x9eac0, 0x9eb00, 0x9eb50, 0x9e160,
    0x9e1a0, 0x9e1c0, 0x9e2b0, 0x9e2d0,
    0x9e1e0, 0x9e200, 0x9e270, 0x9e180,
    0x74840, 0x744b0, 0x9f210, 0x74860,
    0x74870, 0x9ece0, 0x9efa0, 0x9ef60,
    0x9f2c0, 0x9e3a0, 0x9e150, 0x744c0,
    0x744d0, 0x9edf0, 0x9f260, 0x9ea60,
    0x9e290, 0x9f170, 0x71940, 0x9f790,
    0x9f2e0, 0x9f320, 0x9ea90, 0x9f3f0,
    0x9f460, 0x9f520, 0x9dff0, 0x9e040,
    0x9e060, 0x9f7e0, 0x9f880, 0x9f800,
    0x9f9c0, 0x9fa00, 0x9fa40, 0x9fab0,
    0x9faf0, 0x9fbb0, 0x9fbf0, 0x9fc30,
    0x9e430, 0x9e470, 0x9e4c0, 0x9efc0,
    0x9f160, 0x9fcb0, 0x9fcc0, 0x9fdb0,
    0x9fe90, 0x9feb0, 0x9fe20, 0x9fd30,
    0x9fef0, 0x9ff20, 0x9fed0,
};
static_assert(std::size(kEngineServerSlots) == 123, "CEngineServer slot count drift");

// ============================================================================
// 3. Modelled interfaces: slot array lookup
// ============================================================================

struct InterfaceVTable {
    const char*          cls;
    const char*          token;
    std::uint32_t        instance_rva;
    std::uint32_t        vtable_rva;
    std::uint16_t        slot_count;
    const char*          resolved_via;
    const std::uint32_t* slots;   // function RVA per slot
};

inline constexpr InterfaceVTable kInterfaceVtables[] = {
    {"CEngineClient", "Source2EngineToClient001", 0x6b5d40, 0x5d1338, 185, "instance[0]", kEngineClientSlots},
    {"CNetworkClientService", "NetworkClientService_001", 0x9afad0, 0x60ea50, 64, "init write @0x1d0e5c", kNetworkClientServiceSlots},
    {"CGameResourceService", "GameResourceServiceClientV001", 0x6b8b10, 0x6096a0, 44, "instance[0]", kGameResourceServiceSlots},
    {"CEngineServiceMgr", "EngineServiceMgr001", 0x9b1660, 0x619ef0, 60, "init write @0x20fb58", kEngineServiceMgrSlots},
    {"CEngineServer", "Source2EngineToServer001", 0x6b5e18, 0x5d82d0, 123, "instance[0]", kEngineServerSlots},
};
static_assert(std::size(kInterfaceVtables) == 5, "five modelled engine2 classes");

constexpr std::size_t kModeledSlots = 185 + 64 + 44 + 60 + 123;
static_assert(kModeledSlots == 476, "modelled engine2 slot total drift");

// Runtime lookup over the tables above (../../game/engine2/interfaces_registry.cpp).
const RegistrationEntry* FindRegistration(const char* token) noexcept;
const DirectoryEntry*    FindInterfaceDirectory(const char* token) noexcept;
const InterfaceVTable*   FindInterfaceVTable(const char* token) noexcept;

} // namespace cs2::engine2

#endif // CS2_ENGINE2_INTERFACES_REGISTRY_H
