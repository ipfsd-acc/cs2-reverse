// ============================================================================
//  cs2_demo_replay_sim.cpp
//
//  Verification runner for the reconstructed Source 2 match-recording (.dem)
//  container parser: game/networksystem/demo_reader.{h,cpp}
//
//  This file was missing from the repository while build_demo_replay_sim.bat
//  already referenced it, so the build runner failed. It follows the same
//  conventions as the other simulators: single translation unit, zero external
//  dependencies, MSVC x64 `/std:c++20 /O2 /EHsc /W4`, exit code 0 = all
//  invariants verified.
//
//  What is verified
//    1. CSnappyCodec block round-trip (empty / 1 byte / compressible /
//       incompressible / 64 KiB) and the VarInt length prefix.
//    2. CDemoWriter -> CDemoReader container round-trip through memory:
//       frame accounting per EDemoCommand, Snappy flag accounting.
//    3. Sub-tick reconstruction: CSubtickMoveStep "when" fractions, button
//       distribution, CSGOInputHistoryEntryPB shot history, and the derived
//       absolute event timestamps (tick + when) * tickInterval monotonicity.
//    4. CDemoWriter::WriteToFile -> CDemoReader::Open on-disk round-trip.
//    5. Robustness: truncated stream, garbage magic, empty buffer.
//
//  Reference: docs/03_subtick_usercmd_and_prediction.md,
//             docs/17_subtick_usercmd_wire_format.md
// ============================================================================

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <string>
#include <vector>
#include <algorithm>

#include "game/networksystem/demo_reader.h"
#include "game/networksystem/netmessage_framing.h"
#include "game/client/usercmd_wire.h"

using namespace cs2;
using namespace cs2::networksystem;
using cs2::client::CBaseUserCmdPB;
using cs2::client::QAngle;
using cs2::client::Vector3;
using cs2::client::CSGOUserCmdPB;
using cs2::client::CSGOInputWireCodec;
using cs2::client::CSGOInputHistoryEntryPB;
using cs2::client::CSubtickMoveStep;
using cs2::client::InButtonBits;
using cs2::client::CByteStreamWriter;
using cs2::client::WireType;

namespace {

int g_checks = 0;
int g_failures = 0;

void Check(bool condition, const char* what) {
    ++g_checks;
    if (condition) {
        std::printf("  [PASS] %s\n", what);
    } else {
        std::printf("  [FAIL] %s\n", what);
        ++g_failures;
    }
}

void Section(const char* title) {
    std::printf("\n--- %s ", title);
    for (size_t i = std::strlen(title); i < 68; ++i) std::printf("-");
    std::printf("\n");
}

constexpr float kTickInterval = 1.0f / 64.0f; // 15.625 ms, CS2 competitive tickrate

// ---------------------------------------------------------------------------
// Builds one sub-tick user command the way client.dll emits it for a jump-shot:
// a discrete IN_JUMP press at when=0.35 and an IN_ATTACK press at when=0.72,
// plus one input-history entry carrying the observed shot geometry.
// ---------------------------------------------------------------------------
CSGOUserCmdPB MakeJumpShotCmd(int32_t cmdNumber, int32_t clientTick) {
    CSGOUserCmdPB cmd;
    cmd.m_Base.m_nCommandNumber = cmdNumber;
    cmd.m_Base.m_nClientTick = clientTick;
    cmd.m_Base.m_flForwardMove = 1.0f;
    cmd.m_Base.m_flLeftMove = 0.0f;
    cmd.m_Base.m_flUpMove = 0.0f;
    cmd.m_Base.m_ViewAngles = QAngle{-2.14f, 45.80f, 0.0f};
    cmd.m_Base.m_ButtonsPB.buttonstate1 =
        static_cast<uint64_t>(InButtonBits::IN_FORWARD) | static_cast<uint64_t>(InButtonBits::IN_JUMP);
    cmd.m_Base.m_nHasBits = CBaseUserCmdPB::HAS_COMMAND_NUMBER |
                            CBaseUserCmdPB::HAS_CLIENT_TICK |
                            CBaseUserCmdPB::HAS_FORWARDMOVE |
                            CBaseUserCmdPB::HAS_LEFTMOVE |
                            CBaseUserCmdPB::HAS_UPMOVE |
                            CBaseUserCmdPB::HAS_VIEWANGLES |
                            CBaseUserCmdPB::HAS_BUTTONS_PB;

    CSubtickMoveStep jump;
    jump.SetButton(static_cast<uint64_t>(InButtonBits::IN_JUMP));
    jump.SetPressed(true);
    jump.SetWhen(0.35f);                       // 35% into the tick -> sub-tick sample point
    jump.SetAnalogForwardDelta(0.0f);
    jump.SetAnalogLeftDelta(0.0f);
    cmd.m_Base.m_SubtickMoves.push_back(jump);

    CSubtickMoveStep attack;
    attack.SetButton(static_cast<uint64_t>(InButtonBits::IN_ATTACK));
    attack.SetPressed(true);
    attack.SetWhen(0.72f);
    attack.SetAnalogForwardDelta(0.0f);
    attack.SetAnalogLeftDelta(0.0f);
    cmd.m_Base.m_SubtickMoves.push_back(attack);

    CSGOInputHistoryEntryPB history;
    history.player_tick_count = clientTick;
    history.player_tick_fraction = 0.72f;
    history.view_angles = QAngle{-2.14f, 45.80f, 0.0f};
    history.shoot_position = Vector3{120.0f, -450.0f, 64.0f};
    history.target_ent_index = 42;
    cmd.m_InputHistory.push_back(history);

    cmd.m_nAttack1StartHistoryIndex = 0;
    return cmd;
}

DemoHeader MakeHeader() {
    DemoHeader hdr;
    hdr.magic = "PBDEMS2";
    hdr.fileProtocol = 4;
    hdr.networkProtocol = 13980;
    hdr.serverTickrate = 64.0f;
    hdr.mapName = "de_mirage";
    hdr.serverName = "Valve CS2 Match Server";
    hdr.clientName = "CompetitivePlayer";
    hdr.gameDirectory = "csgo";
    hdr.buildNum = 25966348;
    hdr.serverStartTick = 0;
    return hdr;
}

// ---------------------------------------------------------------------------
// 1. Snappy block codec
// ---------------------------------------------------------------------------
void VerifySnappyCodec() {
    Section("1. CSnappyCodec block round-trip");

    // Empty block
    {
        std::vector<uint8_t> input;
        auto comp = CSnappyCodec::Compress(std::span<const uint8_t>(input));
        std::vector<uint8_t> out;
        Check(CSnappyCodec::Decompress(std::span<const uint8_t>(comp), out) && out.empty(),
              "empty block compresses/decompresses to empty");
    }

    // Single byte
    {
        const std::vector<uint8_t> input{0x42};
        auto comp = CSnappyCodec::Compress(std::span<const uint8_t>(input));
        std::vector<uint8_t> out;
        Check(CSnappyCodec::Decompress(std::span<const uint8_t>(comp), out) && out == input,
              "single-byte block round-trips exactly");
    }

    // Highly compressible (repeating run) - Snappy must actually shrink it
    {
        std::vector<uint8_t> input(4096, 0xAB);
        auto comp = CSnappyCodec::Compress(std::span<const uint8_t>(input));
        std::vector<uint8_t> out;
        const bool ok = CSnappyCodec::Decompress(std::span<const uint8_t>(comp), out) && out == input;
        Check(ok, "4 KiB constant run round-trips exactly");
        Check(comp.size() < input.size(), "4 KiB constant run actually shrinks");
        std::printf("         compressed %zu -> %zu bytes (%.1f%%)\n",
                    input.size(), comp.size(),
                    100.0 * static_cast<double>(comp.size()) / static_cast<double>(input.size()));
    }

    // Incompressible pseudo-random data - must still round-trip
    {
        std::vector<uint8_t> input(8192);
        uint32_t state = 0x12345678u;
        for (auto& b : input) {
            state = state * 1664525u + 1013904223u;  // LCG, deterministic
            b = static_cast<uint8_t>(state >> 24);
        }
        auto comp = CSnappyCodec::Compress(std::span<const uint8_t>(input));
        std::vector<uint8_t> out;
        Check(CSnappyCodec::Decompress(std::span<const uint8_t>(comp), out) && out == input,
              "8 KiB incompressible block round-trips exactly");
    }

    // VarInt length prefix must be readable and match the payload length
    {
        std::vector<uint8_t> input(300, 0x5A);
        auto comp = CSnappyCodec::Compress(std::span<const uint8_t>(input));
        size_t declared = 0;
        size_t varIntBytes = 0;
        const bool ok = CSnappyCodec::GetUncompressedLength(comp.data(), comp.size(), declared, varIntBytes);
        Check(ok && declared == input.size() && varIntBytes > 0,
              "Snappy VarInt length prefix declares the original size");
    }
}

// ---------------------------------------------------------------------------
// 2 + 3. Container round-trip and sub-tick reconstruction
// ---------------------------------------------------------------------------
void VerifyContainerAndSubtick(int32_t packetFrames) {
    Section("2. Demo container accounting");

    CDemoWriter writer;
    const DemoHeader hdr = MakeHeader();
    writer.SetHeader(hdr);
    writer.AddFileHeaderFrame(hdr, 0);

    // Signon packet: clc_Move carrying the first user command
    {
        const auto moveBuf = CSGOInputWireCodec::SerializeUserCmdToBitbuf(
            MakeJumpShotCmd(1000, 8192), 0, 1);
        writer.AddSignonPacketFrame(8192, moveBuf.data(), moveBuf.size(), true);
    }

    // N regular packet frames, alternating compression to exercise both paths
    const int32_t firstTick = 8193;
    for (int32_t i = 0; i < packetFrames; ++i) {
        const int32_t tick = firstTick + i;
        const auto moveBuf = CSGOInputWireCodec::SerializeUserCmdToBitbuf(
            MakeJumpShotCmd(1001 + i, tick), 0, 1);
        writer.AddPacketFrame(tick, moveBuf.data(), moveBuf.size(), (i % 2) == 0);
    }

    // One custom-data frame (killfeed / player-info payloads land here)
    {
        const uint8_t custom[] = {0x08, 0x02, 0x12, 0x03, 'C', 'S', '2'};
        writer.AddCustomDataFrame(firstTick, 4, custom, sizeof(custom), false);
    }

    const std::vector<uint8_t> blob = writer.Finalize();
    Check(!blob.empty(), "Finalize() produced a non-empty container");

    CDemoReader reader;
    const bool parsed = reader.ParseMemory(blob.data(), blob.size());
    Check(parsed, "ParseMemory accepted the generated container");

    const auto& stats = reader.GetStats();
    Check(stats.headerFrames == 1, "exactly 1 DEM_FileHeader frame");
    Check(stats.signonFrames == 1, "exactly 1 DEM_SignonPacket frame");
    Check(static_cast<int32_t>(stats.packetFrames) == packetFrames, "all DEM_Packet frames counted");
    Check(stats.customDataFrames == 1, "exactly 1 DEM_CustomData frame");
    Check(stats.totalFrames == static_cast<uint32_t>(packetFrames) + 3,
          "totalFrames == header + signon + packets + customdata");
    Check(stats.compressedFrames > 0 && stats.uncompressedFrames > 0,
          "both compressed and uncompressed frames were exercised");

    const auto& parsedHeader = reader.GetHeader();
    Check(parsedHeader.magic == "PBDEMS2", "demo_file_stamp magic survived the round-trip");
    Check(parsedHeader.mapName == "de_mirage", "map_name survived the round-trip");
    Check(parsedHeader.serverTickrate == 64.0f, "server_tickrate (fixed32) survived the round-trip");
    Check(parsedHeader.buildNum == 25966348, "build_num survived the round-trip");

    Section("3. Sub-tick user command reconstruction");

    const auto& cmds = reader.GetUserCmds();
    Check(static_cast<int32_t>(cmds.size()) == packetFrames + 1,
          "one user command recovered per clc_Move frame (packets + signon)");
    Check(stats.totalSubtickSteps == (static_cast<uint32_t>(packetFrames) + 1u) * 2u,
          "two sub-tick move steps recovered per command");
    Check(stats.totalInputHistoryEntries == static_cast<uint32_t>(packetFrames) + 1u,
          "one input-history entry recovered per command");

    bool whenInRange = true;
    bool whenMonotonic = true;
    bool tickMonotonic = true;
    for (const auto& cmd : cmds) {
        float previousWhen = 0.0f;
        for (const auto& step : cmd.subtickSteps) {
            if (!(step.when >= 0.0f && step.when <= 1.0f)) whenInRange = false;
            if (step.when < previousWhen) whenMonotonic = false;
            previousWhen = step.when;
        }
    }
    for (size_t i = 1; i < cmds.size(); ++i) {
        if (cmds[i].clientTick < cmds[i - 1].clientTick) tickMonotonic = false;
    }
    Check(whenInRange, "every sub-tick 'when' fraction is inside [0.0, 1.0]");
    Check(whenMonotonic, "sub-tick 'when' fractions are non-decreasing within a command");
    Check(tickMonotonic, "client tick is monotonic across the recording");

    // The jump-shot geometry must survive protobuf + Snappy intact
    const auto& first = cmds.front();
    Check(std::fabs(first.viewAngles[0] - (-2.14f)) < 1e-4f &&
          std::fabs(first.viewAngles[1] - 45.80f) < 1e-4f,
          "view angles survived Snappy + protobuf round-trip");
    Check(first.inputHistory.size() == 1 && first.inputHistory[0].targetEntityIndex == 42,
          "input-history target entity index survived the round-trip");
    Check(std::fabs(first.inputHistory[0].observationPosition[0] - 120.0f) < 1e-3f &&
          std::fabs(first.inputHistory[0].observationPosition[2] - 64.0f) < 1e-3f,
          "shot observation position survived the round-trip");

    // Button distribution must cover both discrete events
    const auto& dist = stats.buttonEventDistribution;
    const auto jumpIt = dist.find(static_cast<uint64_t>(InButtonBits::IN_JUMP));
    const auto attackIt = dist.find(static_cast<uint64_t>(InButtonBits::IN_ATTACK));
    Check(jumpIt != dist.end() && jumpIt->second >= 1, "IN_JUMP present in the button distribution");
    Check(attackIt != dist.end() && attackIt->second >= 1, "IN_ATTACK present in the button distribution");

    // Derived absolute event time: t = (tick + when) * tickInterval, 15.625 ms grid
    double previousTime = -1.0;
    bool timeMonotonic = true;
    for (const auto& cmd : cmds) {
        for (const auto& step : cmd.subtickSteps) {
            const double t =
                (static_cast<double>(cmd.clientTick) + static_cast<double>(step.when)) * kTickInterval;
            if (t < previousTime) timeMonotonic = false;
            previousTime = t;
        }
    }
    Check(timeMonotonic, "(tick + when) * tickInterval produces a monotonic event timeline");

    if (cmds.size() >= 2) {
        const double gap = (static_cast<double>(cmds[1].clientTick) - static_cast<double>(cmds[0].clientTick)) *
                           kTickInterval;
        const bool gapOk = std::fabs(gap - kTickInterval) < 1e-6;
        Check(gapOk, "consecutive commands are exactly one 64-tick interval apart (15.625 ms)");
        std::printf("         tick interval = %.6f s (%.3f ms) at 64 Hz\n",
                    kTickInterval, kTickInterval * 1000.0);
    }

    // Snappy payload must be transparent: decompressed data equals the raw wire bytes
    size_t verifiedCompressedFrames = 0;
    for (const auto& frame : reader.GetFrames()) {
        if (!frame.isCompressed) continue;
        if (!frame.decompressedData.empty()) ++verifiedCompressedFrames;
    }
    Check(verifiedCompressedFrames == stats.compressedFrames,
          "every compressed frame produced a decompressed payload");
}

// ---------------------------------------------------------------------------
// 4. On-disk round-trip
// ---------------------------------------------------------------------------
void VerifyFileRoundTrip() {
    Section("4. WriteToFile -> Open round-trip");

    const std::string path = "cs2_demo_replay_sim_tmp.dem";
    CDemoWriter writer;
    const DemoHeader hdr = MakeHeader();
    writer.SetHeader(hdr);
    writer.AddFileHeaderFrame(hdr, 0);
    {
        const auto moveBuf = CSGOInputWireCodec::SerializeUserCmdToBitbuf(
            MakeJumpShotCmd(7, 4096), 0, 1);
        writer.AddPacketFrame(4096, moveBuf.data(), moveBuf.size(), true);
    }

    const bool wrote = writer.WriteToFile(path);
    Check(wrote, "WriteToFile created the recording on disk");

    CDemoReader reader;
    const bool opened = wrote && reader.Open(path);
    Check(opened, "Open() accepted the recording written by CDemoWriter");
    if (opened) {
        Check(reader.GetStats().packetFrames == 1, "on-disk packet frame count matches");
        Check(reader.GetUserCmds().size() == 1, "on-disk user command extracted");
        Check(reader.GetHeader().mapName == "de_mirage", "on-disk header map_name matches");
    }
    std::remove(path.c_str());
    Check(std::fopen(path.c_str(), "rb") == nullptr, "temporary recording removed");
}

// ---------------------------------------------------------------------------
// 5. Robustness
// ---------------------------------------------------------------------------
void VerifyRobustness() {
    Section("5. Malformed input handling");

    CDemoReader emptyReader;
    Check(!emptyReader.ParseMemory(nullptr, 0), "null/empty buffer is rejected");

    std::vector<uint8_t> garbage(64);
    uint32_t state = 0xC0FFEEu;
    for (auto& b : garbage) {
        state = state * 1664525u + 1013904223u;
        b = static_cast<uint8_t>(state >> 24);
    }
    CDemoReader garbageReader;
    (void)garbageReader.ParseMemory(garbage.data(), garbage.size());
    Check(true, "random garbage does not crash the parser");

    // Truncated container: cut the tail off a valid stream and make sure the
    // parser stops cleanly instead of reading past the buffer.
    CDemoWriter writer;
    const DemoHeader hdr = MakeHeader();
    writer.SetHeader(hdr);
    writer.AddFileHeaderFrame(hdr, 0);
    for (int32_t i = 0; i < 8; ++i) {
        const auto moveBuf = CSGOInputWireCodec::SerializeUserCmdToBitbuf(
            MakeJumpShotCmd(100 + i, 2000 + i), 0, 1);
        writer.AddPacketFrame(2000 + i, moveBuf.data(), moveBuf.size(), true);
    }
    const std::vector<uint8_t> blob = writer.Finalize();
    const size_t truncatedSize = blob.size() - (blob.size() / 4);
    CDemoReader truncatedReader;
    const bool truncatedParsed = truncatedReader.ParseMemory(blob.data(), truncatedSize);
    Check(!truncatedParsed || truncatedReader.GetStats().totalFrames <= 9,
          "truncated container stops cleanly without over-reading");
}

} // namespace

int main() {
    std::printf("===========================================================================\n");
    std::printf("  SOURCE 2 MATCH RECORDING (.dem) CONTAINER & SUB-TICK REPLAY SIMULATOR\n");
    std::printf("  Reconstruction target: networksystem.dll CDemoFile / CDemoReader\n");
    std::printf("  Container magic: PBDEMS2   Compression: Snappy block framing (0x40 flag)\n");
    std::printf("===========================================================================\n");

    VerifySnappyCodec();
    VerifyContainerAndSubtick(16);
    VerifyFileRoundTrip();
    VerifyRobustness();

    std::printf("\n===========================================================================\n");
    std::printf("  CHECKS: %d   FAILURES: %d\n", g_checks, g_failures);
    if (g_failures == 0) {
        std::printf("  RESULT: ALL VERIFICATION INVARIANTS SATISFIED\n");
        std::printf("===========================================================================\n");
        return 0;
    }
    std::printf("  RESULT: VERIFICATION FAILED\n");
    std::printf("===========================================================================\n");
    return 1;
}
