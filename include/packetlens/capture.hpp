#pragma once

#include "packetlens/parser.hpp"

#include <atomic>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace packetlens {

struct CaptureResult {
    CaptureStats stats;
    std::vector<DecodedPacket> packets;
    StreamReassembler reassembler;
};

std::vector<std::pair<std::string, std::string>> listCaptureDevices();

CaptureResult readPcapFile(const std::string& path,
                           const std::string& bpfFilter = "",
                           const std::function<void(const DecodedPacket&)>& onPacket = nullptr);

CaptureResult captureLive(const std::string& iface,
                          int maxCount,
                          const std::string& bpfFilter = "",
                          std::atomic<bool>* stopFlag = nullptr,
                          const std::function<void(const DecodedPacket&)>& onPacket = nullptr);

}  // namespace packetlens
