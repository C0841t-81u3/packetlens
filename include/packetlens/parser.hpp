#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace packetlens {

constexpr int kLinkEthernet = 1;    // DLT_EN10MB
constexpr int kLinkNull = 0;        // DLT_NULL (BSD loopback)
constexpr int kLinkRaw = 12;        // DLT_RAW
constexpr int kLinkLinuxSll = 113;  // DLT_LINUX_SLL

struct DecodedPacket {
    uint64_t index = 0;
    int64_t tsSec = 0;
    int64_t tsUsec = 0;
    uint32_t wireLen = 0;
    std::string proto = "OTHER";
    std::string srcIp;
    std::string dstIp;
    uint16_t srcPort = 0;
    uint16_t dstPort = 0;
    std::string tcpFlags;
    std::vector<uint8_t> payload;
    std::vector<uint8_t> rawBytes;
};

struct CaptureStats {
    long total = 0;
    long tcp = 0, udp = 0, icmp = 0, arp = 0, ipv6 = 0, other = 0;
    long bytes = 0;
};

struct StreamFlow {
    std::string key;
    std::string proto;
    std::string endpointA;
    std::string endpointB;
    size_t packetCount = 0;
    std::vector<uint8_t> data;
};

class StreamReassembler {
public:
    void ingest(const DecodedPacket& pkt);
    std::vector<StreamFlow> listStreams() const;

private:
    std::map<std::string, StreamFlow> flows_;
};

DecodedPacket decodePacket(const uint8_t* bytes,
                           size_t caplen,
                           uint32_t wireLen,
                           int linkType,
                           int64_t tsSec,
                           int64_t tsUsec,
                           uint64_t index,
                           CaptureStats& stats);

std::string formatTimestamp(int64_t tsSec, int64_t tsUsec);
std::string formatPacketLine(const DecodedPacket& pkt);
std::string formatAsciiPreview(const std::vector<uint8_t>& data, size_t maxBytes = 256);

}  // namespace packetlens
