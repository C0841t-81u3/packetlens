#include "packetlens/parser.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cstring>
#include <ctime>
#include <iomanip>
#include <netinet/in.h>
#include <sstream>

namespace packetlens {

namespace {

uint16_t readBE16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

std::string formatTcpFlags(uint8_t flags) {
    std::string out;
    auto add = [&](uint8_t mask, const char* name) {
        if (flags & mask) {
            if (!out.empty()) out += ',';
            out += name;
        }
    };
    add(0x02, "SYN");
    add(0x10, "ACK");
    add(0x08, "PSH");
    add(0x01, "FIN");
    add(0x04, "RST");
    add(0x20, "URG");
    return out;
}

std::string canonicalFlowKey(const std::string& proto,
                             const std::string& epA,
                             const std::string& epB,
                             std::string& orderedA,
                             std::string& orderedB) {
    if (epA <= epB) {
        orderedA = epA;
        orderedB = epB;
    } else {
        orderedA = epB;
        orderedB = epA;
    }
    return proto + "|" + orderedA + "<->" + orderedB;
}

}  // namespace

DecodedPacket decodePacket(const uint8_t* bytes,
                           size_t caplen,
                           uint32_t wireLen,
                           int linkType,
                           int64_t tsSec,
                           int64_t tsUsec,
                           uint64_t index,
                           CaptureStats& stats) {
    DecodedPacket pkt;
    pkt.index = index;
    pkt.tsSec = tsSec;
    pkt.tsUsec = tsUsec;
    pkt.wireLen = wireLen;
    if (bytes && caplen > 0) pkt.rawBytes.assign(bytes, bytes + caplen);

    stats.total++;
    stats.bytes += static_cast<long>(wireLen);

    size_t l3Off = 0;
    uint16_t etherType = 0;

    if (linkType == kLinkEthernet) {
        if (caplen < 14) { stats.other++; return pkt; }
        etherType = readBE16(bytes + 12);
        l3Off = 14;
        if (etherType == 0x8100 && caplen >= 18) {  // 802.1Q VLAN tag
            etherType = readBE16(bytes + 16);
            l3Off = 18;
        }
    } else if (linkType == kLinkLinuxSll) {
        if (caplen < 16) { stats.other++; return pkt; }
        etherType = readBE16(bytes + 14);
        l3Off = 16;
    } else if (linkType == kLinkNull) {
        if (caplen < 4) { stats.other++; return pkt; }
        uint32_t af = 0;
        std::memcpy(&af, bytes, 4);
        etherType = (af == AF_INET) ? 0x0800 : (af == AF_INET6) ? 0x86DD : 0;
        l3Off = 4;
    } else if (linkType == kLinkRaw) {
        if (caplen < 1) { stats.other++; return pkt; }
        uint8_t ver = bytes[0] >> 4;
        etherType = (ver == 4) ? 0x0800 : (ver == 6) ? 0x86DD : 0;
        l3Off = 0;
    } else {
        stats.other++;
        return pkt;
    }

    if (etherType == 0x0806) {
        pkt.proto = "ARP";
        stats.arp++;
        return pkt;
    }

    if (etherType == 0x86DD) {
        if (caplen < l3Off + 40) { stats.other++; return pkt; }
        char src[INET6_ADDRSTRLEN] = {}, dst[INET6_ADDRSTRLEN] = {};
        inet_ntop(AF_INET6, bytes + l3Off + 8, src, sizeof(src));
        inet_ntop(AF_INET6, bytes + l3Off + 24, dst, sizeof(dst));
        pkt.srcIp = src;
        pkt.dstIp = dst;
        pkt.proto = "IPv6";
        stats.ipv6++;
        return pkt;
    }

    if (etherType != 0x0800 || caplen < l3Off + 20) {
        stats.other++;
        return pkt;
    }

    const uint8_t* ip = bytes + l3Off;
    size_t ihl = static_cast<size_t>(ip[0] & 0x0F) * 4;
    if (ihl < 20 || caplen < l3Off + ihl) {
        stats.other++;
        return pkt;
    }

    char src[INET_ADDRSTRLEN] = {}, dst[INET_ADDRSTRLEN] = {};
    inet_ntop(AF_INET, ip + 12, src, sizeof(src));
    inet_ntop(AF_INET, ip + 16, dst, sizeof(dst));
    pkt.srcIp = src;
    pkt.dstIp = dst;

    uint8_t ipProto = ip[9];
    size_t l4Off = l3Off + ihl;

    if (ipProto == IPPROTO_TCP) {
        pkt.proto = "TCP";
        stats.tcp++;
        if (caplen >= l4Off + 20) {
            const uint8_t* tcp = bytes + l4Off;
            pkt.srcPort = readBE16(tcp);
            pkt.dstPort = readBE16(tcp + 2);
            size_t tcpHdrLen = static_cast<size_t>((tcp[12] >> 4) & 0x0F) * 4;
            pkt.tcpFlags = formatTcpFlags(tcp[13]);
            if (tcpHdrLen >= 20 && caplen > l4Off + tcpHdrLen) {
                pkt.payload.assign(bytes + l4Off + tcpHdrLen, bytes + caplen);
            }
        }
    } else if (ipProto == IPPROTO_UDP) {
        pkt.proto = "UDP";
        stats.udp++;
        if (caplen >= l4Off + 8) {
            const uint8_t* udp = bytes + l4Off;
            pkt.srcPort = readBE16(udp);
            pkt.dstPort = readBE16(udp + 2);
            if (caplen > l4Off + 8) {
                pkt.payload.assign(bytes + l4Off + 8, bytes + caplen);
            }
        }
    } else if (ipProto == IPPROTO_ICMP) {
        pkt.proto = "ICMP";
        stats.icmp++;
    } else {
        pkt.proto = "OTHER";
        stats.other++;
    }

    return pkt;
}

void StreamReassembler::ingest(const DecodedPacket& pkt) {
    if (pkt.proto != "TCP" && pkt.proto != "UDP") return;
    if (pkt.srcIp.empty() || pkt.dstIp.empty()) return;
    std::string epA = pkt.srcIp + ":" + std::to_string(pkt.srcPort);
    std::string epB = pkt.dstIp + ":" + std::to_string(pkt.dstPort);
    std::string ordA, ordB;
    std::string key = canonicalFlowKey(pkt.proto, epA, epB, ordA, ordB);
    auto& flow = flows_[key];
    if (flow.key.empty()) {
        flow.key = key;
        flow.proto = pkt.proto;
        flow.endpointA = ordA;
        flow.endpointB = ordB;
    }
    flow.packetCount++;
    if (!pkt.payload.empty()) {
        flow.data.insert(flow.data.end(), pkt.payload.begin(), pkt.payload.end());
    }
}

std::vector<StreamFlow> StreamReassembler::listStreams() const {
    std::vector<StreamFlow> out;
    out.reserve(flows_.size());
    for (const auto& [k, v] : flows_) out.push_back(v);
    return out;
}

std::string formatTimestamp(int64_t tsSec, int64_t tsUsec) {
    time_t secs = static_cast<time_t>(tsSec);
    struct tm tmv{};
    char timebuf[16] = "00:00:00";
    if (localtime_r(&secs, &tmv) != nullptr) {
        strftime(timebuf, sizeof(timebuf), "%H:%M:%S", &tmv);
    }
    std::ostringstream oss;
    oss << timebuf << "." << std::setw(6) << std::setfill('0') << tsUsec;
    return oss.str();
}

std::string formatPacketLine(const DecodedPacket& pkt) {
    std::ostringstream oss;
    oss << formatTimestamp(pkt.tsSec, pkt.tsUsec) << "  "
        << std::left << std::setw(5) << pkt.proto << " ";
    std::string src = pkt.srcIp + (pkt.srcPort ? (":" + std::to_string(pkt.srcPort)) : "");
    std::string dst = pkt.dstIp + (pkt.dstPort ? (":" + std::to_string(pkt.dstPort)) : "");
    oss << std::setw(22) << src << " -> " << std::setw(22) << dst
        << " len=" << pkt.wireLen;
    if (!pkt.tcpFlags.empty()) oss << " [" << pkt.tcpFlags << "]";
    return oss.str();
}

std::string formatAsciiPreview(const std::vector<uint8_t>& data, size_t maxBytes) {
    std::string out;
    size_t n = std::min(data.size(), maxBytes);
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = data[i];
        out += (std::isprint(c) || c == '\n' || c == '\r' || c == '\t') ? static_cast<char>(c) : '.';
    }
    if (data.size() > maxBytes) out += "...";
    return out;
}

}  // namespace packetlens
