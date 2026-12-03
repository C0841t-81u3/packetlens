#include "packetlens/parser.hpp"

#include <cassert>
#include <cstring>
#include <iostream>
#include <vector>

int main() {
    // Build a synthetic Ethernet + IPv4 + TCP packet with "GET / HTTP/1.1" payload
    const char* payload = "GET / HTTP/1.1";
    size_t payLen = std::strlen(payload);
    std::vector<uint8_t> frame(14 + 20 + 20 + payLen, 0);

    // Ethernet: EtherType = 0x0800 (IPv4)
    frame[12] = 0x08; frame[13] = 0x00;

    // IPv4 header: ver=4, ihl=5 (20 bytes), proto=TCP (6), src=10.0.0.1, dst=10.0.0.2
    frame[14] = 0x45;
    frame[14 + 9] = 6;
    frame[14 + 12] = 10; frame[14 + 13] = 0; frame[14 + 14] = 0; frame[14 + 15] = 1;
    frame[14 + 16] = 10; frame[14 + 17] = 0; frame[14 + 18] = 0; frame[14 + 19] = 2;

    // TCP header: srcPort=54321 (0xD431), dstPort=80 (0x0050), dataOffset=5 (20 bytes), flags=PSH|ACK (0x18)
    size_t tcpOff = 34;
    frame[tcpOff + 0] = 0xD4; frame[tcpOff + 1] = 0x31;
    frame[tcpOff + 2] = 0x00; frame[tcpOff + 3] = 0x50;
    frame[tcpOff + 12] = 0x50;
    frame[tcpOff + 13] = 0x18;
    std::memcpy(&frame[tcpOff + 20], payload, payLen);

    packetlens::CaptureStats stats;
    auto pkt = packetlens::decodePacket(frame.data(), frame.size(), static_cast<uint32_t>(frame.size()),
                                        packetlens::kLinkEthernet, 1700000000, 123456, 1, stats);
    assert(stats.tcp == 1 && stats.total == 1);
    assert(pkt.proto == "TCP");
    assert(pkt.srcIp == "10.0.0.1" && pkt.dstIp == "10.0.0.2");
    assert(pkt.srcPort == 54321 && pkt.dstPort == 80);
    assert(pkt.tcpFlags.find("PSH") != std::string::npos && pkt.tcpFlags.find("ACK") != std::string::npos);

    packetlens::StreamReassembler reasm;
    reasm.ingest(pkt);
    auto streams = reasm.listStreams();
    assert(streams.size() == 1);
    assert(packetlens::formatAsciiPreview(streams[0].data) == "GET / HTTP/1.1");

    std::cout << "packetlens_tests: ALL PASSED\n";
    return 0;
}
