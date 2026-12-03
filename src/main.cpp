// packetlens — CLI packet sniffer, .pcap analyzer, BPF filter & TCP/UDP stream reassembler

#include "packetlens/capture.hpp"

#include <atomic>
#include <csignal>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

std::atomic<bool> gStop{false};
void onSigInt(int) { gStop.store(true); }

std::string argStr(const std::vector<std::string>& args, const std::string& flag,
                   const std::string& alias, const std::string& def) {
    for (size_t i = 0; i + 1 < args.size(); ++i) {
        if (args[i] == flag || (!alias.empty() && args[i] == alias)) return args[i + 1];
    }
    return def;
}

bool hasFlag(const std::vector<std::string>& args, const std::string& flag) {
    for (const auto& a : args) if (a == flag) return true;
    return false;
}

void printSummary(const std::string& label, const packetlens::CaptureResult& res, bool showStreams) {
    const auto& s = res.stats;
    std::cout << "\n--- summary: " << label << " ---\n";
    std::cout << "Total packets : " << s.total << "\n";
    std::cout << "Total bytes   : " << s.bytes << "\n";
    std::cout << "Protocols     : TCP=" << s.tcp << " UDP=" << s.udp << " ICMP=" << s.icmp
              << " ARP=" << s.arp << " IPv6=" << s.ipv6 << " Other=" << s.other << "\n";
    if (showStreams) {
        auto streams = res.reassembler.listStreams();
        std::cout << "\n--- streams (" << streams.size() << ") ---\n";
        for (size_t i = 0; i < streams.size(); ++i) {
            const auto& fl = streams[i];
            std::cout << "[" << i << "] " << fl.proto << " " << fl.endpointA << " <-> " << fl.endpointB
                      << " (" << fl.packetCount << " pkts, " << fl.data.size() << " payload bytes)\n";
            if (!fl.data.empty()) {
                std::cout << "    " << packetlens::formatAsciiPreview(fl.data, 120) << "\n";
            }
        }
    }
}

void printUsage() {
    std::cout << "packetlens — pcap packet sniffer, BPF filter & stream reassembler\n\n"
                 "Usage:\n"
                 "  packetlens devices\n"
                 "  packetlens read <file.pcap> [-f \"bpf\"] [--verbose] [--streams]\n"
                 "  packetlens live <iface> [--count N] [-f \"bpf\"] [--verbose] [--streams]\n";
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    if (args.empty() || args[0] == "--help" || args[0] == "-h") {
        printUsage();
        return args.empty() ? 1 : 0;
    }

    bool verbose = hasFlag(args, "--verbose");
    bool showStreams = hasFlag(args, "--streams");
    std::string bpf = argStr(args, "--filter", "-f", "");

    try {
        if (args[0] == "devices") {
            for (const auto& [name, desc] : packetlens::listCaptureDevices()) {
                std::cout << name << (desc.empty() ? "" : ("  — " + desc)) << "\n";
            }
        } else if (args[0] == "read" && args.size() >= 2) {
            auto res = packetlens::readPcapFile(args[1], bpf, [&](const packetlens::DecodedPacket& p) {
                if (verbose) std::cout << packetlens::formatPacketLine(p) << "\n";
            });
            printSummary(args[1], res, showStreams);
        } else if (args[0] == "live" && args.size() >= 2) {
            std::signal(SIGINT, onSigInt);
            int count = std::stoi(argStr(args, "--count", "", "10"));
            auto res = packetlens::captureLive(args[1], count, bpf, &gStop, [&](const packetlens::DecodedPacket& p) {
                if (verbose) std::cout << packetlens::formatPacketLine(p) << "\n";
            });
            printSummary(args[1], res, showStreams);
        } else {
            printUsage();
            return 1;
        }
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
