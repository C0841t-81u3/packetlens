// packetlens — CLI packet sniffer/visualizer built on libpcap
// GUI frontend (Qt) is wired up in CMakeLists.txt behind -DBUILD_GUI=ON but
// not yet implemented — this binary is the working CLI core.

#include <arpa/inet.h>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <net/ethernet.h>
#include <pcap/pcap.h>
#include <string>
#include <vector>

namespace {

struct Stats {
    long total = 0;
    long tcp = 0, udp = 0, icmp = 0, other = 0;
    long bytes = 0;
};

const char* protoName(uint8_t proto) {
    switch (proto) {
        case IPPROTO_TCP: return "TCP";
        case IPPROTO_UDP: return "UDP";
        case IPPROTO_ICMP: return "ICMP";
        default: return "OTHER";
    }
}

void handlePacket(Stats& stats, const struct pcap_pkthdr* header, const u_char* bytes, bool verbose) {
    stats.total++;
    stats.bytes += header->len;

    if (header->caplen < sizeof(ether_header)) { stats.other++; return; }
    auto* eth = reinterpret_cast<const ether_header*>(bytes);
    if (ntohs(eth->ether_type) != ETHERTYPE_IP) { stats.other++; return; }

    if (header->caplen < sizeof(ether_header) + sizeof(struct ip)) { stats.other++; return; }
    auto* ip = reinterpret_cast<const struct ip*>(bytes + sizeof(ether_header));
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->ip_src, src, sizeof(src));
    inet_ntop(AF_INET, &ip->ip_dst, dst, sizeof(dst));

    switch (ip->ip_p) {
        case IPPROTO_TCP: stats.tcp++; break;
        case IPPROTO_UDP: stats.udp++; break;
        case IPPROTO_ICMP: stats.icmp++; break;
        default: stats.other++; break;
    }

    if (verbose) {
        time_t secs = header->ts.tv_sec;
        struct tm* tmv = localtime(&secs);
        char timebuf[16];
        strftime(timebuf, sizeof(timebuf), "%H:%M:%S", tmv);
        std::cout << timebuf << "." << std::setw(6) << std::setfill('0') << header->ts.tv_usec
                   << std::setfill(' ') << "  " << std::left << std::setw(5) << protoName(ip->ip_p)
                   << " " << std::setw(16) << src << " -> " << std::setw(16) << dst
                   << " len=" << header->len << "\n";
    }
}

void readPcapFile(const std::string& path, bool verbose) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_offline(path.c_str(), errbuf);
    if (!handle) throw std::runtime_error(std::string("pcap_open_offline: ") + errbuf);

    Stats stats;
    struct pcap_pkthdr* header;
    const u_char* data;
    int rc;
    while ((rc = pcap_next_ex(handle, &header, &data)) >= 0) {
        if (rc == 0) continue;  // timeout (not applicable for offline, but handled)
        handlePacket(stats, header, data, verbose);
    }
    pcap_close(handle);

    std::cout << "\n--- summary: " << path << " ---\n";
    std::cout << "Total packets : " << stats.total << "\n";
    std::cout << "Total bytes   : " << stats.bytes << "\n";
    std::cout << "TCP / UDP / ICMP / Other : " << stats.tcp << " / " << stats.udp << " / "
               << stats.icmp << " / " << stats.other << "\n";
}

void listDevices() {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t* alldevs;
    if (pcap_findalldevs(&alldevs, errbuf) == -1)
        throw std::runtime_error(std::string("pcap_findalldevs: ") + errbuf);
    for (pcap_if_t* d = alldevs; d; d = d->next) {
        std::cout << d->name << (d->description ? (std::string("  — ") + d->description) : "") << "\n";
    }
    pcap_freealldevs(alldevs);
}

void liveCapture(const std::string& iface, int count, bool verbose) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_live(iface.c_str(), 65535, 1, 1000, errbuf);
    if (!handle)
        throw std::runtime_error(std::string("pcap_open_live: ") + errbuf +
                                  " (live capture usually needs root / CAP_NET_RAW)");
    Stats stats;
    struct pcap_pkthdr* header;
    const u_char* data;
    int got = 0;
    while (count <= 0 || got < count) {
        int rc = pcap_next_ex(handle, &header, &data);
        if (rc == 1) { handlePacket(stats, header, data, verbose); got++; }
        else if (rc == -1) break;
    }
    pcap_close(handle);
    std::cout << "\n--- summary: " << iface << " ---\n";
    std::cout << "Total packets : " << stats.total << "  (TCP " << stats.tcp << " / UDP "
               << stats.udp << " / ICMP " << stats.icmp << " / Other " << stats.other << ")\n";
}

void printUsage() {
    std::cout << "packetlens — pcap-based packet sniffer/visualizer\n\n"
                  "Usage:\n"
                  "  packetlens devices\n"
                  "  packetlens read <file.pcap> [--verbose]\n"
                  "  packetlens live <iface> [--count N] [--verbose]   (needs capture privileges)\n";
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    if (args.empty()) {
        printUsage();
        return 1;
    }
    bool verbose = false;
    for (auto& a : args) if (a == "--verbose") verbose = true;

    try {
        if (args[0] == "devices") {
            listDevices();
        } else if (args[0] == "read" && args.size() >= 2) {
            readPcapFile(args[1], verbose);
        } else if (args[0] == "live" && args.size() >= 2) {
            int count = 10;
            for (size_t i = 2; i + 1 < args.size(); ++i)
                if (args[i] == "--count") count = std::stoi(args[i + 1]);
            liveCapture(args[1], count, verbose);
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
