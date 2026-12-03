#include "packetlens/capture.hpp"

#include <pcap/pcap.h>
#include <stdexcept>

namespace packetlens {

namespace {

void applyBpfFilter(pcap_t* handle, const std::string& filter) {
    if (filter.empty()) return;
    struct bpf_program fp{};
    if (pcap_compile(handle, &fp, filter.c_str(), 1, PCAP_NETMASK_UNKNOWN) == -1) {
        throw std::runtime_error(std::string("invalid BPF filter '") + filter + "': " + pcap_geterr(handle));
    }
    if (pcap_setfilter(handle, &fp) == -1) {
        pcap_freecode(&fp);
        throw std::runtime_error(std::string("pcap_setfilter failed: ") + pcap_geterr(handle));
    }
    pcap_freecode(&fp);
}

}  // namespace

std::vector<std::pair<std::string, std::string>> listCaptureDevices() {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t* alldevs = nullptr;
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        throw std::runtime_error(std::string("pcap_findalldevs: ") + errbuf);
    }
    std::vector<std::pair<std::string, std::string>> out;
    for (pcap_if_t* d = alldevs; d; d = d->next) {
        out.emplace_back(d->name ? d->name : "", d->description ? d->description : "");
    }
    pcap_freealldevs(alldevs);
    return out;
}

CaptureResult readPcapFile(const std::string& path,
                           const std::string& bpfFilter,
                           const std::function<void(const DecodedPacket&)>& onPacket) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_offline(path.c_str(), errbuf);
    if (!handle) throw std::runtime_error(std::string("pcap_open_offline: ") + errbuf);

    try {
        applyBpfFilter(handle, bpfFilter);
    } catch (...) {
        pcap_close(handle);
        throw;
    }

    int linkType = pcap_datalink(handle);
    CaptureResult res;
    struct pcap_pkthdr* header = nullptr;
    const u_char* data = nullptr;
    uint64_t idx = 1;
    int rc = 0;
    while ((rc = pcap_next_ex(handle, &header, &data)) >= 0) {
        if (rc == 0) continue;
        auto pkt = decodePacket(data, header->caplen, header->len, linkType,
                                header->ts.tv_sec, header->ts.tv_usec, idx++, res.stats);
        res.reassembler.ingest(pkt);
        if (onPacket) onPacket(pkt);
        res.packets.push_back(std::move(pkt));
    }
    pcap_close(handle);
    return res;
}

CaptureResult captureLive(const std::string& iface,
                          int maxCount,
                          const std::string& bpfFilter,
                          std::atomic<bool>* stopFlag,
                          const std::function<void(const DecodedPacket&)>& onPacket) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_live(iface.c_str(), 65535, 1, 500, errbuf);
    if (!handle) {
        throw std::runtime_error(std::string("pcap_open_live: ") + errbuf +
                                 " (live capture usually needs root / CAP_NET_RAW)");
    }

    try {
        applyBpfFilter(handle, bpfFilter);
    } catch (...) {
        pcap_close(handle);
        throw;
    }

    int linkType = pcap_datalink(handle);
    CaptureResult res;
    struct pcap_pkthdr* header = nullptr;
    const u_char* data = nullptr;
    int got = 0;
    uint64_t idx = 1;
    while ((maxCount <= 0 || got < maxCount) && (!stopFlag || !stopFlag->load())) {
        int rc = pcap_next_ex(handle, &header, &data);
        if (rc == 1) {
            auto pkt = decodePacket(data, header->caplen, header->len, linkType,
                                    header->ts.tv_sec, header->ts.tv_usec, idx++, res.stats);
            res.reassembler.ingest(pkt);
            if (onPacket) onPacket(pkt);
            res.packets.push_back(std::move(pkt));
            got++;
        } else if (rc == -1 || rc == -2) {
            break;
        }
    }
    pcap_close(handle);
    return res;
}

}  // namespace packetlens
