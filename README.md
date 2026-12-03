# packetlens

A packet sniffer, `.pcap` analyzer, BPF filter engine, and TCP/UDP stream
reassembler built on libpcap. Supports Ethernet (including 802.1Q VLAN), Linux
cooked capture (`SLL`), BSD loopback (`NULL`), and raw IP link layers; decodes
IPv4, IPv6, ARP, TCP (ports + flags), UDP, and ICMP. Includes both a CLI
(`packetlens`) and a Qt6 Widgets desktop frontend (`packetlens-gui`).

## Features
- `devices` — list capture interfaces
- `read` / `live` — offline `.pcap` analysis and live capture with clean `SIGINT` summary
- **BPF filter support** (`-f` / `--filter "tcp port 443"`)
- **TCP/UDP stream reassembly** (`--streams`) with ASCII payload preview
- **Qt6 Widgets GUI (`packetlens-gui`)**: live-updating packet table (`QThread`), BPF filter bar, protocol inspector tree, payload viewer, and stream reassembly dialog

## Build
Requires libpcap (`libpcap-dev`).
```bash
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

### Build with Qt6 GUI
Requires `qt6-base-dev`.
```bash
cmake -S . -B build -DBUILD_GUI=ON
cmake --build build
./build/packetlens-gui
```

## License
MIT — see [LICENSE](LICENSE).
