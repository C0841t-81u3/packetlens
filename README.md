# packetlens

A packet sniffer and `.pcap` analyzer built on libpcap, with both live
capture and offline file reading. The CLI is fully functional today —
verified with real loopback traffic captured via `tcpdump`; a Qt GUI
frontend is the next milestone.

## Features (CLI, working now)
- `devices` — list available capture interfaces
- `read` — parse an existing `.pcap` file, printing per-packet protocol
  breakdown (TCP/UDP/ICMP) and a summary
- `live` — capture live traffic on an interface (requires root / `CAP_NET_RAW`)
  with the same per-packet and summary output

## Build
Requires libpcap (`apt install libpcap-dev`, `brew install libpcap`, or
Npcap's SDK on Windows).
```bash
cmake -S . -B build
cmake --build build
sudo ./build/packetlens live eth0 --count 20 --verbose
./build/packetlens read capture.pcap --verbose
```

### GUI build (in progress)
```bash
cmake -S . -B build -DBUILD_GUI=ON
```
This locates a real Qt6 install (`find_package(Qt6 COMPONENTS Widgets)`) —
Qt isn't fetched automatically like Dear ImGui, so install `qt6-base-dev` (or
the Qt6 SDK) first. The live traffic table / protocol tree itself is not
implemented yet — see the `TODO` in `CMakeLists.txt`.

## Usage
```bash
packetlens devices
packetlens read <file.pcap> [--verbose]
packetlens live <iface> [--count N] [--verbose]
```

## Roadmap
- [ ] Qt table view with live-updating rows per packet
- [ ] TCP/UDP stream reassembly view
- [ ] BPF filter expression support (`-f "tcp port 443"`)

## License
MIT (suggested — add a LICENSE file before publishing).
# packetlens
# packetlens
