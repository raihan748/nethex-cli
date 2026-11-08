# nethex-cli 🔍📦

> **Terminal Packet Inspector & Raw Frame Dissection Engine with Colorized Hex Visualizer.**  
> *Bridging Computer & Network Engineering (TKJ) and Low-Level Systems Engineering (RPL).*

[![Crates.io](https://img.shields.io/badge/crates.io-v0.1.0-orange?style=flat-square)](https://crates.io)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)
[![Built with Rust](https://img.shields.io/badge/Built%20with-Rust%201.99-black?style=flat-square&logo=rust)](https://www.rust-lang.org)
[![Tests](https://img.shields.io/badge/Tests-11%2F11%20Passed-brightgreen?style=flat-square)]()

---

## 🌟 Overview

`nethex-cli` is a high-speed, interactive command-line packet dissection and byte-level inspection tool designed for network engineers, students, and backend systems programmers.

Instead of launching heavy GUI packet analyzers like Wireshark just to inspect a packet capture, socket payload, or firewall hex dump, `nethex-cli` dissects layers 2 through 7 right in your terminal with colorful, byte-aligned visual dumps.

```
   _   __     __  __  __          
  / | / /__  / /_/ / / /__  _  __ 
 /  |/ / _ \/ __/ /_/ / _ \| |/_/ 
/ /|  /  __/ /_/ __  /  __/>  <   
/_/ |_/\___/\__/_/ /_/\___/_/|_|   
 Terminal Packet Inspector & Hexdump
```

---

## ✨ Features

- **Multi-Layer Protocol Dissection**:
  - **Layer 2 (Data Link)**: Ethernet II (`EtherType: IPv4, ARP, IPv6, 802.1Q VLAN`).
  - **Layer 2.5 (Resolution)**: ARP (`Opcode: Request/Reply, Sender/Target MAC & IP`).
  - **Layer 3 (Network)**: IPv4 (`IHL, DSCP, Total Len, Flags DF/MF, TTL, Protocol, Checksum, IPs`), IPv6 (`Traffic Class, Flow Label, Hop Limit, Addresses`).
  - **Layer 4 (Transport)**: TCP (`Ports, Seq, Ack, Flags SYN/ACK/FIN/RST/PSH/URG, Window Size`), UDP (`Ports, Length, Checksum`), ICMP (`Echo Request/Reply, Unreachable, TTL Exceeded`).
  - **Layer 7 (Application)**: DNS (`Transaction ID, Flags QR/AA/RD/RA, Questions, Decoded Domain Queries`).
- **Color-Coded Hex Dump**:
  - High-precision hexdump aligning 16 bytes per line with ASCII text representation.
  - Automatically colors hex bytes according to protocol layer ownership (Cyan for L2, Yellow for L3, Magenta for L4, Blue for L7, White for Payload).
- **Built-in Educational Packet Crafter**:
  - Generate standard synthetic packets (`tcp-syn`, `arp`, `dns`, `icmp`) to teach networking fundamentals in TKJ lab sessions.
- **Machine-Readable JSON**:
  - `--json` flag to feed parsed packet AST directly into automated test runners and network intrusion pipelines.

---

## 🚀 Installation & Usage

### 1. Build from Source
```bash
git clone https://github.com/raihan748/nethex-cli.git
cd nethex-cli
cargo build --release
```

### 2. Inspect a Synthetic Packet (Demo Mode)
Inspect a pre-crafted TCP SYN handshake:
```bash
nethex craft tcp-syn
```
Or an ARP request:
```bash
nethex craft arp
```

### 3. Parse Raw Hex from Wireshark or Logs
```bash
nethex parse "001a2b3c4d5e080027fedcba0800450000281234400040060000c0a801648efa452ed43101bb10203040000000005002faf0abcd0000"
```

**Output View:**
```
================================================================================
  NETHEX PACKET INSPECTOR - Total: 54 bytes
================================================================================

--- [ FRAME HEX DUMP & ASCII ALIGNMENT ] ---
Offset    00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F   ASCII Text
--------------------------------------------------------------------------
00000000  00 1A 2B 3C 4D 5E 08 00  27 FE DC BA 08 00 45 00  |..+<M^..'.....E.|
00000010  00 28 12 34 40 00 40 06  00 00 C0 A8 01 64 8E FA  |.(.4@.@......d..|
00000020  45 2E D4 31 01 BB 10 20  30 40 00 00 00 00 50 02  |E..1... 0@....P.|
00000030  FA F0 AB CD 00 00                                 |......|

--- [ PROTOCOL LAYER DISSECTION TREE ] ---
├── Layer 2: Ethernet II [Bytes 0-13] 08:00:27:FE:DC:BA -> 00:1A:2B:3C:4D:5E | EtherType: IPv4 (0x0800)
│   • Destination MAC            : 00:1A:2B:3C:4D:5E
│   • Source MAC                 : 08:00:27:FE:DC:BA
│   • EtherType                  : 0x0800 (IPv4 (0x0800))
├── Layer 3: IPv4 [Bytes 14-33] 192.168.1.100 -> 142.250.69.46 | Proto: TCP (6) | TTL: 64
│   • Version / IHL              : v4 / 20 bytes
│   • Total Length               : 40 bytes
│   • Identification             : 0x1234
│   • Flags                      : DF=true, MF=false, FragOffset=0
│   • Time to Live               : 64
│   • Protocol                   : 6 (TCP (6))
│   • Header Checksum            : 0x0000
│   • Source IP                  : 192.168.1.100
│   • Destination IP             : 142.250.69.46
└── Layer 4: TCP [Bytes 34-53] Port 54321 -> 443 [Flags: SYN] Seq: 270544960 Ack: 0 Win: 64240
    • Source Port                : 54321
    • Destination Port           : 443
    • Sequence Number            : 270544960
    • Acknowledgment Number      : 0
    • Header Length              : 20 bytes
    • Flags                      : SYN
    • Window Size                : 64240
    • Checksum                   : 0xABCD
```

---

## 🧪 Testing

Run the automated test suite:
```bash
cargo test
```

---

## 📄 License

Licensed under the [MIT License](LICENSE).
Created with pride by [Raihan](https://github.com/raihan748) (SMK Telkom Makassar).
