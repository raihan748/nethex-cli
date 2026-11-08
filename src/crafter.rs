pub fn craft_tcp_syn() -> Vec<u8> {
    let mut pkt = Vec::new();

    // 1. Ethernet (14 bytes): Dst, Src, Type=0x0800 (IPv4)
    pkt.extend_from_slice(&[0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]); // Dst MAC
    pkt.extend_from_slice(&[0x08, 0x00, 0x27, 0xFE, 0xDC, 0xBA]); // Src MAC
    pkt.extend_from_slice(&[0x08, 0x00]); // EtherType: IPv4

    // 2. IPv4 (20 bytes): 192.168.1.100 -> 142.250.190.46 (TCP, TTL=64)
    pkt.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28, // Ver 4, IHL 5, DSCP 0, Total Len 40
        0x12, 0x34, 0x40, 0x00, // ID 0x1234, Flags: DF, Frag 0
        0x40, 0x06, 0x00, 0x00, // TTL 64, Proto 6 (TCP), Csum (mock 0)
        192, 168, 1, 100,       // Src IP
        142, 250, 190, 46,      // Dst IP
    ]);

    // 3. TCP (20 bytes): Port 54321 -> 443 [SYN]
    pkt.extend_from_slice(&[
        0xD4, 0x31, 0x01, 0xBB, // Src Port 54321, Dst Port 443
        0x10, 0x20, 0x30, 0x40, // Seq Number
        0x00, 0x00, 0x00, 0x00, // Ack Number 0
        0x50, 0x02, 0xFA, 0xF0, // Header Len 20 bytes (0x50), Flags: SYN (0x02), Window 64240
        0xAB, 0xCD, 0x00, 0x00, // Checksum, Urgent Ptr
    ]);

    pkt
}

pub fn craft_arp_request() -> Vec<u8> {
    let mut pkt = Vec::new();

    // Ethernet (14 bytes): Broadcast MAC FF:FF:FF:FF:FF:FF
    pkt.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    pkt.extend_from_slice(&[0x08, 0x00, 0x27, 0x11, 0x22, 0x33]);
    pkt.extend_from_slice(&[0x08, 0x06]); // EtherType: ARP

    // ARP Payload (28 bytes): Who has 192.168.1.1? Tell 192.168.1.50
    pkt.extend_from_slice(&[
        0x00, 0x01, 0x08, 0x00, // Ethernet (1), IPv4 (0x0800)
        0x06, 0x04, 0x00, 0x01, // HLen 6, PLen 4, Opcode: Request (1)
        0x08, 0x00, 0x27, 0x11, 0x22, 0x33, // Sender MAC
        192, 168, 1, 50,                    // Sender IP
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Target MAC (zeroed)
        192, 168, 1, 1,                     // Target IP
    ]);

    pkt
}

pub fn craft_dns_query() -> Vec<u8> {
    let mut pkt = Vec::new();

    // Ethernet
    pkt.extend_from_slice(&[0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]);
    pkt.extend_from_slice(&[0x08, 0x00, 0x27, 0xFE, 0xDC, 0xBA]);
    pkt.extend_from_slice(&[0x08, 0x00]);

    // IPv4 (UDP, Proto 17)
    pkt.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x39, // Total len 57
        0xA1, 0xB2, 0x00, 0x00,
        0x40, 0x11, 0x00, 0x00,
        192, 168, 1, 10,
        8, 8, 8, 8,
    ]);

    // UDP (8 bytes): Port 61234 -> 53
    let udp_len = 8 + 29; // 37
    pkt.extend_from_slice(&[
        0xEF, 0x32, 0x00, 0x35, // Src 61234, Dst 53
        0x00, udp_len as u8,
        0x00, 0x00,
    ]);

    // DNS Header (12 bytes): Query for "telkom.sch.id"
    pkt.extend_from_slice(&[
        0x13, 0x37, // TxID
        0x01, 0x00, // Standard query, RD=1
        0x00, 0x01, // 1 question
        0x00, 0x00, // 0 answers
        0x00, 0x00, // 0 authority
        0x00, 0x00, // 0 additional
    ]);

    // Question: "telkom.sch.id"
    pkt.extend_from_slice(&[
        6, b't', b'e', b'l', b'k', b'o', b'm',
        3, b's', b'c', b'h',
        2, b'i', b'd',
        0, // null terminator
        0x00, 0x01, // Type A
        0x00, 0x01, // Class IN
    ]);

    pkt
}

pub fn craft_icmp_ping() -> Vec<u8> {
    let mut pkt = Vec::new();

    // Ethernet
    pkt.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    pkt.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]);
    pkt.extend_from_slice(&[0x08, 0x00]);

    // IPv4 (ICMP, Proto 1)
    pkt.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x3C,
        0x4A, 0x2B, 0x00, 0x00,
        0x80, 0x01, 0x00, 0x00,
        10, 0, 0, 5,
        10, 0, 0, 1,
    ]);

    // ICMP Echo Request (Type 8, Code 0)
    pkt.extend_from_slice(&[
        0x08, 0x00, 0x4D, 0x5E, // Type 8, Code 0, Csum
        0x00, 0x01, 0x00, 0x2A, // ID 1, Seq 42
    ]);

    // Payload (32 bytes ping data)
    pkt.extend_from_slice(b"abcdefghijklmnopqrstuvwabcdefghi");

    pkt
}
