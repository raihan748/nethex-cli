use nethex_cli::dissect::dissect_packet;
use nethex_cli::crafter::{craft_tcp_syn, craft_arp_request, craft_dns_query, craft_icmp_ping};
use nethex_cli::hexdump::render_hexdump;
use nethex_cli::packet::ipv6::parse_ipv6;

#[test]
fn test_tcp_syn_dissection() {
    let pkt = craft_tcp_syn();
    let res = dissect_packet(&pkt).unwrap();

    assert_eq!(res.total_bytes, pkt.len());
    assert_eq!(res.layers.len(), 3); // Ethernet, IPv4, TCP

    // Layer 2
    assert_eq!(res.layers[0].name, "Layer 2: Ethernet II");
    assert!(res.layers[0].summary.contains("0x0800"));

    // Layer 3
    assert_eq!(res.layers[1].name, "Layer 3: IPv4");
    assert!(res.layers[1].summary.contains("192.168.1.100"));
    assert!(res.layers[1].summary.contains("142.250.190.46"));

    // Layer 4
    assert_eq!(res.layers[2].name, "Layer 4: TCP");
    assert!(res.layers[2].summary.contains("54321"));
    assert!(res.layers[2].summary.contains("443"));
    assert!(res.layers[2].summary.contains("SYN"));
}

#[test]
fn test_arp_request_dissection() {
    let pkt = craft_arp_request();
    let res = dissect_packet(&pkt).unwrap();

    assert_eq!(res.layers.len(), 2); // Ethernet, ARP
    assert_eq!(res.layers[0].name, "Layer 2: Ethernet II");
    assert_eq!(res.layers[1].name, "Layer 2.5: ARP");
    assert!(res.layers[1].summary.contains("Who has 192.168.1.1?"));
    assert!(res.layers[1].summary.contains("Tell 192.168.1.50"));
}

#[test]
fn test_dns_query_dissection() {
    let pkt = craft_dns_query();
    let res = dissect_packet(&pkt).unwrap();

    assert_eq!(res.layers.len(), 4); // Ethernet, IPv4, UDP, DNS
    assert_eq!(res.layers[2].name, "Layer 4: UDP");
    assert_eq!(res.layers[3].name, "Layer 7: DNS");
    assert!(res.layers[3].summary.contains("telkom.sch.id"));
}

#[test]
fn test_icmp_echo_dissection() {
    let pkt = craft_icmp_ping();
    let res = dissect_packet(&pkt).unwrap();

    assert_eq!(res.layers.len(), 3); // Ethernet, IPv4, ICMP
    assert_eq!(res.layers[2].name, "Layer 4: ICMP");
    assert!(res.layers[2].summary.contains("Echo Request"));
    assert_eq!(res.payload_bytes, 32);
    assert_eq!(res.payload_ascii, "abcdefghijklmnopqrstuvwabcdefghi");
}

#[test]
fn test_ipv6_parsing() {
    let ipv6_pkt = vec![
        0x60, 0x00, 0x00, 0x00, // Version 6, TC 0, Flow 0
        0x00, 0x08, 0x11, 0x40, // Payload 8 bytes, Next: 17 (UDP), Hop Limit 64
        // Source: 2001:db8::1
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        // Destination: 2001:db8::2
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        // UDP Header
        0x1F, 0x90, 0x1F, 0x90, // Port 8080 -> 8080
        0x00, 0x08, 0x00, 0x00,
    ];

    let (hdr, rest) = parse_ipv6(&ipv6_pkt).unwrap();
    assert_eq!(hdr.version, 6);
    assert_eq!(hdr.next_header, 17);
    assert_eq!(hdr.next_header_name, "UDP (17)");
    assert_eq!(rest.len(), 8);

    let res = dissect_packet(&ipv6_pkt).unwrap();
    assert_eq!(res.layers.len(), 2); // IPv6, UDP
}

#[test]
fn test_hexdump_renderer() {
    let pkt = craft_tcp_syn();
    let res = dissect_packet(&pkt).unwrap();
    let dump = render_hexdump(&pkt, &res.layers);

    assert!(dump.contains("Offset    00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F"));
    assert!(dump.contains("00000000"));
}

#[test]
fn test_corrupt_data_handling() {
    assert!(dissect_packet(&[]).is_err());
    // Truncated data should not panic, handled gracefully
    let short_data = [0x45, 0x00];
    let res = dissect_packet(&short_data).unwrap();
    assert_eq!(res.layers.len(), 0); // No layers could be parsed, raw payload
    assert_eq!(res.payload_bytes, 2);
}


#[test]
fn test_tcp_psh_ack_flags() {
    let mut pkt = craft_tcp_syn();
    // modify flags byte (offset 14+20+13 = 47) to PSH|ACK (0x18)
    pkt[47] = 0x18;
    let res = dissect_packet(&pkt).unwrap();
    let tcp_layer = &res.layers[2];
    assert!(tcp_layer.summary.contains("ACK|PSH"));
}

#[test]
fn test_arp_reply_dissection() {
    let mut pkt = craft_arp_request();
    // opcode byte at offset 14+7 = 21 -> change from 1 (request) to 2 (reply)
    pkt[21] = 0x02;
    let res = dissect_packet(&pkt).unwrap();
    let arp_layer = &res.layers[1];
    assert!(arp_layer.summary.contains("ARP Reply (2)"));
}

#[test]
fn test_udp_generic_payload() {
    let mut pkt = Vec::new();
    // IPv4 header (20 bytes)
    pkt.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x24,
        0x11, 0x22, 0x00, 0x00,
        0x40, 0x11, 0x00, 0x00,
        192, 168, 1, 1,
        192, 168, 1, 2,
    ]);
    // UDP header (8 bytes): 9000 -> 9001
    pkt.extend_from_slice(&[
        0x23, 0x28, 0x23, 0x29,
        0x00, 0x10, 0x00, 0x00,
    ]);
    // 8 bytes payload
    pkt.extend_from_slice(b"NETDEVOPS");

    let res = dissect_packet(&pkt).unwrap();
    assert_eq!(res.layers.len(), 2); // IPv4, UDP
    assert_eq!(res.payload_ascii, "NETDEVOPS");
}

#[test]
fn test_dissect_result_json_serialization() {
    let pkt = craft_tcp_syn();
    let res = dissect_packet(&pkt).unwrap();
    let json_str = serde_json::to_string(&res).unwrap();
    assert!(json_str.contains("\"total_bytes\":54"));
    assert!(json_str.contains("\"name\":\"Layer 2: Ethernet II\""));
}
