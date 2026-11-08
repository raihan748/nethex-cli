use serde::{Deserialize, Serialize};
use crate::packet::{ethernet, arp, ipv4, ipv6, tcp, udp, icmp, dns};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerSection {
    pub name: String,
    pub start_offset: usize,
    pub end_offset: usize,
    pub summary: String,
    pub fields: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DissectResult {
    pub total_bytes: usize,
    pub layers: Vec<LayerSection>,
    pub payload_bytes: usize,
    pub payload_hex: String,
    pub payload_ascii: String,
}

pub fn dissect_packet(raw: &[u8]) -> anyhow::Result<DissectResult> {
    if raw.is_empty() {
        anyhow::bail!("Cannot dissect empty byte buffer");
    }

    let mut layers = Vec::new();
    let mut current_offset = 0;
    let mut remaining = raw;

    let mut next_proto = None;

    // 1. Try Ethernet II
    if remaining.len() >= 14 {
        let etype = u16::from_be_bytes([remaining[12], remaining[13]]);
        if etype == 0x0800 || etype == 0x0806 || etype == 0x86DD || etype == 0x8100 {
            if let Ok((eth, rest)) = ethernet::parse_ethernet(remaining) {
                layers.push(LayerSection {
                    name: "Layer 2: Ethernet II".to_string(),
                    start_offset: current_offset,
                    end_offset: current_offset + eth.header_len,
                    summary: format!("{} -> {} | EtherType: {}", eth.src_mac, eth.dst_mac, eth.ethertype_name),
                    fields: vec![
                        ("Destination MAC".to_string(), eth.dst_mac),
                        ("Source MAC".to_string(), eth.src_mac),
                        ("EtherType".to_string(), format!("0x{:04X} ({})", eth.ethertype, eth.ethertype_name)),
                    ],
                });
                current_offset += eth.header_len;
                remaining = rest;
                next_proto = Some(etype);
            }
        }
    }

    // 2. ARP or Layer 3
    if let Some(0x0806) = next_proto {
        if let Ok((arp_pkt, rest)) = arp::parse_arp(remaining) {
            layers.push(LayerSection {
                name: "Layer 2.5: ARP".to_string(),
                start_offset: current_offset,
                end_offset: current_offset + arp_pkt.header_len,
                summary: format!("{}: Who has {}? Tell {}", arp_pkt.operation_name, arp_pkt.target_ip, arp_pkt.sender_ip),
                fields: vec![
                    ("Hardware Type".to_string(), format!("{}", arp_pkt.htype)),
                    ("Protocol Type".to_string(), format!("0x{:04X}", arp_pkt.ptype)),
                    ("Operation".to_string(), arp_pkt.operation_name),
                    ("Sender MAC".to_string(), arp_pkt.sender_mac),
                    ("Sender IP".to_string(), arp_pkt.sender_ip.to_string()),
                    ("Target MAC".to_string(), arp_pkt.target_mac),
                    ("Target IP".to_string(), arp_pkt.target_ip.to_string()),
                ],
            });
            let _ = current_offset;
            remaining = rest;
        }
    } else {
        // Check for IPv4 or IPv6 (either from Ethernet EtherType or raw IP)
        let is_ipv4 = next_proto == Some(0x0800) || (remaining.len() >= 20 && (remaining[0] >> 4) == 4);
        let is_ipv6 = next_proto == Some(0x86DD) || (remaining.len() >= 40 && (remaining[0] >> 4) == 6);

        let mut l4_protocol = None;

        if is_ipv4 {
            if let Ok((ip, rest)) = ipv4::parse_ipv4(remaining) {
                layers.push(LayerSection {
                    name: "Layer 3: IPv4".to_string(),
                    start_offset: current_offset,
                    end_offset: current_offset + ip.header_len,
                    summary: format!("{} -> {} | Proto: {} | TTL: {}", ip.src_ip, ip.dst_ip, ip.protocol_name, ip.ttl),
                    fields: vec![
                        ("Version / IHL".to_string(), format!("v{} / {} bytes", ip.version, ip.header_len)),
                        ("Total Length".to_string(), format!("{} bytes", ip.total_length)),
                        ("Identification".to_string(), format!("0x{:04X}", ip.identification)),
                        ("Flags".to_string(), format!("DF={}, MF={}, FragOffset={}", ip.flags_df, ip.flags_mf, ip.fragment_offset)),
                        ("Time to Live".to_string(), format!("{}", ip.ttl)),
                        ("Protocol".to_string(), format!("{} ({})", ip.protocol, ip.protocol_name)),
                        ("Header Checksum".to_string(), format!("0x{:04X}", ip.checksum)),
                        ("Source IP".to_string(), ip.src_ip.to_string()),
                        ("Destination IP".to_string(), ip.dst_ip.to_string()),
                    ],
                });
                current_offset += ip.header_len;
                remaining = rest;
                l4_protocol = Some(ip.protocol);
            }
        } else if is_ipv6 {
            if let Ok((ip6, rest)) = ipv6::parse_ipv6(remaining) {
                layers.push(LayerSection {
                    name: "Layer 3: IPv6".to_string(),
                    start_offset: current_offset,
                    end_offset: current_offset + ip6.header_len,
                    summary: format!("{} -> {} | Next: {} | HopLimit: {}", ip6.src_ip, ip6.dst_ip, ip6.next_header_name, ip6.hop_limit),
                    fields: vec![
                        ("Traffic Class / Flow Label".to_string(), format!("TC=0x{:02X}, Flow=0x{:05X}", ip6.traffic_class, ip6.flow_label)),
                        ("Payload Length".to_string(), format!("{} bytes", ip6.payload_length)),
                        ("Next Header".to_string(), format!("{} ({})", ip6.next_header, ip6.next_header_name)),
                        ("Hop Limit".to_string(), format!("{}", ip6.hop_limit)),
                        ("Source IP".to_string(), ip6.src_ip.to_string()),
                        ("Destination IP".to_string(), ip6.dst_ip.to_string()),
                    ],
                });
                current_offset += ip6.header_len;
                remaining = rest;
                l4_protocol = Some(ip6.next_header);
            }
        }

        // Layer 4
        match l4_protocol {
            Some(6) => {
                if let Ok((tcp_hdr, rest)) = tcp::parse_tcp(remaining) {
                    layers.push(LayerSection {
                        name: "Layer 4: TCP".to_string(),
                        start_offset: current_offset,
                        end_offset: current_offset + tcp_hdr.header_len,
                        summary: format!("Port {} -> {} [Flags: {}] Seq: {} Ack: {} Win: {}",
                            tcp_hdr.src_port, tcp_hdr.dst_port, tcp_hdr.flags_summary, tcp_hdr.seq_number, tcp_hdr.ack_number, tcp_hdr.window_size),
                        fields: vec![
                            ("Source Port".to_string(), format!("{}", tcp_hdr.src_port)),
                            ("Destination Port".to_string(), format!("{}", tcp_hdr.dst_port)),
                            ("Sequence Number".to_string(), format!("{}", tcp_hdr.seq_number)),
                            ("Acknowledgment Number".to_string(), format!("{}", tcp_hdr.ack_number)),
                            ("Header Length".to_string(), format!("{} bytes", tcp_hdr.header_len)),
                            ("Flags".to_string(), tcp_hdr.flags_summary),
                            ("Window Size".to_string(), format!("{}", tcp_hdr.window_size)),
                            ("Checksum".to_string(), format!("0x{:04X}", tcp_hdr.checksum)),
                        ],
                    });
                    let _ = current_offset;
                    remaining = rest;
                }
            }
            Some(17) => {
                if let Ok((udp_hdr, rest)) = udp::parse_udp(remaining) {
                    layers.push(LayerSection {
                        name: "Layer 4: UDP".to_string(),
                        start_offset: current_offset,
                        end_offset: current_offset + udp_hdr.header_len,
                        summary: format!("Port {} -> {} | Len: {} | Csum: 0x{:04X}",
                            udp_hdr.src_port, udp_hdr.dst_port, udp_hdr.length, udp_hdr.checksum),
                        fields: vec![
                            ("Source Port".to_string(), format!("{}", udp_hdr.src_port)),
                            ("Destination Port".to_string(), format!("{}", udp_hdr.dst_port)),
                            ("Length".to_string(), format!("{} bytes", udp_hdr.length)),
                            ("Checksum".to_string(), format!("0x{:04X}", udp_hdr.checksum)),
                        ],
                    });
                    current_offset += udp_hdr.header_len;
                    remaining = rest;

                    // Check DNS payload
                    if udp_hdr.src_port == 53 || udp_hdr.dst_port == 53 {
                        if let Ok((dns_hdr, rest_dns)) = dns::parse_dns(remaining) {
                            let domain_str = dns_hdr.query_domain.clone().unwrap_or_else(|| "N/A".to_string());
                            layers.push(LayerSection {
                                name: "Layer 7: DNS".to_string(),
                                start_offset: current_offset,
                                end_offset: current_offset + dns_hdr.header_len,
                                summary: format!("TxID: 0x{:04X} | Query: {} | QR: {}", dns_hdr.transaction_id, domain_str, if dns_hdr.is_response { "Response" } else { "Query" }),
                                fields: vec![
                                    ("Transaction ID".to_string(), format!("0x{:04X}", dns_hdr.transaction_id)),
                                    ("Message Type".to_string(), if dns_hdr.is_response { "Response".to_string() } else { "Query".to_string() }),
                                    ("Questions".to_string(), format!("{}", dns_hdr.question_count)),
                                    ("Answers".to_string(), format!("{}", dns_hdr.answer_count)),
                                    ("Domain Queried".to_string(), domain_str),
                                ],
                            });
                            let _ = current_offset;
                            remaining = rest_dns;
                        }
                    }
                }
            }
            Some(1) => {
                if let Ok((icmp_hdr, rest)) = icmp::parse_icmp(remaining) {
                    layers.push(LayerSection {
                        name: "Layer 4: ICMP".to_string(),
                        start_offset: current_offset,
                        end_offset: current_offset + icmp_hdr.header_len,
                        summary: format!("Type: {} ({}) | Seq: {} | ID: 0x{:04X}", icmp_hdr.icmp_type, icmp_hdr.type_name, icmp_hdr.sequence_number, icmp_hdr.identifier),
                        fields: vec![
                            ("Type".to_string(), format!("{} ({})", icmp_hdr.icmp_type, icmp_hdr.type_name)),
                            ("Code".to_string(), format!("{}", icmp_hdr.code)),
                            ("Checksum".to_string(), format!("0x{:04X}", icmp_hdr.checksum)),
                            ("Identifier".to_string(), format!("0x{:04X}", icmp_hdr.identifier)),
                            ("Sequence Number".to_string(), format!("{}", icmp_hdr.sequence_number)),
                        ],
                    });
                    let _ = current_offset;
                    remaining = rest;
                }
            }
            _ => {}
        }
    }

    let payload_hex = hex::encode(remaining);
    let payload_ascii: String = remaining.iter().map(|&b| {
        if (32..=126).contains(&b) { b as char } else { '.' }
    }).collect();

    Ok(DissectResult {
        total_bytes: raw.len(),
        layers,
        payload_bytes: remaining.len(),
        payload_hex,
        payload_ascii,
    })
}
