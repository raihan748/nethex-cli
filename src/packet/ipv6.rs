use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6Header {
    pub version: u8,
    pub traffic_class: u8,
    pub flow_label: u32,
    pub payload_length: u16,
    pub next_header: u8,
    pub next_header_name: String,
    pub hop_limit: u8,
    pub src_ip: Ipv6Addr,
    pub dst_ip: Ipv6Addr,
    pub header_len: usize,
}

pub fn parse_ipv6(data: &[u8]) -> anyhow::Result<(Ipv6Header, &[u8])> {
    if data.len() < 40 {
        anyhow::bail!("Data too short for IPv6 header: {} bytes (min 40)", data.len());
    }

    let v_tc_fl = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let version = ((v_tc_fl >> 28) & 0x0F) as u8;
    if version != 6 {
        anyhow::bail!("Expected IPv6 version 6, got {}", version);
    }

    let traffic_class = ((v_tc_fl >> 20) & 0xFF) as u8;
    let flow_label = v_tc_fl & 0x000F_FFFF;

    let payload_length = u16::from_be_bytes([data[4], data[5]]);
    let next_header = data[6];
    let hop_limit = data[7];

    let mut src_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&data[8..24]);
    let src_ip = Ipv6Addr::from(src_bytes);

    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(&data[24..40]);
    let dst_ip = Ipv6Addr::from(dst_bytes);

    let next_name = match next_header {
        6 => "TCP (6)",
        17 => "UDP (17)",
        58 => "ICMPv6 (58)",
        _ => "Unknown Next Header",
    }.to_string();

    Ok((
        Ipv6Header {
            version,
            traffic_class,
            flow_label,
            payload_length,
            next_header,
            next_header_name: next_name,
            hop_limit,
            src_ip,
            dst_ip,
            header_len: 40,
        },
        &data[40..],
    ))
}
