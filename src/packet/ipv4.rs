use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv4Header {
    pub version: u8,
    pub ihl: u8,
    pub dscp: u8,
    pub ecn: u8,
    pub total_length: u16,
    pub identification: u16,
    pub flags_df: bool,
    pub flags_mf: bool,
    pub fragment_offset: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub protocol_name: String,
    pub checksum: u16,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub header_len: usize,
}

pub fn parse_ipv4(data: &[u8]) -> anyhow::Result<(Ipv4Header, &[u8])> {
    if data.len() < 20 {
        anyhow::bail!("Data too short for IPv4 header: {} bytes (min 20)", data.len());
    }

    let version = (data[0] >> 4) & 0x0F;
    let ihl = data[0] & 0x0F;
    let header_len = (ihl as usize) * 4;

    if version != 4 {
        anyhow::bail!("Expected IPv4 version 4, got {}", version);
    }
    if header_len < 20 || data.len() < header_len {
        anyhow::bail!("Invalid IPv4 header length: {} bytes (packet len: {})", header_len, data.len());
    }

    let tos = data[1];
    let dscp = tos >> 2;
    let ecn = tos & 0x03;

    let total_length = u16::from_be_bytes([data[2], data[3]]);
    let identification = u16::from_be_bytes([data[4], data[5]]);

    let flags_and_frag = u16::from_be_bytes([data[6], data[7]]);
    let flags_df = (flags_and_frag & 0x4000) != 0;
    let flags_mf = (flags_and_frag & 0x2000) != 0;
    let fragment_offset = flags_and_frag & 0x1FFF;

    let ttl = data[8];
    let protocol = data[9];
    let checksum = u16::from_be_bytes([data[10], data[11]]);

    let src_ip = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
    let dst_ip = Ipv4Addr::new(data[16], data[17], data[18], data[19]);

    let protocol_name = match protocol {
        1 => "ICMP (1)",
        6 => "TCP (6)",
        17 => "UDP (17)",
        47 => "GRE (47)",
        50 => "ESP (50)",
        89 => "OSPF (89)",
        _ => "Unknown Protocol",
    }.to_string();

    Ok((
        Ipv4Header {
            version,
            ihl,
            dscp,
            ecn,
            total_length,
            identification,
            flags_df,
            flags_mf,
            fragment_offset,
            ttl,
            protocol,
            protocol_name,
            checksum,
            src_ip,
            dst_ip,
            header_len,
        },
        &data[header_len..],
    ))
}
