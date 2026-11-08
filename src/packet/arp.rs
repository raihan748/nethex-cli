use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use super::ethernet::format_mac;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpPacket {
    pub htype: u16,
    pub ptype: u16,
    pub hlen: u8,
    pub plen: u8,
    pub operation: u16,
    pub operation_name: String,
    pub sender_mac: String,
    pub sender_ip: Ipv4Addr,
    pub target_mac: String,
    pub target_ip: Ipv4Addr,
    pub header_len: usize,
}

pub fn parse_arp(data: &[u8]) -> anyhow::Result<(ArpPacket, &[u8])> {
    if data.len() < 28 {
        anyhow::bail!("Data too short for ARP packet: {} bytes (min 28)", data.len());
    }

    let htype = u16::from_be_bytes([data[0], data[1]]);
    let ptype = u16::from_be_bytes([data[2], data[3]]);
    let hlen = data[4];
    let plen = data[5];
    let operation = u16::from_be_bytes([data[6], data[7]]);

    let op_name = match operation {
        1 => "ARP Request (1)",
        2 => "ARP Reply (2)",
        3 => "RARP Request (3)",
        4 => "RARP Reply (4)",
        _ => "Unknown Opcode",
    }.to_string();

    let sender_mac = format_mac(&data[8..14]);
    let sender_ip = Ipv4Addr::new(data[14], data[15], data[16], data[17]);
    let target_mac = format_mac(&data[18..24]);
    let target_ip = Ipv4Addr::new(data[24], data[25], data[26], data[27]);

    Ok((
        ArpPacket {
            htype,
            ptype,
            hlen,
            plen,
            operation,
            operation_name: op_name,
            sender_mac,
            sender_ip,
            target_mac,
            target_ip,
            header_len: 28,
        },
        &data[28..],
    ))
}
