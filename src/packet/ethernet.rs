use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EthernetFrame {
    pub dst_mac: String,
    pub src_mac: String,
    pub ethertype: u16,
    pub ethertype_name: String,
    pub header_len: usize,
}

pub fn format_mac(bytes: &[u8]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

pub fn parse_ethernet(data: &[u8]) -> anyhow::Result<(EthernetFrame, &[u8])> {
    if data.len() < 14 {
        anyhow::bail!("Data too short for Ethernet frame: {} bytes (min 14)", data.len());
    }

    let dst_mac = format_mac(&data[0..6]);
    let src_mac = format_mac(&data[6..12]);
    let ethertype = u16::from_be_bytes([data[12], data[13]]);

    let ethertype_name = match ethertype {
        0x0800 => "IPv4 (0x0800)",
        0x0806 => "ARP (0x0806)",
        0x86DD => "IPv6 (0x86DD)",
        0x8100 => "802.1Q VLAN (0x8100)",
        _ => "Unknown EtherType",
    }.to_string();

    Ok((
        EthernetFrame {
            dst_mac,
            src_mac,
            ethertype,
            ethertype_name,
            header_len: 14,
        },
        &data[14..],
    ))
}
