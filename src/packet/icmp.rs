use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IcmpHeader {
    pub icmp_type: u8,
    pub type_name: String,
    pub code: u8,
    pub checksum: u16,
    pub identifier: u16,
    pub sequence_number: u16,
    pub header_len: usize,
}

pub fn parse_icmp(data: &[u8]) -> anyhow::Result<(IcmpHeader, &[u8])> {
    if data.len() < 8 {
        anyhow::bail!("Data too short for ICMP header: {} bytes (min 8)", data.len());
    }

    let icmp_type = data[0];
    let code = data[1];
    let checksum = u16::from_be_bytes([data[2], data[3]]);
    let identifier = u16::from_be_bytes([data[4], data[5]]);
    let sequence_number = u16::from_be_bytes([data[6], data[7]]);

    let type_name = match icmp_type {
        0 => "Echo Reply (Ping)",
        3 => "Destination Unreachable",
        8 => "Echo Request (Ping)",
        11 => "Time Exceeded (TTL expired)",
        _ => "Other ICMP Message",
    }.to_string();

    Ok((
        IcmpHeader {
            icmp_type,
            type_name,
            code,
            checksum,
            identifier,
            sequence_number,
            header_len: 8,
        },
        &data[8..],
    ))
}
