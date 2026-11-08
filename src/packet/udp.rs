use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
    pub checksum: u16,
    pub header_len: usize,
}

pub fn parse_udp(data: &[u8]) -> anyhow::Result<(UdpHeader, &[u8])> {
    if data.len() < 8 {
        anyhow::bail!("Data too short for UDP header: {} bytes (min 8)", data.len());
    }

    let src_port = u16::from_be_bytes([data[0], data[1]]);
    let dst_port = u16::from_be_bytes([data[2], data[3]]);
    let length = u16::from_be_bytes([data[4], data[5]]);
    let checksum = u16::from_be_bytes([data[6], data[7]]);

    Ok((
        UdpHeader {
            src_port,
            dst_port,
            length,
            checksum,
            header_len: 8,
        },
        &data[8..],
    ))
}
