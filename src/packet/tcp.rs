use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq_number: u32,
    pub ack_number: u32,
    pub data_offset: u8,
    pub flags_syn: bool,
    pub flags_ack: bool,
    pub flags_fin: bool,
    pub flags_rst: bool,
    pub flags_psh: bool,
    pub flags_urg: bool,
    pub flags_summary: String,
    pub window_size: u16,
    pub checksum: u16,
    pub urgent_ptr: u16,
    pub header_len: usize,
}

pub fn parse_tcp(data: &[u8]) -> anyhow::Result<(TcpHeader, &[u8])> {
    if data.len() < 20 {
        anyhow::bail!("Data too short for TCP header: {} bytes (min 20)", data.len());
    }

    let src_port = u16::from_be_bytes([data[0], data[1]]);
    let dst_port = u16::from_be_bytes([data[2], data[3]]);
    let seq_number = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let ack_number = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);

    let data_offset = (data[12] >> 4) & 0x0F;
    let header_len = (data_offset as usize) * 4;

    if header_len < 20 || data.len() < header_len {
        anyhow::bail!("Invalid TCP header length: {} bytes", header_len);
    }

    let flags = data[13];
    let flags_urg = (flags & 0x20) != 0;
    let flags_ack = (flags & 0x10) != 0;
    let flags_psh = (flags & 0x08) != 0;
    let flags_rst = (flags & 0x04) != 0;
    let flags_syn = (flags & 0x02) != 0;
    let flags_fin = (flags & 0x01) != 0;

    let mut flag_parts = Vec::new();
    if flags_syn { flag_parts.push("SYN"); }
    if flags_ack { flag_parts.push("ACK"); }
    if flags_fin { flag_parts.push("FIN"); }
    if flags_rst { flag_parts.push("RST"); }
    if flags_psh { flag_parts.push("PSH"); }
    if flags_urg { flag_parts.push("URG"); }
    let flags_summary = if flag_parts.is_empty() {
        "NONE".to_string()
    } else {
        flag_parts.join("|")
    };

    let window_size = u16::from_be_bytes([data[14], data[15]]);
    let checksum = u16::from_be_bytes([data[16], data[17]]);
    let urgent_ptr = u16::from_be_bytes([data[18], data[19]]);

    Ok((
        TcpHeader {
            src_port,
            dst_port,
            seq_number,
            ack_number,
            data_offset,
            flags_syn,
            flags_ack,
            flags_fin,
            flags_rst,
            flags_psh,
            flags_urg,
            flags_summary,
            window_size,
            checksum,
            urgent_ptr,
            header_len,
        },
        &data[header_len..],
    ))
}
