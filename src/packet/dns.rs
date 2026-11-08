use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsHeader {
    pub transaction_id: u16,
    pub is_response: bool,
    pub opcode: u8,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub rcode: u8,
    pub question_count: u16,
    pub answer_count: u16,
    pub query_domain: Option<String>,
    pub header_len: usize,
}

pub fn parse_dns(data: &[u8]) -> anyhow::Result<(DnsHeader, &[u8])> {
    if data.len() < 12 {
        anyhow::bail!("Data too short for DNS header: {} bytes (min 12)", data.len());
    }

    let transaction_id = u16::from_be_bytes([data[0], data[1]]);
    let flags = u16::from_be_bytes([data[2], data[3]]);

    let is_response = (flags & 0x8000) != 0;
    let opcode = ((flags >> 11) & 0x0F) as u8;
    let authoritative = (flags & 0x0400) != 0;
    let truncated = (flags & 0x0200) != 0;
    let recursion_desired = (flags & 0x0100) != 0;
    let recursion_available = (flags & 0x0080) != 0;
    let rcode = (flags & 0x000F) as u8;

    let question_count = u16::from_be_bytes([data[4], data[5]]);
    let answer_count = u16::from_be_bytes([data[6], data[7]]);

    // Attempt to extract first question domain name
    let mut query_domain = None;
    let mut cursor = 12;

    if question_count > 0 && cursor < data.len() {
        let mut labels = Vec::new();
        while cursor < data.len() {
            let len = data[cursor] as usize;
            if len == 0 {
                cursor += 1; // skip null terminator
                cursor += 4; // skip QTYPE (2) + QCLASS (2)
                break;
            }
            if cursor + 1 + len > data.len() {
                break;
            }
            cursor += 1;
            if let Ok(label) = std::str::from_utf8(&data[cursor..cursor + len]) {
                labels.push(label.to_string());
            }
            cursor += len;
        }
        if !labels.is_empty() {
            query_domain = Some(labels.join("."));
        }
    }

    let header_len = std::cmp::min(cursor, data.len());

    Ok((
        DnsHeader {
            transaction_id,
            is_response,
            opcode,
            authoritative,
            truncated,
            recursion_desired,
            recursion_available,
            rcode,
            question_count,
            answer_count,
            query_domain,
            header_len,
        },
        &data[header_len..],
    ))
}
