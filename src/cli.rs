use clap::{Parser, Subcommand, ValueEnum};
use colored::*;
use std::fs;
use crate::dissect::{dissect_packet, DissectResult};
use crate::hexdump::render_hexdump;
use crate::crafter::{craft_tcp_syn, craft_arp_request, craft_dns_query, craft_icmp_ping};

#[derive(Parser, Debug)]
#[command(
    name = "nethex",
    author = "SMK Telkom Developer <dev@smktelkom-mks.sch.id>",
    version = "0.1.0",
    about = "Terminal Packet Inspector & Raw Frame Dissection Engine with Colorized Hex Visualizer"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Dissect raw hex string pasted from Wireshark, tcpdump, or logs
    Parse {
        /// Raw hexadecimal string (with or without spaces/0x)
        hex_data: String,

        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },

    /// Dissect binary or hex dump file
    File {
        /// Path to packet file
        path: String,

        /// If file contains plain text hexadecimal rather than raw binary bytes
        #[arg(long)]
        is_hex: bool,

        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },

    /// Inspect pre-crafted educational protocol packets
    Craft {
        /// Sample packet template to inspect
        #[arg(value_enum)]
        sample: PacketSample,

        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketSample {
    TcpSyn,
    Arp,
    Dns,
    Icmp,
}

pub fn handle_parse(hex_str: &str, json: bool) -> anyhow::Result<()> {
    let cleaned: String = hex_str.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();

    if cleaned.len() % 2 != 0 {
        anyhow::bail!("Hex string length must be even, got {} hex characters", cleaned.len());
    }

    let bytes = hex::decode(&cleaned)
        .map_err(|e| anyhow::anyhow!("Failed to decode hex string: {}", e))?;

    run_dissection(&bytes, json)
}

pub fn handle_file(path: &str, is_hex: bool, json: bool) -> anyhow::Result<()> {
    let content = fs::read(path)
        .map_err(|e| anyhow::anyhow!("Failed to read file '{}': {}", path, e))?;

    let bytes = if is_hex {
        let text = String::from_utf8_lossy(&content);
        let cleaned: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        hex::decode(&cleaned)
            .map_err(|e| anyhow::anyhow!("Failed to parse hex file: {}", e))?
    } else {
        content
    };

    run_dissection(&bytes, json)
}

pub fn handle_craft(sample: PacketSample, json: bool) -> anyhow::Result<()> {
    let bytes = match sample {
        PacketSample::TcpSyn => craft_tcp_syn(),
        PacketSample::Arp => craft_arp_request(),
        PacketSample::Dns => craft_dns_query(),
        PacketSample::Icmp => craft_icmp_ping(),
    };

    run_dissection(&bytes, json)
}

fn run_dissection(bytes: &[u8], json: bool) -> anyhow::Result<()> {
    let result = dissect_packet(bytes)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&result)?);
        return Ok(());
    }

    print_dissection_view(bytes, &result);
    Ok(())
}

fn print_dissection_view(bytes: &[u8], result: &DissectResult) {
    println!("\n{}", "================================================================================".cyan().bold());
    println!("  NETHEX PACKET INSPECTOR - Total: {} bytes", result.total_bytes.to_string().yellow().bold());
    println!("{}\n", "================================================================================".cyan().bold());

    // Render Hexdump
    println!("{}", "--- [ FRAME HEX DUMP & ASCII ALIGNMENT ] ---".white().bold());
    print!("{}", render_hexdump(bytes, &result.layers));
    println!();

    // Render Layer Dissections
    println!("{}", "--- [ PROTOCOL LAYER DISSECTION TREE ] ---".white().bold());
    for (idx, layer) in result.layers.iter().enumerate() {
        let prefix = if idx == result.layers.len() - 1 && result.payload_bytes == 0 {
            "└── "
        } else {
            "├── "
        };

        println!("{}{} [Bytes {}-{}] {}",
            prefix.bright_black(),
            layer.name.green().bold(),
            layer.start_offset,
            layer.end_offset - 1,
            layer.summary.italic()
        );

        for (key, val) in &layer.fields {
            println!("│   • {:<26} : {}", key.bold(), val.cyan());
        }
    }

    if result.payload_bytes > 0 {
        println!("└── {} ({} bytes)", "Application Payload".yellow().bold(), result.payload_bytes);
        println!("    • Hex Preview   : {}", result.payload_hex.bright_black());
        println!("    • ASCII Preview : {}", result.payload_ascii.white());
    }

    println!();
}
