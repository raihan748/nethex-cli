use colored::*;
use crate::dissect::LayerSection;

pub fn render_hexdump(raw: &[u8], layers: &[LayerSection]) -> String {
    let mut out = String::new();
    out.push_str(&format!("{}\n", "Offset    00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F   ASCII Text".bright_black().bold()));
    out.push_str(&format!("{}\n", "--------------------------------------------------------------------------".bright_black()));

    for (chunk_idx, chunk) in raw.chunks(16).enumerate() {
        let base_offset = chunk_idx * 16;
        let mut line_hex = String::new();
        let mut line_ascii = String::new();

        for i in 0..16 {
            if i == 8 {
                line_hex.push(' ');
            }

            if i < chunk.len() {
                let byte_val = chunk[i];
                let byte_offset = base_offset + i;
                let color_idx = get_layer_color(byte_offset, layers);

                let byte_str = format!("{:02X}", byte_val);
                let colored_byte = match color_idx {
                    0 => byte_str.cyan(),         // Layer 2
                    1 => byte_str.yellow(),       // Layer 3
                    2 => byte_str.magenta(),      // Layer 4
                    3 => byte_str.blue(),         // Layer 7 (DNS)
                    _ => byte_str.white(),        // Payload
                };
                line_hex.push_str(&format!("{} ", colored_byte));

                let ch = if (32..=126).contains(&byte_val) {
                    byte_val as char
                } else {
                    '.'
                };
                line_ascii.push(ch);
            } else {
                line_hex.push_str("   ");
            }
        }

        out.push_str(&format!(
            "{:08X}  {:<50}  |{}|\n",
            base_offset,
            line_hex,
            line_ascii.bright_black()
        ));
    }

    out
}

fn get_layer_color(offset: usize, layers: &[LayerSection]) -> usize {
    for (idx, layer) in layers.iter().enumerate() {
        if offset >= layer.start_offset && offset < layer.end_offset {
            return idx;
        }
    }
    999 // Payload / unknown
}
