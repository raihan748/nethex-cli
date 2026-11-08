use clap::Parser;
use nethex_cli::cli::{Cli, Commands, handle_parse, handle_file, handle_craft};

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Parse { hex_data, json } => {
            handle_parse(&hex_data, json)?;
        }
        Commands::File { path, is_hex, json } => {
            handle_file(&path, is_hex, json)?;
        }
        Commands::Craft { sample, json } => {
            handle_craft(sample, json)?;
        }
    }

    Ok(())
}
