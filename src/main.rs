use clap::{Parser, Subcommand};
use ixtr::cli;

#[derive(Parser)]
#[command(name = "ixtr", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the DNS and API servers
    Serve,
    /// Manage service registrations
    #[command(subcommand)]
    Service(ServiceCommands),
}

#[derive(Subcommand)]
enum ServiceCommands {
    /// Register this service with the Ixtr API server
    Register {
        /// Register once and exit instead of running as a daemon
        #[arg(long)]
        once: bool,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve => cli::serve::run(),
        Commands::Service(ServiceCommands::Register { once }) => cli::service::register::run(once),
    }
}
