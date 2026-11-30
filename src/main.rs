mod config;
mod motd;
mod protocol;
mod proxy;

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, Subcommand};
use config::Config;
use std::{fs::OpenOptions, io::Write, net::SocketAddr, path::PathBuf, sync::Arc};
use tracing::info;

#[derive(Debug, Parser)]
#[command(name = "ecraftxproxy", version, about)]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,

    /// Path to the TOML configuration file.
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,

    /// Validate the configuration and exit.
    #[arg(long)]
    check_config: bool,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Copy the example configuration to ./config.toml.
    Init {
        /// Replace ./config.toml if it already exists.
        #[arg(long)]
        force: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args_os().len() == 1 {
        let mut command = Args::command();
        command.print_help()?;
        println!();
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    if let Some(Command::Init { force }) = args.command {
        initialize_config(force)?;
        return Ok(());
    }

    let config = Config::load(&args.config)
        .with_context(|| format!("failed to load {}", args.config.display()))?;
    if args.check_config {
        println!("Configuration is valid.");
        return Ok(());
    }

    let listener = tokio::net::TcpListener::bind(&config.listen_addr)
        .await
        .with_context(|| format!("failed to bind {}", config.listen_addr))?;
    let bound_addr = listener
        .local_addr()
        .context("failed to read bound address")?;
    let app = proxy::router(Arc::new(config), bound_addr);
    info!(%bound_addr, "Eaglercraft proxy listening");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("HTTP server failed")
}

fn initialize_config(force: bool) -> Result<()> {
    let path = PathBuf::from("config.toml");
    if force {
        std::fs::write(&path, include_str!("../config.example.toml"))
            .with_context(|| format!("failed to write {}", path.display()))?;
    } else {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| {
                format!(
                    "{} already exists; use `ecraftxproxy init --force` to replace it",
                    path.display()
                )
            })?;
        file.write_all(include_str!("../config.example.toml").as_bytes())
            .with_context(|| format!("failed to write {}", path.display()))?;
    }
    println!("Created {}", path.display());
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
