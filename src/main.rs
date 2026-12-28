// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

use clap::Parser;
use lindrop::cli::{self, Commands};
use lindrop::logging::DualLogMakeWriter;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    let cli = cli::Cli::parse();
    let is_daemon = matches!(cli.command, Commands::Daemon { .. });
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .without_time()
        .with_ansi(!is_daemon)
        .with_writer(DualLogMakeWriter::new(is_daemon))
        .init();

    match cli::dispatch(cli).await {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("错误: {err}");
            std::process::exit(1);
        }
    }
}
