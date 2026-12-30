// SPDX-License-Identifier: MIT

mod akismet;
mod captcha;
mod config;
mod mail;
mod web;

use std::path::PathBuf;

use anyhow::{
    Context,
    Result,
};
use tokio::{
    net::TcpListener,
    signal::unix::{
        SignalKind,
        signal,
    },
};
use tracing::info;

#[tokio::main]
async fn main() -> Result<()> {
    // journald adds the timestamps
    tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .init();

    let path = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .context("usage: contact-service <config.toml>")?;
    let config = config::Config::load(&path)?;

    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("cannot listen on {}", config.listen))?;
    info!("listening on {}", config.listen);

    let mut sigterm = signal(SignalKind::terminate())?;
    axum::serve(listener, web::router(config)?)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = sigterm.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        })
        .await?;

    Ok(())
}
