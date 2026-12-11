use std::net::SocketAddr;

use anyhow::Result;
use clap::Parser;
use nya_relay::{spawn_server, ServerOptions};
use nya_relay_proto::DEFAULT_RELAY_PORT;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "nya-relay",
    version,
    about = "Stateless P2P hole-punching coordinator and blind QUIC relay for NyaRemoteControl"
)]
struct Args {
    /// Primary UDP + TCP listen address.
    #[arg(
        long,
        env = "NYA_RELAY_LISTEN",
        default_value_t = SocketAddr::from(([0, 0, 0, 0], DEFAULT_RELAY_PORT))
    )]
    listen: SocketAddr,

    /// Secondary UDP probe port for single-node Symmetric NAT fast detection.
    /// Defaults to `listen_port + 1`; set `0` to disable.
    #[arg(long, env = "NYA_RELAY_PROBE_PORT")]
    probe_port: Option<u16>,

    /// Pre-shared relay authorization token(s) (comma-separated or repeated `--token`).
    #[arg(long = "token", env = "NYA_RELAY_TOKENS", value_delimiter = ',', required = true)]
    tokens: Vec<String>,

    /// Maximum bitrate per relayed session in kbit/s (`0` = unlimited, recommended for self-hosted relays).
    #[arg(long, env = "NYA_RELAY_MAX_SESSION_KBPS", default_value_t = 0)]
    max_session_kbps: u32,

    /// Log level (`error`, `warn`, `info`, `debug`).
    #[arg(long, env = "NYA_RELAY_LOG", default_value = "info")]
    log_level: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let filter = EnvFilter::try_new(&args.log_level).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let server = spawn_server(ServerOptions {
        listen: args.listen,
        probe_port: args.probe_port,
        tokens: args.tokens,
        max_session_kbps: args.max_session_kbps,
    })
    .await?;

    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down nya-relay");
    server.stop();
    Ok(())
}
