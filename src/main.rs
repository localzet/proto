mod config;
mod crypto;
mod transport;
mod protocol;
mod streams;
mod congestion;
mod obfuscation;

use log::info;
use clap::{Parser, Subcommand};
use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    mode: Mode,
    #[arg(short, long)]
    config: Option<String>,
}

#[derive(Subcommand)]
enum Mode {
    Client {
        #[arg(long)]
        server_addr: SocketAddr,
    },
    Server {
        #[arg(long)]
        bind_addr: SocketAddr,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();
    let args = Args::parse();
    let config = if let Some(path) = args.config {
        let content = std::fs::read_to_string(path)?;
        toml::from_str(&content)?
    } else {
        config::Config::default()
    };

    match args.mode {
        Mode::Client { server_addr } => run_client(config, server_addr).await,
        Mode::Server { bind_addr } => run_server(config, bind_addr).await,
    }
}

async fn run_client(config: config::Config, server_addr: SocketAddr) -> anyhow::Result<()> {
    info!("[CLIENT] connecting to {}", server_addr);
    let mut transport = transport::Transport::new_client(server_addr).await?;
    transport.start().await?;
    let mut protocol = protocol::Protocol::new(config, false);

    // start handshake
    let init_packet = protocol.start_handshake();
    info!("[CLIENT] sent UDP packet type {}", init_packet[0]);
    transport.send_to_peer(&init_packet).await?;

    loop {
        tokio::select! {
            Some((data, _)) = transport.recv() => {
                info!("[CLIENT] received UDP packet type {}", data[0]);
                if let Some(response) = protocol.handle_packet(&data) {
                    info!("[CLIENT] sent UDP packet type {}", response[0]);
                    transport.send_to_peer(&response).await?;
                }
                if protocol.is_established() {
                    info!("[CLIENT] handshake complete");
                    // start forwarding
                    forward_stdin_stdout(transport, protocol, "[CLIENT]").await?;
                    break;
                }
            }
        }
    }
    Ok(())
}

async fn run_server(config: config::Config, bind_addr: SocketAddr) -> anyhow::Result<()> {
    info!("[SERVER] listening on {}", bind_addr);
    let mut transport = transport::Transport::new_server(bind_addr).await?;
    transport.start().await?;
    let mut protocols: HashMap<SocketAddr, protocol::Protocol> = HashMap::new();

    loop {
        if let Some((data, addr)) = transport.recv().await {
            info!("[SERVER] received UDP packet from {} type {}", addr, data[0]);
            let proto = protocols.entry(addr).or_insert_with(|| protocol::Protocol::new(config.clone(), true));
            if let Some(response) = proto.handle_packet(&data) {
                info!("[SERVER] sent UDP packet type {}", response[0]);
                transport.send(&response, addr).await?;
            }
            // Handle received data
            let received = proto.take_received_data();
            for chunk in received {
                info!("[SERVER] received application data");
                std::io::stdout().write_all(&chunk)?;
                std::io::stdout().flush()?;
            }
        }
    }
}

async fn forward_stdin_stdout(mut transport: transport::Transport, mut protocol: protocol::Protocol, prefix: &str) -> anyhow::Result<()> {
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut buf = [0u8; 1024];

    loop {
        tokio::select! {
            n = stdin.read(&mut buf) => {
                let n = n?;
                if n == 0 {
                    break;
                }
                if let Some(packet) = protocol.create_data_packet(&buf[..n]) {
                    info!("{} sent UDP packet type {}", prefix, packet[0]);
                    transport.send_to_peer(&packet).await?;
                }
            }
            Some((data, _)) = transport.recv() => {
                info!("{} received UDP packet type {}", prefix, data[0]);
                if let Some(response) = protocol.handle_packet(&data) {
                    info!("{} sent UDP packet type {}", prefix, response[0]);
                    transport.send_to_peer(&response).await?;
                }
                for data_chunk in protocol.take_received_data() {
                    info!("{} received application data", prefix);
                    stdout.write_all(&data_chunk).await?;
                    stdout.flush().await?;
                }
            }
        }
    }
    Ok(())
}
