use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

pub struct Transport {
    socket: Arc<UdpSocket>,
    peer_addr: Option<SocketAddr>,
    rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
    tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
}

impl Transport {
    pub async fn new_client(server_addr: SocketAddr) -> anyhow::Result<Self> {
        let socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
        let (tx, rx) = mpsc::channel(100);
        Ok(Self { socket, peer_addr: Some(server_addr), rx, tx })
    }

    pub async fn new_server(bind_addr: SocketAddr) -> anyhow::Result<Self> {
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        let (tx, rx) = mpsc::channel(100);
        Ok(Self { socket, peer_addr: None, rx, tx })
    }

    pub async fn start(&self) -> anyhow::Result<()> {
        let socket = self.socket.clone();
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                match socket.recv_from(&mut buf).await {
                    Ok((len, addr)) => {
                        let data = buf[..len].to_vec();
                        if tx.send((data, addr)).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(())
    }

    pub async fn send(&self, data: &[u8], addr: SocketAddr) -> anyhow::Result<()> {
        self.socket.send_to(data, addr).await?;
        Ok(())
    }

    pub async fn send_to_peer(&self, data: &[u8]) -> anyhow::Result<()> {
        if let Some(addr) = self.peer_addr {
            self.send(data, addr).await
        } else {
            Err(anyhow::anyhow!("No peer addr"))
        }
    }

    pub async fn recv(&mut self) -> Option<(Vec<u8>, SocketAddr)> {
        self.rx.recv().await
    }
}