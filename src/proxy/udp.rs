use crate::{
    metrics::{UDP_BYTES, UDP_PACKETS},
    routing::{Action, Routing, Target, normalize_addr},
    tunnel::{
        AsyncReadDatagramExt, AsyncWriteDatagramExt, client::connect_udp_tunnel,
        upstream::SetupForward,
    },
};
use socks5::{UdpSocket, UdpSocketBuf, UdpSocketHolder};
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::UdpSocket as DirectSocket, sync::mpsc, task::JoinHandle, time::Instant};

const QUEUE: usize = 32;
const PEERS: usize = 128;
const PEER_TTL: Duration = Duration::from_secs(60);
const REMOTE_COOLDOWN: Duration = Duration::from_secs(1);
// sproxy reserves the largest SOCKS header even for an IPv4 response.
const PAYLOAD: usize = 1500 - 22;
struct Packet {
    addr: SocketAddr,
    bytes: Box<[u8]>,
}
struct Task(JoinHandle<io::Result<()>>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}
impl Task {
    async fn stop(&mut self) {
        self.0.abort();
        if !self.0.is_finished() {
            let _ = (&mut self.0).await;
        }
    }
}
enum WorkerState {
    Idle,
    Active {
        tx: mpsc::Sender<Packet>,
        task: Task,
    },
    CoolingUntil(Instant),
    Disabled,
}

fn metric(direction: &'static str, len: usize) {
    metrics::counter!(UDP_PACKETS, "direction" => direction).increment(1);
    metrics::counter!(UDP_BYTES, "direction" => direction).increment(len as u64);
}
fn remote_worker<O: SetupForward>(
    opener: O,
    mut incoming: mpsc::Receiver<Packet>,
    replies: mpsc::Sender<Packet>,
) -> Task {
    Task(tokio::spawn(async move {
        let (mut send, recv) = connect_udp_tunnel(opener).await?.split();
        let upload = async {
            while let Some(packet) = incoming.recv().await {
                send.send_datagram(&packet.bytes, packet.addr).await?;
                metric("up", packet.bytes.len());
            }
            Ok::<_, io::Error>(())
        };
        let download = remote_replies(recv, replies);
        tokio::select! { result = upload => result, result = download => result }
    }))
}
async fn remote_replies<R: tokio::io::AsyncRead + Send + Unpin>(
    mut recv: R,
    replies: mpsc::Sender<Packet>,
) -> io::Result<()> {
    let mut bytes = [0; 65535];
    loop {
        let (len, addr) = recv.recv_datagram(&mut bytes).await?;
        if len <= PAYLOAD {
            let _ = replies.try_send(Packet {
                addr,
                bytes: bytes[..len].into(),
            });
        }
    }
}
async fn worker_finished(remote: &mut WorkerState, failure: &str) {
    match remote {
        WorkerState::Active { task, .. } => match (&mut task.0).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                log::warn!("SOCKS UDP {failure}: {error}")
            }
            Err(error) => log::warn!("SOCKS UDP {failure}: worker stopped: {error}"),
        },
        _ => std::future::pending().await,
    }
}
fn direct_worker(
    ipv4: bool,
    mut incoming: mpsc::Receiver<Packet>,
    replies: mpsc::Sender<Packet>,
) -> Task {
    Task(tokio::spawn(async move {
        let socket = DirectSocket::bind(if ipv4 { "0.0.0.0:0" } else { "[::]:0" }).await?;
        let mut peers = HashMap::new();
        let mut pending: Option<Packet> = None;
        let mut bytes = [0; 1501];
        loop {
            tokio::select! {
                packet = incoming.recv(), if pending.is_none() => {
                    let Some(packet) = packet else { return Ok(()); };
                    peers.retain(|_, sent: &mut Instant| sent.elapsed() < PEER_TTL);
                    if peers.len() < PEERS || peers.contains_key(&packet.addr) { pending = Some(packet); }
                }
                ready = socket.writable(), if pending.is_some() => {
                    ready?;
                    let packet = pending.as_ref().unwrap();
                    match socket.try_send_to(&packet.bytes, packet.addr) {
                        Ok(_) => { peers.insert(packet.addr, Instant::now()); metric("up", packet.bytes.len()); pending = None; }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => pending = None,
                    }
                }
                result = socket.recv_from(&mut bytes) => match result {
                    Ok(packet) => direct_reply(packet, &bytes, &peers, &replies),
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                },
            }
        }
    }))
}
fn dispatch<O: SetupForward>(
    addr: SocketAddr,
    bytes: &[u8],
    routing: &Routing,
    remote: &mut WorkerState,
    direct: &mut [WorkerState; 2],
    opener: &O,
    replies: &mpsc::Sender<Packet>,
) {
    let addr = normalize_addr(addr);
    let tunnel = routing.action(&Target::from_addr(addr)) == Action::Tunnel;
    if !tunnel
        && matches!(addr, SocketAddr::V6(a) if a.ip().is_unicast_link_local() && a.scope_id() == 0)
    {
        return;
    }
    let lane = if tunnel {
        remote
    } else {
        &mut direct[usize::from(!addr.is_ipv4())]
    };
    if matches!(lane, WorkerState::Idle)
        || matches!(lane, WorkerState::CoolingUntil(until) if Instant::now() >= *until)
    {
        let (tx, rx) = mpsc::channel(QUEUE);
        let task = if tunnel {
            remote_worker(opener.clone(), rx, replies.clone())
        } else {
            direct_worker(addr.is_ipv4(), rx, replies.clone())
        };
        *lane = WorkerState::Active { tx, task };
    }
    if let WorkerState::Active { tx, .. } = lane {
        let _ = tx.try_send(Packet {
            addr,
            bytes: bytes.into(),
        });
    }
}
fn direct_reply(
    (len, addr): (usize, SocketAddr),
    bytes: &[u8],
    peers: &HashMap<SocketAddr, Instant>,
    replies: &mpsc::Sender<Packet>,
) {
    let addr = normalize_addr(addr);
    if len <= PAYLOAD
        && peers
            .get(&addr)
            .is_some_and(|sent| sent.elapsed() < PEER_TTL)
    {
        let _ = replies.try_send(Packet {
            addr,
            bytes: bytes[..len].into(),
        });
    }
}
pub(super) async fn run<O: SetupForward>(
    socket: UdpSocket,
    mut holder: UdpSocketHolder,
    first: SocketAddr,
    bytes: &[u8],
    mut opener: O,
    routing: Arc<Routing>,
) -> io::Result<()> {
    let socket = Arc::new(socket);
    let (replies, mut packets) = mpsc::channel::<Packet>(QUEUE);
    let sender = socket.clone();
    let mut reply_task = Task(tokio::spawn(async move {
        while let Some(packet) = packets.recv().await {
            let mut buf = UdpSocketBuf::new();
            buf.as_mut()[..packet.bytes.len()].copy_from_slice(&packet.bytes);
            buf.set_len(packet.bytes.len());
            sender.send(&mut buf, packet.addr).await?;
            metric("down", packet.bytes.len());
        }
        Ok(())
    }));
    let mut remote = WorkerState::Idle;
    let mut direct = [WorkerState::Idle, WorkerState::Idle];
    dispatch(
        first,
        bytes,
        &routing,
        &mut remote,
        &mut direct,
        &opener,
        &replies,
    );
    let mut incoming = UdpSocketBuf::new();

    let result = async {
        let opener = &mut opener;
        loop {
            let [direct4, direct6] = &mut direct;
            tokio::select! {
                result = holder.wait() => return result,
                result = &mut reply_task.0 => return result.map_err(io::Error::other)?,
                addr = socket.recv(&mut incoming) => dispatch(addr?, incoming.as_ref(), &routing, &mut remote, &mut direct, opener, &replies),
                _ = worker_finished(&mut remote, "tunnel forwarding cooling for 1s") => remote = WorkerState::CoolingUntil(Instant::now() + REMOTE_COOLDOWN),
                _ = worker_finished(direct4, "IPv4 direct forwarding disabled for this association") => direct[0] = WorkerState::Disabled,
                _ = worker_finished(direct6, "IPv6 direct forwarding disabled for this association") => direct[1] = WorkerState::Disabled,
            }
        }
    }.await;
    if let WorkerState::Active { task, .. } = &mut remote {
        task.stop().await;
    }
    for lane in &mut direct {
        if let WorkerState::Active { task, .. } = lane {
            task.stop().await;
        }
    }
    reply_task.stop().await;
    result
}
