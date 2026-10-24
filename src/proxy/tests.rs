use super::*;
use crate::tunnel::upstream::{BoundTunnel, ForwardRequest};
use std::{
    io,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, DuplexStream, ReadHalf, WriteHalf},
    net::UdpSocket,
    time::timeout,
};

#[derive(Clone, Default)]
struct Failing {
    requests: Arc<Mutex<Vec<String>>>,
    pending: bool,
    alive: Arc<AtomicUsize>,
}
struct Alive(Arc<AtomicUsize>);
impl Drop for Alive {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
#[async_trait::async_trait]
impl SetupForward for Failing {
    type S = WriteHalf<DuplexStream>;
    type R = ReadHalf<DuplexStream>;
    async fn setup(
        &mut self,
        request: &ForwardRequest,
        _: tokio::time::Instant,
    ) -> io::Result<BoundTunnel<Self::S, Self::R>> {
        self.requests.lock().unwrap().push(match request {
            ForwardRequest::Tcp(target) => target.clone(),
            ForwardRequest::Udp => "UDP".into(),
        });
        self.alive.fetch_add(1, Ordering::SeqCst);
        let _alive = Alive(self.alive.clone());
        if self.pending {
            std::future::pending::<()>().await;
        }
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "test peer offline",
        ))
    }
}
struct Proxy {
    address: SocketAddr,
    task: tokio::task::JoinHandle<io::Result<()>>,
}
impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn proxy<O: SetupForward>(http: bool, opener: O, routing: Routing) -> Proxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        if http {
            run_http_tunnel(stream, opener, Arc::new(routing)).await
        } else {
            run_socks5_tunnel(stream, opener, Arc::new(routing)).await
        }
    });
    Proxy { address, task }
}
async fn echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
    });
    (addr, task)
}
async fn exchange(mut stream: TcpStream) {
    stream.write_all(b"client namespace").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut bytes = Vec::new();
    timeout(Duration::from_secs(2), stream.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bytes, b"client namespace");
}
#[tokio::test]
async fn http_connect_localhost_and_mapped_ip_work_offline_with_half_close() {
    for host in ["LOCALHOST.", "[::ffff:127.0.0.1]"] {
        let (origin, task) = echo().await;
        let opener = Failing::default();
        let server = proxy(true, opener.clone(), Routing::default()).await;
        let stream = httpproxy::connect(server.address, &format!("{host}:{}", origin.port()))
            .await
            .unwrap();
        exchange(stream).await;
        task.await.unwrap();
        assert!(opener.requests.lock().unwrap().is_empty());
    }
}
#[tokio::test]
async fn ordinary_http_preserves_buffered_request_and_body() {
    let (origin, task) = echo().await;
    let opener = Failing::default();
    let server = proxy(true, opener.clone(), Routing::default()).await;
    let mut stream = TcpStream::connect(server.address).await.unwrap();
    let request = format!(
        "POST http://{origin}/body HTTP/1.1\r\nHost: {origin}\r\nContent-Length: 4\r\n\r\nbody"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut result = Vec::new();
    timeout(Duration::from_secs(2), stream.read_to_end(&mut result))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result, request.as_bytes());
    task.await.unwrap();
    assert!(opener.requests.lock().unwrap().is_empty());
}
#[tokio::test]
async fn socks_connect_is_direct_offline_and_returns_a_bind_address() {
    let (origin, task) = echo().await;
    let opener = Failing::default();
    let server = proxy(false, opener.clone(), Routing::default()).await;
    let stream = socks5::connect(server.address, Address::Ip(origin))
        .await
        .unwrap();
    exchange(stream).await;
    task.await.unwrap();
    assert!(opener.requests.lock().unwrap().is_empty());
}
#[tokio::test]
async fn direct_failure_never_falls_back_to_a_tunnel() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    drop(listener);
    for http in [true, false] {
        let opener = Failing::default();
        let server = proxy(http, opener.clone(), Routing::default()).await;
        if http {
            assert!(
                httpproxy::connect(server.address, &origin.to_string())
                    .await
                    .is_err()
            );
        } else {
            assert!(
                socks5::connect(server.address, Address::Ip(origin))
                    .await
                    .is_err()
            );
        }
        assert!(opener.requests.lock().unwrap().is_empty());
    }
}
#[tokio::test]
async fn tunnel_rules_and_public_names_preserve_original_authority() {
    for target in ["No-Such-Host.invalid.:443", "[::ffff:127.0.0.1]:443"] {
        let routing: Routing =
            toml::from_str("[[rules]]\ncidr='127.0.0.0/8'\naction='tunnel'").unwrap();
        for http in [true, false] {
            let opener = Failing::default();
            let server = proxy(http, opener.clone(), routing.clone()).await;
            if http {
                assert!(httpproxy::connect(server.address, target).await.is_err());
            } else {
                assert!(
                    socks5::connect(server.address, Address::Host(target.into()))
                        .await
                        .is_err()
                );
            }
            assert_eq!(*opener.requests.lock().unwrap(), [target]);
        }
    }
}
async fn association<O: SetupForward>(
    opener: O,
) -> (Proxy, socks5::UdpSocket, socks5::UdpSocketHolder) {
    let server = proxy(false, opener, Routing::default()).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (udp, holder) = socks5::udp_associate(server.address, socket).await.unwrap();
    (server, udp, holder)
}
async fn send(socket: &socks5::UdpSocket, target: SocketAddr, bytes: &[u8]) {
    let mut buf = UdpSocketBuf::new();
    buf.as_mut()[..bytes.len()].copy_from_slice(bytes);
    buf.set_len(bytes.len());
    socket.send(&mut buf, target).await.unwrap();
}
async fn receive(socket: &socks5::UdpSocket) -> (SocketAddr, Vec<u8>) {
    let mut buf = UdpSocketBuf::new();
    let addr = timeout(Duration::from_secs(2), socket.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    (addr, buf.as_ref().to_vec())
}
#[tokio::test]
async fn udp_first_packet_and_later_local_packets_work_while_remote_setup_blocks() {
    let opener = Failing {
        pending: true,
        ..Default::default()
    };
    let (server, udp, holder) = association(opener.clone()).await;
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let mut bytes = [0; 1501];
    for payload in [b"first".as_slice(), b"later".as_slice()] {
        send(&udp, addr, payload).await;
        let (len, peer) = timeout(Duration::from_secs(2), origin.recv_from(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        origin.send_to(&bytes[..len], peer).await.unwrap();
        assert_eq!(receive(&udp).await, (addr, payload.to_vec()));
        if payload == b"first" {
            send(&udp, "203.0.113.1:53".parse().unwrap(), b"remote").await;
            timeout(Duration::from_secs(2), async {
                while opener.alive.load(Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
    }
    assert_eq!(*opener.requests.lock().unwrap(), ["UDP"]);
    drop(holder);
    timeout(Duration::from_secs(2), async {
        while opener.alive.load(Ordering::SeqCst) != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(
        timeout(Duration::from_secs(2), async {
            while !server.task.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok()
    );
}
#[tokio::test]
async fn udp_remote_failure_keeps_local_and_holder_closes_during_cooldown() {
    let opener = Failing::default();
    let (mut server, udp, holder) = association(opener.clone()).await;
    send(&udp, "203.0.113.1:53".parse().unwrap(), b"remote").await;
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for _ in 0..3 {
        let addr = origin.local_addr().unwrap();
        send(&udp, addr, b"local").await;
        let mut bytes = [0; 100];
        let (len, peer) = timeout(Duration::from_secs(2), origin.recv_from(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        origin.send_to(&bytes[..len], peer).await.unwrap();
        assert_eq!(receive(&udp).await, (addr, b"local".to_vec()));
        send(&udp, "203.0.113.2:53".parse().unwrap(), b"more remote").await;
    }
    assert_eq!(*opener.requests.lock().unwrap(), ["UDP"]);
    drop(holder);
    let error = timeout(Duration::from_secs(2), &mut server.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
}
#[tokio::test]
async fn udp_unsolicited_sources_and_oversize_replies_are_dropped() {
    let opener = Failing::default();
    let (_server, udp, _holder) = association(opener.clone()).await;
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    send(&udp, addr, b"request").await;
    let mut bytes = [0; 100];
    let (_, peer) = timeout(Duration::from_secs(2), origin.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    stranger.send_to(b"spoof", peer).await.unwrap();
    origin.send_to(&vec![1; 1479], peer).await.unwrap();
    origin.send_to(&vec![2; 1478], peer).await.unwrap();
    assert_eq!(receive(&udp).await, (addr, vec![2; 1478]));
    origin.send_to(b"short", peer).await.unwrap();
    assert_eq!(receive(&udp).await, (addr, b"short".to_vec()));
    assert!(opener.requests.lock().unwrap().is_empty());
}
#[tokio::test]
async fn udp_owner_cancellation_aborts_pending_setup() {
    let opener = Failing {
        pending: true,
        ..Default::default()
    };
    let (server, udp, _holder) = association(opener.clone()).await;
    send(&udp, "203.0.113.1:53".parse().unwrap(), b"remote").await;
    timeout(Duration::from_secs(2), async {
        while opener.alive.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(server);
    timeout(Duration::from_secs(2), async {
        while opener.alive.load(Ordering::SeqCst) != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn udp_ipv6_direct_reply_keeps_address_and_payload() {
    let Ok(origin) = UdpSocket::bind("[::1]:0").await else {
        return;
    };
    let (_server, udp, _holder) = association(Failing::default()).await;
    let addr = origin.local_addr().unwrap();
    send(&udp, addr, &vec![3; 1478]).await;
    let mut bytes = [0; 1500];
    let (len, peer) = timeout(Duration::from_secs(2), origin.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    origin.send_to(&bytes[..len], peer).await.unwrap();
    assert_eq!(receive(&udp).await, (addr, vec![3; 1478]));
}

#[derive(Clone)]
struct DuplexOpener(tokio::sync::mpsc::UnboundedSender<DuplexStream>);
#[async_trait::async_trait]
impl crate::tunnel::OpenTunnel for DuplexOpener {
    type S = WriteHalf<DuplexStream>;
    type R = ReadHalf<DuplexStream>;
    async fn open_tunnel(&mut self) -> io::Result<crate::tunnel::Tunnel<Self::S, Self::R>> {
        let (client, server) = tokio::io::duplex(64);
        self.0.send(server).map_err(io::Error::other)?;
        let (read, write) = tokio::io::split(client);
        Ok(crate::tunnel::Tunnel::new(write, read))
    }
}
async fn udp_remote(
    block_writes: bool,
) -> (
    Proxy,
    socks5::UdpSocket,
    socks5::UdpSocketHolder,
    tokio::task::JoinHandle<()>,
    Arc<AtomicUsize>,
) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<DuplexStream>();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let remote = tokio::spawn(async move {
        let mut stream = rx.recv().await.unwrap();
        count.fetch_add(1, Ordering::SeqCst);
        assert_eq!(stream.read_u8().await.unwrap(), crate::tunnel::TYPE_UDP_FWD);
        stream.write_u8(11).await.unwrap();
        stream.write_all(b"127.0.0.1:1").await.unwrap();
        count.fetch_add(1, Ordering::SeqCst);
        if block_writes {
            std::future::pending::<()>().await;
        }
        let mut bytes = [0; 1500];
        while let Ok((len, addr)) =
            crate::tunnel::AsyncReadDatagramExt::recv_datagram(&mut stream, &mut bytes).await
        {
            let mut reply = b"remote:".to_vec();
            reply.extend_from_slice(&bytes[..len]);
            crate::tunnel::AsyncWriteDatagramExt::send_datagram(&mut stream, &reply, addr)
                .await
                .unwrap();
        }
    });
    let opener = crate::tunnel::upstream::ConnectionForward::new(DuplexOpener(tx));
    let server = proxy(false, opener, Routing::default()).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (udp, holder) = socks5::udp_associate(server.address, socket).await.unwrap();
    (server, udp, holder, remote, calls)
}

#[derive(Clone)]
struct SplitDuplexOpener(tokio::sync::mpsc::UnboundedSender<(DuplexStream, DuplexStream)>);
#[async_trait::async_trait]
impl crate::tunnel::OpenTunnel for SplitDuplexOpener {
    type S = DuplexStream;
    type R = DuplexStream;
    async fn open_tunnel(&mut self) -> io::Result<crate::tunnel::Tunnel<Self::S, Self::R>> {
        let (send, incoming) = tokio::io::duplex(64);
        let (outgoing, recv) = tokio::io::duplex(64);
        self.0
            .send((incoming, outgoing))
            .map_err(io::Error::other)?;
        Ok(crate::tunnel::Tunnel::new(send, recv))
    }
}

async fn local_udp_echo(udp: &socks5::UdpSocket, origin: &UdpSocket) -> SocketAddr {
    let addr = origin.local_addr().unwrap();
    send(udp, addr, b"local").await;
    let mut bytes = [0; 50];
    let (len, peer) = timeout(Duration::from_secs(2), origin.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    origin.send_to(&bytes[..len], peer).await.unwrap();
    assert_eq!(receive(udp).await, (addr, b"local".to_vec()));
    peer
}

#[derive(Clone, Copy)]
enum UdpFailure {
    Setup,
    Read,
    Write,
}

async fn udp_recovers_after(failure: UdpFailure) {
    use crate::tunnel::{AsyncReadDatagramExt, AsyncWriteDatagramExt};
    let (tx, mut attempts) = tokio::sync::mpsc::unbounded_channel();
    let opener = crate::tunnel::upstream::ConnectionForward::new(SplitDuplexOpener(tx));
    let (mut server, udp, holder) = association(opener).await;
    let remote_addr = "203.0.113.1:53".parse().unwrap();
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local_peer = local_udp_echo(&udp, &origin).await;
    send(&udp, remote_addr, b"first").await;
    let (mut incoming, mut outgoing) = timeout(Duration::from_secs(2), attempts.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        incoming.read_u8().await.unwrap(),
        crate::tunnel::TYPE_UDP_FWD
    );
    let mut bytes = [0; 1500];
    if !matches!(failure, UdpFailure::Setup) {
        outgoing.write_all(b"\x0b127.0.0.1:1").await.unwrap();
        let (len, addr) = incoming.recv_datagram(&mut bytes).await.unwrap();
        assert_eq!((&bytes[..len], addr), (b"first".as_slice(), remote_addr));
        outgoing
            .send_datagram(b"before failure", addr)
            .await
            .unwrap();
        assert_eq!(receive(&udp).await, (addr, b"before failure".to_vec()));
    }
    for _ in 0..8 {
        send(&udp, remote_addr, &[1; 1000]).await;
    }
    assert_eq!(local_udp_echo(&udp, &origin).await, local_peer);
    assert!(
        attempts.try_recv().is_err(),
        "opening or active worker was duplicated"
    );
    match failure {
        UdpFailure::Setup | UdpFailure::Read => {
            drop(outgoing);
            timeout(
                Duration::from_secs(2),
                incoming.read_to_end(&mut Vec::new()),
            )
            .await
            .unwrap()
            .unwrap();
        }
        UdpFailure::Write => {
            drop(incoming);
            assert!(
                timeout(
                    Duration::from_secs(2),
                    outgoing.send_datagram(&[0; 65535], remote_addr)
                )
                .await
                .unwrap()
                .is_err()
            );
        }
    }
    assert_eq!(local_udp_echo(&udp, &origin).await, local_peer);
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(500)).await;
    tokio::time::resume();
    for _ in 0..8 {
        send(&udp, remote_addr, b"during cooldown").await;
    }
    assert_eq!(local_udp_echo(&udp, &origin).await, local_peer);
    assert!(attempts.try_recv().is_err(), "cooldown retried per packet");
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::resume();
    assert_eq!(local_udp_echo(&udp, &origin).await, local_peer);
    assert!(
        attempts.try_recv().is_err(),
        "remote retried without a new packet"
    );
    send(&udp, remote_addr, b"after cooldown").await;
    let retry = timeout(Duration::from_secs(2), attempts.recv()).await;
    assert!(
        retry.is_ok(),
        "new remote packet did not reopen the tunnel after cooldown"
    );
    let (mut incoming, mut outgoing) = retry.unwrap().unwrap();
    assert_eq!(
        incoming.read_u8().await.unwrap(),
        crate::tunnel::TYPE_UDP_FWD
    );
    outgoing.write_all(b"\x0b127.0.0.1:1").await.unwrap();
    let (len, addr) = incoming.recv_datagram(&mut bytes).await.unwrap();
    assert_eq!(
        (&bytes[..len], addr),
        (b"after cooldown".as_slice(), remote_addr)
    );
    outgoing.send_datagram(b"recovered", addr).await.unwrap();
    assert_eq!(receive(&udp).await, (addr, b"recovered".to_vec()));
    assert_eq!(local_udp_echo(&udp, &origin).await, local_peer);
    assert!(
        attempts.try_recv().is_err(),
        "recovery started overlapping workers"
    );
    assert!(
        timeout(
            Duration::from_millis(100),
            incoming.recv_datagram(&mut bytes)
        )
        .await
        .is_err(),
        "old queued packets were replayed"
    );
    drop(holder);
    let error = timeout(Duration::from_secs(2), &mut server.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), 0);
    assert!(attempts.try_recv().is_err());
}

#[tokio::test]
async fn udp_recovers_after_transient_setup_failure() {
    udp_recovers_after(UdpFailure::Setup).await;
}

#[tokio::test]
async fn udp_recovers_after_active_read_failure() {
    udp_recovers_after(UdpFailure::Read).await;
}

#[tokio::test]
async fn udp_recovers_after_active_write_failure() {
    udp_recovers_after(UdpFailure::Write).await;
}

#[tokio::test]
async fn udp_mixes_successful_tunnel_and_direct_destinations_in_one_association() {
    let (_server, udp, _holder, remote, calls) = udp_remote(false).await;
    let remote_addr: SocketAddr = "203.0.113.1:53".parse().unwrap();
    for _ in 0..2 {
        send(&udp, remote_addr, b"public").await;
        assert_eq!(
            receive(&udp).await,
            (remote_addr, b"remote:public".to_vec())
        );
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = origin.local_addr().unwrap();
        send(&udp, addr, b"local").await;
        let mut bytes = [0; 50];
        let (len, peer) = timeout(Duration::from_secs(2), origin.recv_from(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        origin.send_to(&bytes[..len], peer).await.unwrap();
        assert_eq!(receive(&udp).await, (addr, b"local".to_vec()));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    remote.abort();
}
#[tokio::test]
async fn udp_local_traffic_and_holder_close_survive_blocked_remote_writes() {
    let (server, udp, holder, remote, calls) = udp_remote(true).await;
    send(&udp, "203.0.113.1:53".parse().unwrap(), &vec![1; 1000]).await;
    timeout(Duration::from_secs(2), async {
        while calls.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    for _ in 0..40 {
        send(&udp, "203.0.113.1:53".parse().unwrap(), &vec![1; 1000]).await;
    }
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    send(&udp, addr, b"still local").await;
    let mut bytes = [0; 50];
    let (len, peer) = timeout(Duration::from_secs(2), origin.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    origin.send_to(&bytes[..len], peer).await.unwrap();
    assert_eq!(receive(&udp).await, (addr, b"still local".to_vec()));
    drop(holder);
    timeout(Duration::from_secs(2), async {
        while !server.task.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    remote.abort();
}
#[tokio::test]
async fn udp_reply_authorization_expires_without_refresh_by_replies() {
    let (_server, udp, _holder) = association(Failing::default()).await;
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    send(&udp, addr, b"request").await;
    let mut bytes = [0; 50];
    let (_, peer) = timeout(Duration::from_secs(2), origin.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(30)).await;
    origin.send_to(b"allowed", peer).await.unwrap();
    assert_eq!(receive(&udp).await, (addr, b"allowed".to_vec()));
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    origin.send_to(b"expired", peer).await.unwrap();
    let mut buf = UdpSocketBuf::new();
    assert!(
        timeout(Duration::from_millis(100), udp.recv(&mut buf))
            .await
            .is_err()
    );
}
