use std::time::Instant;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use log::error;
use socks5::{AcceptResult, Address, UdpSocketBuf};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};

use crate::metrics::{PROXY_ACTIVE_CONNECTIONS, PROXY_CONNECTION_DURATION, PROXY_CONNECTIONS};
use crate::tunnel::{Tunnel, client::connect_tcp_tunnel, upstream::SetupForward};

trait IoErrorContext<T> {
    fn context(self, msg: &str) -> std::io::Result<T>;
}

impl<T> IoErrorContext<T> for std::io::Result<T> {
    fn context(self, msg: &str) -> std::io::Result<T> {
        self.map_err(|error| std::io::Error::new(error.kind(), format!("{msg}: {error}")))
    }
}

use crate::routing::{Action, Host, Routing, Target};
#[cfg(test)]
mod tests;
mod udp;

pub mod current;

enum Connected<S, R> {
    Direct(TcpStream),
    Remote(SocketAddr, Tunnel<S, R>),
}
async fn connect_tcp<O: SetupForward>(
    opener: O,
    routing: &Routing,
    target: &Target,
) -> std::io::Result<Connected<O::S, O::R>> {
    match routing.action(target) {
        Action::Direct => Ok(Connected::Direct(connect_direct(target).await?)),
        Action::Tunnel => {
            let (bind, tun) = connect_tcp_tunnel(opener, &target.authority).await?;
            Ok(Connected::Remote(bind, tun))
        }
    }
}
async fn connect_direct(target: &Target) -> io::Result<tokio::net::TcpStream> {
    tokio::time::timeout(crate::tunnel::upstream::RELAY_SETUP_TIMEOUT, async {
        match &target.host {
            Host::Ip(ip) => {
                if matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "IPv6 link-local destination requires an unsupported scope ID",
                    ));
                }
                tokio::net::TcpStream::connect(SocketAddr::new(*ip, target.port)).await
            }
            Host::Name(name) if name == "localhost" => {
                tokio::net::TcpStream::connect(
                    &[
                        SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), target.port),
                        SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), target.port),
                    ][..],
                )
                .await
            }
            Host::Name(_) => tokio::net::TcpStream::connect(target.authority.as_str()).await,
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct setup timed out"))?
}
async fn finish_http<T: AsyncRead + AsyncWrite + Unpin>(
    incoming: httpproxy::Incoming,
    mut tun: T,
    host: &str,
) -> std::io::Result<()> {
    let (mut stream, req) = incoming.response_200().await.context(host)?;
    if let Some(req) = req {
        tun.write_all(&req).await.context(host)?;
    }
    copy_bidirectional(&mut stream, &mut tun)
        .await
        .context(host)?;
    Ok(())
}
async fn finish_socks<T: AsyncRead + AsyncWrite + Unpin>(
    incoming: socks5::TcpIncoming,
    bind: SocketAddr,
    mut tun: T,
    host: &str,
) -> std::io::Result<()> {
    let mut stream = incoming.reply_ok(bind).await.context(host)?;
    copy_bidirectional(&mut stream, &mut tun)
        .await
        .context(host)?;
    Ok(())
}

pub async fn accept_http_tunnels<O, D>(
    listener: &TcpListener,
    opener: &O,
    routing: Arc<Routing>,
    id: D,
) -> std::io::Result<()>
where
    O: crate::tunnel::upstream::SetupForward,
    D: std::fmt::Display + Copy + Send + 'static,
{
    loop {
        let (stream, _) = listener.accept().await?;

        let opener = opener.clone();
        let routing = routing.clone();

        tokio::spawn(async move {
            let started = Instant::now();
            let active = metrics::gauge!(PROXY_ACTIVE_CONNECTIONS, "protocol" => "http");
            active.increment(1.0);

            run_http_tunnel(stream, opener, routing)
                .await
                .inspect_err(|error| {
                    error!("http proxy connection(on underlying {id}) error: {error}");
                })
                .ok();

            active.decrement(1.0);
            metrics::counter!(PROXY_CONNECTIONS, "protocol" => "http").increment(1);
            metrics::histogram!(PROXY_CONNECTION_DURATION, "protocol" => "http")
                .record(started.elapsed().as_secs_f64());
        });
    }
}

async fn run_http_tunnel<O>(
    stream: TcpStream,
    opener: O,
    routing: Arc<Routing>,
) -> std::io::Result<()>
where
    O: crate::tunnel::upstream::SetupForward,
{
    let incoming = httpproxy::accept(stream).await?;
    let host = incoming.host().to_string();

    let result = match Target::parse(&host) {
        Ok(target) => connect_tcp(opener, &routing, &target).await,
        Err(error) => Err(error),
    };
    match result {
        Ok(Connected::Direct(tun)) => finish_http(incoming, tun, &host).await?,
        Ok(Connected::Remote(_, tun)) => finish_http(incoming, tun, &host).await?,
        Err(error) => {
            incoming.response_404().await.context(&host)?;
            return Err(error).context(&host);
        }
    }

    Ok(())
}

pub async fn accept_socks5_tunnels<O, D>(
    listener: &TcpListener,
    opener: &O,
    routing: Arc<Routing>,
    id: D,
) -> std::io::Result<()>
where
    O: crate::tunnel::upstream::SetupForward,
    D: std::fmt::Display + Copy + Send + 'static,
{
    loop {
        let (stream, _) = listener.accept().await?;

        let opener = opener.clone();
        let routing = routing.clone();

        tokio::spawn(async move {
            let started = Instant::now();
            let active = metrics::gauge!(PROXY_ACTIVE_CONNECTIONS, "protocol" => "socks5");
            active.increment(1.0);

            run_socks5_tunnel(stream, opener, routing)
                .await
                .inspect_err(|error| {
                    error!("socks5 proxy connection(on underlying {id}) error: {error}");
                })
                .ok();

            active.decrement(1.0);
            metrics::counter!(PROXY_CONNECTIONS, "protocol" => "socks5").increment(1);
            metrics::histogram!(PROXY_CONNECTION_DURATION, "protocol" => "socks5")
                .record(started.elapsed().as_secs_f64());
        });
    }
}

async fn run_socks5_tunnel<O>(
    stream: TcpStream,
    opener: O,
    routing: Arc<Routing>,
) -> std::io::Result<()>
where
    O: crate::tunnel::upstream::SetupForward,
{
    match socks5::accept(stream).await? {
        AcceptResult::Connect(incoming) => {
            let target = match incoming.destination() {
                Address::Host(host) => host.clone(),
                Address::Ip(addr) => addr.to_string(),
            };

            let result = match Target::parse(&target) {
                Ok(target) => connect_tcp(opener, &routing, &target).await,
                Err(error) => Err(error),
            };
            match result {
                Ok(Connected::Direct(tun)) => {
                    finish_socks(incoming, tun.local_addr()?, tun, &target).await?
                }
                Ok(Connected::Remote(bind, tun)) => {
                    finish_socks(incoming, bind, tun, &target).await?
                }
                Err(error) => {
                    incoming.reply_err().await.context(&target)?;
                    return Err(error).context(&target);
                }
            }
        }
        AcceptResult::UdpAssociate(incoming) => {
            let mut buf = UdpSocketBuf::new();
            let (socket, holder, dst) = incoming.recv_wait(&mut buf).await?;

            udp::run(socket, holder, dst, buf.as_ref(), opener, routing).await?;
        }
    }

    Ok(())
}
