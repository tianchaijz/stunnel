use clap::Parser;
use log::{error, info};
use stunnel::{
    config::{self, ClientConfig, ReverseProxyConfig, TunnelType},
    metrics::{TRANSPORT_CONNECTIONS, TransportConnection},
    print_version, proxy, quic,
    telemetry::Telemetry,
    tunnel::client::{ReverseTunnel, run_reverse_tunnels},
    version,
};
use tokio::net::TcpListener;

async fn quinn_client(
    config: ClientConfig,
    http_listener: TcpListener,
    socks5_listener: TcpListener,
) -> std::io::Result<()> {
    let reverse_tunnels = build_reverse_tunnels(&config.reverse_proxy);
    let client_config = quic::Config {
        addr: "0.0.0.0:0".parse().unwrap(),
        cert: config.servers[0].server_cert.clone(),
        priv_key: config.servers[0].private_key.clone(),
        transport: config.servers[0].quic.clone(),
    };

    let (publisher, current) = proxy::current::CurrentForward::channel();

    let reconnect = reconnect_quinn(&config, &client_config, &reverse_tunnels, publisher);
    let routing = std::sync::Arc::new(config.routing.clone());
    futures::try_join!(
        proxy::accept_http_tunnels(&http_listener, &current, routing.clone(), "reverse-quic"),
        proxy::accept_socks5_tunnels(&socks5_listener, &current, routing, "reverse-quic"),
        reconnect,
    )
    .map(|_| ())
}

async fn s2n_client(
    config: ClientConfig,
    http_listener: TcpListener,
    socks5_listener: TcpListener,
) -> std::io::Result<()> {
    let reverse_tunnels = build_reverse_tunnels(&config.reverse_proxy);
    let client_config = quic::Config {
        addr: "0.0.0.0:0".parse().unwrap(),
        cert: config.servers[0].server_cert.clone(),
        priv_key: config.servers[0].private_key.clone(),
        transport: config.servers[0].quic.clone(),
    };

    let endpoint = quic::s2n_quic::client::new(&client_config)?;

    let (publisher, current) = proxy::current::CurrentForward::channel();

    let reconnect = reconnect_s2n(&config, &endpoint, &reverse_tunnels, publisher);
    let routing = std::sync::Arc::new(config.routing.clone());
    futures::try_join!(
        proxy::accept_http_tunnels(&http_listener, &current, routing.clone(), "reverse-s2n"),
        proxy::accept_socks5_tunnels(&socks5_listener, &current, routing, "reverse-s2n"),
        reconnect,
    )
    .map(|_| ())
}

async fn reconnect_quinn(
    config: &ClientConfig,
    client_config: &quic::Config,
    reverse_tunnels: &[ReverseTunnel],
    publisher: tokio::sync::watch::Sender<Option<quinn::Connection>>,
) -> std::io::Result<()> {
    loop {
        let endpoint = quic::quinn::client::new(client_config)?;
        let conn = endpoint
            .connect(
                config.servers[0].server_addr,
                &config.servers[0].server_name,
            )
            .map_err(std::io::Error::other)?;

        match conn.await {
            Ok(conn) => {
                let id = conn.stable_id();
                let _connection = TransportConnection::established("quic");

                publisher.send_replace(Some(conn.clone()));
                run_reverse_tunnels(conn.clone(), conn, reverse_tunnels)
                    .await
                    .inspect_err(|error| {
                        error!("quic connection {id} broken: {error}");
                    })
                    .ok();
                publisher.send_replace(None);
            }
            Err(error) => {
                metrics::counter!(
                    TRANSPORT_CONNECTIONS,
                    "transport" => "quic",
                    "outcome" => "error",
                )
                .increment(1);
                error!("quic connect error: {error}");
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

async fn reconnect_s2n(
    config: &ClientConfig,
    endpoint: &s2n_quic::Client,
    reverse_tunnels: &[ReverseTunnel],
    publisher: tokio::sync::watch::Sender<Option<s2n_quic::connection::Handle>>,
) -> std::io::Result<()> {
    loop {
        let connect = s2n_quic::client::Connect::new(config.servers[0].server_addr)
            .with_server_name(config.servers[0].server_name.clone());

        match endpoint.connect(connect).await {
            Ok(mut conn) => {
                if conn.keep_alive(true).is_ok() {
                    let id = conn.id();
                    let _connection = TransportConnection::established("s2n-quic");

                    let (opener, acceptor) = conn.split();
                    publisher.send_replace(Some(opener.clone()));
                    run_reverse_tunnels(opener, acceptor, reverse_tunnels)
                        .await
                        .inspect_err(|error| {
                            error!("quic connection {id} broken: {error}");
                        })
                        .ok();
                    publisher.send_replace(None);
                }
            }
            Err(error) => {
                metrics::counter!(
                    TRANSPORT_CONNECTIONS,
                    "transport" => "s2n-quic",
                    "outcome" => "error",
                )
                .increment(1);
                error!("quic connect error: {error}");
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

#[derive(Parser)]
#[command(disable_version_flag = true)]
struct Args {
    #[arg(long, help = "Print version and build information")]
    version: bool,

    #[arg(
        long,
        value_name = "FILE",
        required_unless_present = "version",
        help = "Path to the client config file"
    )]
    config: Option<String>,
}

fn build_reverse_tunnels(config: &[ReverseProxyConfig]) -> Vec<ReverseTunnel> {
    config
        .iter()
        .map(|config| ReverseTunnel {
            listen: config.listen,
            target: config.target,
        })
        .collect()
}

fn init_log(_config: &ClientConfig) {
    #[cfg(target_os = "macos")]
    if _config.macos_logging.enable {
        oslog::OsLogger::new(&_config.macos_logging.subsystem)
            .level_filter(log::LevelFilter::Info)
            .category_level_filter("", log::LevelFilter::Info)
            .init()
            .unwrap();
        return;
    }

    env_logger::builder()
        .format_timestamp(None)
        .filter_level(log::LevelFilter::Info)
        .parse_default_env()
        .init();
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    if args.version {
        print_version("stunnel_client");
        return;
    }

    let config_path = args.config.unwrap();
    let config = match config::load_client(config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("failed to load client config: {error}");
            return;
        }
    };

    let reverse = !config.reverse_proxy.is_empty()
        && matches!(
            config.servers[0].tunnel_type,
            TunnelType::Quinn | TunnelType::S2nQuic
        );
    let route = if reverse {
        None
    } else {
        match stunnel::tunnel::upstream::ForwardRoute::new(&config.servers, config.route_strategy) {
            Ok(route) => Some(std::sync::Arc::new(route)),
            Err(error) => {
                eprintln!("failed to configure servers: {error}");
                return;
            }
        }
    };

    let socks5_listener = TcpListener::bind(&config.socks5_listen)
        .await
        .expect("socks5 bind error");
    let http_listener = TcpListener::bind(&config.http_listen)
        .await
        .expect("http bind error");

    init_log(&config);
    info!("starting up");

    let _telemetry = match Telemetry::init(&config.otel, &version("stunnel_client")) {
        Ok(telemetry) => telemetry,
        Err(error) => {
            eprintln!("failed to start metrics: {error}");
            return;
        }
    };

    let result = if let Some(route) = route {
        let routing = std::sync::Arc::new(config.routing.clone());
        futures::try_join!(
            proxy::accept_http_tunnels(&http_listener, &route, routing.clone(), "forward"),
            proxy::accept_socks5_tunnels(&socks5_listener, &route, routing, "forward"),
        )
        .map(|_| ())
    } else {
        match config.servers[0].tunnel_type {
            TunnelType::Quinn => quinn_client(config, http_listener, socks5_listener).await,
            TunnelType::S2nQuic => s2n_client(config, http_listener, socks5_listener).await,
            _ => unreachable!("reverse ownership is only used by QUIC"),
        }
    };

    if let Err(error) = result {
        eprintln!("stunnel client error: {error}");
    }
}
