use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rand::RngCore;
use sing::tls::{TlsClientConnector, TlsClientOptions};
use sing::{BoxStream, Dialer, SystemDialer};
use sing_mux::{MuxSession, SmuxConfig, SmuxSession};
use tokio::net::UdpSocket;

use crate::dns::{
    CLASS_IN, Message, Name, Question, RCODE_NO_ERROR, RR_TYPE_OPT, RR_TYPE_TXT, Rr,
    encode_payload_as_labels, parse_record_type,
};
use crate::dns_conn::{DnsConnOptions, DnsPacketConn};
use crate::error::VayDnsError;
use crate::kcp_stream::{KcpParams, KcpStream};
use crate::noise::{KEY_LEN, NoiseStream, decode_key};
use crate::transport::{
    DnsTransport, DohPacketTransport, DotPacketTransport, MultiResolverTransport, ResolverStrategy,
    UdpPacketTransport,
};
use crate::turbotunnel::{
    DEFAULT_QUEUE_SIZE, ForgedStats, QueueOverflowMode, WireConfig,
};

#[derive(Debug, Clone)]
pub enum ResolverEndpoint {
    Udp(SocketAddr),
    Dot { addr: String, server_name: String },
    Doh { url: String },
}

impl ResolverEndpoint {
    pub fn parse(spec: &str) -> Result<Self, VayDnsError> {
        let s = spec.trim();
        if s.starts_with("https://") || s.starts_with("http://") {
            return Ok(Self::Doh { url: s.to_string() });
        }
        if let Some(rest) = s.strip_prefix("tls://").or_else(|| s.strip_prefix("dot://")) {
            let addr = if rest.contains(':') {
                rest.to_string()
            } else {
                format!("{rest}:853")
            };
            let socks = sing::Socksaddr::parse(&addr);
            return Ok(Self::Dot {
                addr,
                server_name: socks.host_str(),
            });
        }
        let with_port = if let Some(u) = s.strip_prefix("udp://") {
            if u.contains(':') {
                u.to_string()
            } else {
                format!("{u}:53")
            }
        } else if s.parse::<SocketAddr>().is_ok() {
            s.to_string()
        } else {
            format!("{s}:53")
        };
        let addr: SocketAddr = with_port
            .parse()
            .map_err(|e| VayDnsError::Config(format!("invalid UDP resolver {spec:?}: {e}")))?;
        Ok(Self::Udp(addr))
    }

    pub fn label(&self) -> String {
        match self {
            Self::Udp(a) => format!("udp://{a}"),
            Self::Dot { addr, .. } => format!("tls://{addr}"),
            Self::Doh { url } => url.clone(),
        }
    }
}

#[derive(Clone)]
pub struct ClientConfig {
    pub domain: String,
    pub pubkey_hex: String,
    pub resolvers: Vec<ResolverEndpoint>,
    pub custom_transport: Option<Arc<dyn DnsTransport>>,
    pub dialer: Option<Arc<dyn Dialer>>,
    pub tls_connector: Option<Arc<dyn TlsClientConnector>>,
    pub record_type: String,
    pub dnstt_compat: bool,
    pub client_id_size: usize,
    pub udp_workers: usize,
    pub udp_timeout: Duration,
    pub ignore_udp_errors: bool,
    pub authoritative: bool,
    pub max_qps: f64,
    pub max_qname_len: usize,
    pub max_num_labels: usize,
    pub idle_timeout: Duration,
    pub keep_alive: Duration,
    pub queue_size: usize,
    pub kcp_window_size: u32,
    pub overflow_mode: QueueOverflowMode,
    pub resolver_strategy: ResolverStrategy,
    pub healthcheck_interval: Duration,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            domain: String::new(),
            pubkey_hex: String::new(),
            resolvers: Vec::new(),
            custom_transport: None,
            dialer: None,
            tls_connector: None,
            record_type: "txt".to_string(),
            dnstt_compat: false,
            client_id_size: 2,
            udp_workers: 8,
            udp_timeout: Duration::from_secs(2),
            ignore_udp_errors: true,
            authoritative: false,
            max_qps: 0.0,
            max_qname_len: 253,
            max_num_labels: 0,
            idle_timeout: Duration::from_secs(60),
            keep_alive: Duration::from_secs(10),
            queue_size: DEFAULT_QUEUE_SIZE,
            kcp_window_size: 0,
            overflow_mode: QueueOverflowMode::Drop,
            resolver_strategy: ResolverStrategy::RoundRobin,
            healthcheck_interval: Duration::from_secs(10),
        }
    }
}

/// Active client DNS tunnel (`DnsPacketConn` -> `KcpStream` -> `NoiseStream` -> `SmuxSession` v2).
pub struct Tunnel {
    dns_conn: Arc<DnsPacketConn>,
    mux: SmuxSession,
}

impl Tunnel {
    pub async fn connect(cfg: ClientConfig) -> Result<Self, VayDnsError> {
        let domain = Name::parse(&cfg.domain)?;
        let pubkey: [u8; KEY_LEN] = decode_key(&cfg.pubkey_hex)?;
        let mut record_type = parse_record_type(&cfg.record_type)?;
        let wire_config = if cfg.dnstt_compat {
            record_type = RR_TYPE_TXT;
            WireConfig::dnstt_compat()
        } else {
            WireConfig::vaydns(cfg.client_id_size)
        };

        let queue_size = if cfg.queue_size == 0 {
            DEFAULT_QUEUE_SIZE
        } else {
            cfg.queue_size
        };
        let kcp_wnd = if cfg.kcp_window_size == 0 {
            (queue_size as u32 / 2).max(1)
        } else {
            cfg.kcp_window_size
        };

        let transport: Arc<dyn DnsTransport> = if let Some(custom) = cfg.custom_transport {
            custom
        } else {
            if cfg.resolvers.is_empty() {
                return Err(VayDnsError::Config(
                    "at least one resolver endpoint is required".to_string(),
                ));
            }
            let dialer: Arc<dyn Dialer> = cfg
                .dialer
                .unwrap_or_else(|| Arc::new(SystemDialer::default()));
            let mut built = Vec::with_capacity(cfg.resolvers.len());
            for ep in &cfg.resolvers {
                let tr: Arc<dyn DnsTransport> = match ep {
                    ResolverEndpoint::Udp(addr) => {
                        UdpPacketTransport::new(
                            *addr,
                            Some(dialer.clone()),
                            cfg.udp_workers,
                            cfg.udp_timeout,
                            cfg.ignore_udp_errors,
                            queue_size,
                            cfg.overflow_mode,
                        )
                        .await?
                    }
                    ResolverEndpoint::Dot { addr, server_name } => {
                        let tls: Arc<dyn TlsClientConnector> = match &cfg.tls_connector {
                            Some(c) => c.clone(),
                            None => TlsClientOptions {
                                server_name: server_name.clone(),
                                ..TlsClientOptions::default()
                            }
                            .build()
                            .map_err(|e| VayDnsError::Transport(e.to_string()))?,
                        };
                        DotPacketTransport::connect(
                            addr.clone(),
                            dialer.clone(),
                            tls,
                            queue_size,
                            cfg.overflow_mode,
                        )
                        .await?
                    }
                    ResolverEndpoint::Doh { url } => DohPacketTransport::new(
                        url.clone(),
                        dialer.clone(),
                        cfg.tls_connector.clone(),
                        cfg.udp_workers.max(4),
                        queue_size,
                        cfg.overflow_mode,
                    )?,
                };
                built.push((ep.label(), tr));
            }
            if built.len() == 1 {
                built.pop().unwrap().1
            } else {
                MultiResolverTransport::new(
                    built,
                    cfg.resolver_strategy,
                    domain.clone(),
                    cfg.healthcheck_interval,
                    queue_size,
                    cfg.overflow_mode,
                )?
            }
        };

        let dns_opts = DnsConnOptions {
            domain,
            record_type,
            wire_config,
            authoritative: cfg.authoritative,
            max_qps: cfg.max_qps,
            max_qname_len: cfg.max_qname_len,
            max_num_labels: cfg.max_num_labels,
            queue_size,
            overflow_mode: cfg.overflow_mode,
        };
        let upstream_mtu = dns_opts.upstream_mtu()?;
        let dns_conn = DnsPacketConn::new(transport, dns_opts);

        let conv = rand::thread_rng().next_u32();
        let kcp_params = KcpParams {
            mtu: upstream_mtu,
            snd_wnd: kcp_wnd,
            rcv_wnd: kcp_wnd,
            nodelay: false,
            interval_ms: 20,
            fast_resend: 0,
            nocwnd: true,
            stream_mode: true,
        };
        let kcp_stream = KcpStream::connect_over_queue(
            conv,
            crate::turbotunnel::DummyAddr,
            dns_conn.queue(),
            kcp_params,
        );

        let noise_stream = tokio::time::timeout(
            Duration::from_secs(15),
            NoiseStream::connect_client(Box::new(kcp_stream), &pubkey),
        )
        .await
        .map_err(|_| VayDnsError::Noise("Noise client handshake timed out".to_string()))??;

        let smux_cfg = SmuxConfig {
            version: 2,
            max_stream_buffer: 1_048_576,
            keep_alive_interval: (!cfg.keep_alive.is_zero()).then_some(cfg.keep_alive),
            keep_alive_timeout: (!cfg.idle_timeout.is_zero()).then_some(cfg.idle_timeout),
            half_close: true,
        };
        let mux = SmuxSession::with_config(Box::new(noise_stream), true, false, smux_cfg);

        Ok(Self { dns_conn, mux })
    }

    pub async fn open_stream(&self) -> io::Result<BoxStream> {
        self.mux.open_stream().await
    }

    pub fn forged_stats(&self) -> Arc<ForgedStats> {
        self.dns_conn.forged_stats()
    }

    pub fn is_closed(&self) -> bool {
        self.mux.is_closed()
    }

    pub fn close(&self) {
        self.mux.close();
        self.dns_conn.close();
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.close();
    }
}

/// Probes whether `resolver_addr` routes queries for `domain` to a responsive tunnel authoritative server
/// (`protocol/hiddify/dnstt/tester.go` parity).
pub async fn test_dns_tunnel_domain(
    resolver_addr: SocketAddr,
    domain_str: &str,
    record_type_str: &str,
    timeout: Duration,
) -> Result<Duration, VayDnsError> {
    let domain = Name::parse(domain_str)?;
    let qtype = parse_record_type(record_type_str)?;
    let mut nonce = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut nonce);
    nonce[2] |= 0x80;
    let qname = encode_payload_as_labels(&nonce, &domain)?;
    let id = (rand::thread_rng().next_u32() & 0xffff) as u16;
    let query = Message {
        id,
        flags: 0x0100,
        question: vec![Question {
            name: qname,
            qtype,
            qclass: CLASS_IN,
        }],
        answer: Vec::new(),
        authority: Vec::new(),
        additional: vec![Rr {
            name: Name::default(),
            rr_type: RR_TYPE_OPT,
            class: 4096,
            ttl: 0,
            data: Vec::new(),
        }],
    };
    let wire = query.to_wire()?;
    let bind_addr: SocketAddr = if resolver_addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    let started = std::time::Instant::now();
    sock.send_to(&wire, resolver_addr).await?;
    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(timeout, sock.recv_from(&mut buf))
        .await
        .map_err(|_| VayDnsError::Transport("DNS probe timed out".to_string()))??;
    let resp = Message::from_wire(&buf[..n])?;
    if resp.id != id {
        return Err(VayDnsError::Dns("probe transaction ID mismatch".to_string()));
    }
    if resp.rcode() != RCODE_NO_ERROR {
        return Err(VayDnsError::Transport(format!(
            "probe returned non-NOERROR rcode {}",
            resp.rcode()
        )));
    }
    Ok(started.elapsed())
}
