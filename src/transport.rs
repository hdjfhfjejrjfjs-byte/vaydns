use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use sing::tls::{TlsClientConnector, TlsClientOptions};
use sing::{CancelToken, Dialer, PacketBuf, Socksaddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use url::Url;

use crate::dns::{
    CLASS_IN, Message, Name, Question, RCODE_NO_ERROR, RR_TYPE_OPT, RR_TYPE_TXT, Rr,
    encode_payload_as_labels,
};
use crate::error::VayDnsError;
use crate::turbotunnel::{DummyAddr, ForgedStats, QueueOverflowMode, QueuePacketConn};

#[async_trait]
pub trait DnsTransport: Send + Sync + 'static {
    async fn send_query(&self, raw_dns: Vec<u8>) -> io::Result<()>;
    async fn recv_response(&self) -> io::Result<Vec<u8>>;
    fn forged_stats(&self) -> Option<Arc<ForgedStats>> {
        None
    }
    fn close(&self);
}

/// UDP transport sending each DNS query on a fresh ephemeral UDP socket across `num_workers` tasks,
/// or over a single shared UDP socket when `num_workers == 0`.
pub struct UdpPacketTransport {
    queue: Arc<QueuePacketConn<DummyAddr>>,
    forged_stats: Arc<ForgedStats>,
}

impl UdpPacketTransport {
    pub async fn new(
        remote_addr: SocketAddr,
        dialer: Option<Arc<dyn Dialer>>,
        num_workers: usize,
        response_timeout: Duration,
        ignore_errors: bool,
        queue_size: usize,
        overflow_mode: QueueOverflowMode,
    ) -> Result<Arc<Self>, VayDnsError> {
        let queue = QueuePacketConn::new(None, queue_size, overflow_mode);
        let forged_stats = Arc::new(ForgedStats::default());
        let timeout = if response_timeout.is_zero() {
            Duration::from_secs(2)
        } else {
            response_timeout
        };

        if num_workers == 0 {
            let bind_addr: SocketAddr = if remote_addr.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
            sock.connect(remote_addr).await?;

            let q_tx = queue.clone();
            let sock_tx = sock.clone();
            tokio::spawn(async move {
                while let Some(pkt) = q_tx.pop_outgoing(&DummyAddr).await {
                    let _ = sock_tx.send(&pkt).await;
                }
            });

            let q_rx = queue.clone();
            let stats_rx = forged_stats.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    tokio::select! {
                        _ = q_rx.close_notify().notified() => break,
                        res = sock.recv(&mut buf) => {
                            let Ok(n) = res else { break };
                            if let Ok(msg) = Message::from_wire(&buf[..n]) {
                                let rcode = msg.rcode();
                                if rcode != RCODE_NO_ERROR && ignore_errors {
                                    stats_rx.record(rcode);
                                    continue;
                                }
                                q_rx.queue_incoming(buf[..n].to_vec(), DummyAddr).await;
                            }
                        }
                    }
                }
            });
        } else {
            for _ in 0..num_workers {
                let q = queue.clone();
                let stats = forged_stats.clone();
                let dialer_cl = dialer.clone();
                tokio::spawn(async move {
                    let mut backoff = Duration::from_millis(100);
                    let max_backoff = Duration::from_secs(5);
                    while let Some(pkt) = q.pop_outgoing(&DummyAddr).await {
                        let res = udp_worker_send_recv(
                            &pkt,
                            remote_addr,
                            dialer_cl.as_deref(),
                            timeout,
                            ignore_errors,
                            &stats,
                            &q,
                        )
                        .await;
                        if res.is_err() {
                            tokio::select! {
                                _ = q.close_notify().notified() => break,
                                _ = tokio::time::sleep(backoff) => {}
                            }
                            backoff = (backoff * 2).min(max_backoff);
                        } else {
                            backoff = Duration::from_millis(100);
                        }
                    }
                });
            }
        }

        Ok(Arc::new(Self {
            queue,
            forged_stats,
        }))
    }
}

async fn udp_worker_send_recv(
    pkt: &[u8],
    remote_addr: SocketAddr,
    dialer: Option<&dyn Dialer>,
    timeout: Duration,
    ignore_errors: bool,
    stats: &ForgedStats,
    queue: &QueuePacketConn<DummyAddr>,
) -> io::Result<()> {
    if let Some(d) = dialer {
        let cancel = CancelToken::new();
        let dest = Socksaddr::from(remote_addr);
        let pconn = d.listen_packet(&cancel, &dest).await?;
        let send_buf = PacketBuf::from_slice_with_headroom(0, pkt, 0);
        pconn.write_packet(send_buf, &dest).await?;

        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let mut rbuf = PacketBuf::with_size(4096);
            let read_fut = pconn.read_packet(&mut rbuf);
            let Ok(res) = tokio::time::timeout_at(deadline, read_fut).await else {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "UDP query timeout"));
            };
            res?;
            let slice = rbuf.bytes();
            let Ok(resp) = Message::from_wire(slice) else {
                continue;
            };
            let rcode = resp.rcode();
            if rcode != RCODE_NO_ERROR && ignore_errors {
                stats.record(rcode);
                continue;
            }
            queue.queue_incoming(slice.to_vec(), DummyAddr).await;
            return Ok(());
        }
    } else {
        let bind_addr: SocketAddr = if remote_addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.send_to(pkt, remote_addr).await?;
        let deadline = tokio::time::Instant::now() + timeout;
        let mut buf = [0u8; 4096];
        loop {
            let Ok(res) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await else {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "UDP query timeout"));
            };
            let (n, _) = res?;
            let Ok(resp) = Message::from_wire(&buf[..n]) else {
                continue;
            };
            let rcode = resp.rcode();
            if rcode != RCODE_NO_ERROR && ignore_errors {
                stats.record(rcode);
                continue;
            }
            queue.queue_incoming(buf[..n].to_vec(), DummyAddr).await;
            return Ok(());
        }
    }
}

#[async_trait]
impl DnsTransport for UdpPacketTransport {
    async fn send_query(&self, raw_dns: Vec<u8>) -> io::Result<()> {
        self.queue.write_to(raw_dns, &DummyAddr).await.map(|_| ())
    }

    async fn recv_response(&self) -> io::Result<Vec<u8>> {
        self.queue.read_from().await.map(|(p, _)| p)
    }

    fn forged_stats(&self) -> Option<Arc<ForgedStats>> {
        Some(self.forged_stats.clone())
    }

    fn close(&self) {
        self.queue.close();
    }
}

/// RFC 7858 DNS over TLS (DoT) transport with 2-byte big-endian length framing and reconnect.
pub struct DotPacketTransport {
    queue: Arc<QueuePacketConn<DummyAddr>>,
}

impl DotPacketTransport {
    pub async fn connect(
        addr: String,
        dialer: Arc<dyn Dialer>,
        tls_connector: Arc<dyn TlsClientConnector>,
        queue_size: usize,
        overflow_mode: QueueOverflowMode,
    ) -> Result<Arc<Self>, VayDnsError> {
        let socks_addr = Socksaddr::parse(&addr);
        if socks_addr.port == 0 {
            return Err(VayDnsError::Config(format!(
                "missing port in DoT address {addr:?}"
            )));
        }
        let dial_one = {
            let dialer = dialer.clone();
            let tls_connector = tls_connector.clone();
            let socks_addr = socks_addr.clone();
            move || {
                let dialer = dialer.clone();
                let tls_connector = tls_connector.clone();
                let socks_addr = socks_addr.clone();
                async move {
                    let cancel = CancelToken::new();
                    let tcp = tokio::time::timeout(
                        Duration::from_secs(30),
                        dialer.dial_stream(&cancel, &socks_addr),
                    )
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DoT dial timeout"))??;
                    let tls = tls_connector.connect(&cancel, tcp).await?;
                    Ok::<_, io::Error>(tls)
                }
            }
        };

        let first_conn = dial_one().await?;
        let queue = QueuePacketConn::new(None, queue_size, overflow_mode);
        let q_bg = queue.clone();

        tokio::spawn(async move {
            let mut cur_conn = Some(first_conn);
            loop {
                let conn = match cur_conn.take() {
                    Some(c) => c,
                    None => match dial_one().await {
                        Ok(c) => c,
                        Err(_) => {
                            q_bg.close();
                            return;
                        }
                    },
                };
                if q_bg.is_closed() {
                    return;
                }
                let (mut rd, mut wr) = tokio::io::split(conn);
                let q_rx = q_bg.clone();
                let mut recv_task = tokio::spawn(async move {
                    let mut len_buf = [0u8; 2];
                    loop {
                        if rd.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let len = usize::from(u16::from_be_bytes(len_buf));
                        let mut body = vec![0u8; len];
                        if len > 0 && rd.read_exact(&mut body).await.is_err() {
                            break;
                        }
                        q_rx.queue_incoming(body, DummyAddr).await;
                    }
                });

                let q_tx = q_bg.clone();
                let mut send_task = tokio::spawn(async move {
                    while let Some(pkt) = q_tx.pop_outgoing(&DummyAddr).await {
                        let Ok(len) = u16::try_from(pkt.len()) else {
                            continue;
                        };
                        let mut frame = Vec::with_capacity(2 + pkt.len());
                        frame.extend_from_slice(&len.to_be_bytes());
                        frame.extend_from_slice(&pkt);
                        if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                            break;
                        }
                    }
                });

                tokio::select! {
                    _ = q_bg.close_notify().notified() => {
                        recv_task.abort();
                        send_task.abort();
                        return;
                    }
                    _ = &mut recv_task => {
                        send_task.abort();
                    }
                    _ = &mut send_task => {
                        recv_task.abort();
                    }
                }

                if q_bg.is_closed() {
                    return;
                }
            }
        });

        Ok(Arc::new(Self { queue }))
    }
}

#[async_trait]
impl DnsTransport for DotPacketTransport {
    async fn send_query(&self, raw_dns: Vec<u8>) -> io::Result<()> {
        self.queue.write_to(raw_dns, &DummyAddr).await.map(|_| ())
    }

    async fn recv_response(&self) -> io::Result<Vec<u8>> {
        self.queue.read_from().await.map(|(p, _)| p)
    }

    fn close(&self) {
        self.queue.close();
    }
}

/// RFC 8484 DNS over HTTPS (DoH) transport over HTTP/1.1 & HTTP/2 with `Retry-After` backoff.
pub struct DohPacketTransport {
    queue: Arc<QueuePacketConn<DummyAddr>>,
}

impl DohPacketTransport {
    pub fn new(
        url_str: String,
        dialer: Arc<dyn Dialer>,
        tls_connector: Option<Arc<dyn TlsClientConnector>>,
        num_senders: usize,
        queue_size: usize,
        overflow_mode: QueueOverflowMode,
    ) -> Result<Arc<Self>, VayDnsError> {
        let parsed = Url::parse(&url_str)
            .map_err(|e| VayDnsError::Config(format!("invalid DoH URL {url_str:?}: {e}")))?;
        if parsed.scheme() != "https" && parsed.scheme() != "http" {
            return Err(VayDnsError::Config(format!(
                "unsupported DoH scheme {:?}",
                parsed.scheme()
            )));
        }

        let queue = QueuePacketConn::new(None, queue_size, overflow_mode);
        let not_before: Arc<RwLock<Option<Instant>>> = Arc::new(RwLock::new(None));
        let h2_pool: Arc<Mutex<Option<h2::client::SendRequest<Bytes>>>> =
            Arc::new(Mutex::new(None));

        let senders = num_senders.max(1);
        for _ in 0..senders {
            let q = queue.clone();
            let nb = not_before.clone();
            let pool = h2_pool.clone();
            let url = parsed.clone();
            let dialer_cl = dialer.clone();
            let tls_cl = tls_connector.clone();

            tokio::spawn(async move {
                while let Some(pkt) = q.pop_outgoing(&DummyAddr).await {
                    if let Some(until) = *nb.read()
                        && Instant::now() < until
                    {
                        continue;
                    }
                    match doh_send_once(&url, &pkt, dialer_cl.as_ref(), tls_cl.as_deref(), &pool)
                        .await
                    {
                        Ok((200, Some(ct), None, body))
                            if ct.eq_ignore_ascii_case("application/dns-message") =>
                        {
                            q.queue_incoming(body, DummyAddr).await;
                        }
                        Ok((status, _, retry_secs, _)) if status != 200 => {
                            let wait = Duration::from_secs(retry_secs.unwrap_or(10).max(1));
                            let target = Instant::now() + wait;
                            let mut guard = nb.write();
                            if guard.is_none_or(|prev| target > prev) {
                                *guard = Some(target);
                            }
                        }
                        _ => {}
                    }
                }
            });
        }

        Ok(Arc::new(Self { queue }))
    }
}

async fn doh_send_once(
    url: &Url,
    dns_wire: &[u8],
    dialer: &dyn Dialer,
    tls_connector: Option<&dyn TlsClientConnector>,
    h2_pool: &Mutex<Option<h2::client::SendRequest<Bytes>>>,
) -> io::Result<(u16, Option<String>, Option<u64>, Vec<u8>)> {
    let is_https = url.scheme() == "https";
    let host = url
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing DoH host"))?;
    let port = url.port().unwrap_or(if is_https { 443 } else { 80 });
    let authority = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    let mut path_pq = url.path().to_string();
    if path_pq.is_empty() {
        path_pq.push('/');
    }
    if let Some(q) = url.query() {
        path_pq.push('?');
        path_pq.push_str(q);
    }

    let pooled = h2_pool.lock().clone();
    if let Some(sr) = pooled
        && let Ok(mut ready_sr) = sr.ready().await
    {
        let uri = format!("{}://{authority}{path_pq}", url.scheme());
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header(http::header::ACCEPT, "application/dns-message")
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .header(http::header::USER_AGENT, "")
            .body(())
            .map_err(io::Error::other)?;
        if let Ok((resp_fut, mut send_body)) = ready_sr.send_request(req, false) {
            let _ = send_body.send_data(Bytes::copy_from_slice(dns_wire), true);
            if let Ok(resp) = resp_fut.await {
                let status = resp.status().as_u16();
                let ct = resp
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                let retry = resp
                    .headers()
                    .get(http::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok());
                let mut body_stream = resp.into_body();
                let mut out = Vec::new();
                while let Some(chunk) = body_stream.data().await {
                    let b = chunk.map_err(io::Error::other)?;
                    if out.len() + b.len() > 64_000 {
                        break;
                    }
                    out.extend_from_slice(&b);
                    let _ = body_stream.flow_control().release_capacity(b.len());
                }
                return Ok((status, ct, retry, out));
            }
        }
        *h2_pool.lock() = None;
    }

    let cancel = CancelToken::new();
    let dest = Socksaddr::parse(&format!("{host}:{port}"));
    let tcp = dialer.dial_stream(&cancel, &dest).await?;

    let (stream, is_h2): (sing::BoxStream, bool) = if is_https {
        let connector: Arc<dyn TlsClientConnector> = match tls_connector {
            Some(c) => {
                if c.alpn_protocols().is_empty() {
                    c.with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
                } else {
                    c.with_server_name(c.server_name().to_string())
                }
            }
            None => TlsClientOptions {
                server_name: host.to_string(),
                alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                ..TlsClientOptions::default()
            }
            .build()?,
        };
        let tls_stream = connector.connect(&cancel, tcp).await?;
        let negotiated_h2 = tls_stream
            .connection_state()
            .alpn_protocol
            .as_deref()
            .is_some_and(|p| p == b"h2");
        (tls_stream, negotiated_h2)
    } else {
        (tcp, false)
    };

    if is_h2 {
        let (mut sr, conn_driver) = h2::client::handshake(stream)
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(async move {
            let _ = conn_driver.await;
        });
        *h2_pool.lock() = Some(sr.clone());
        sr = sr.ready().await.map_err(io::Error::other)?;
        let uri = format!("{}://{authority}{path_pq}", url.scheme());
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header(http::header::ACCEPT, "application/dns-message")
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .header(http::header::USER_AGENT, "")
            .body(())
            .map_err(io::Error::other)?;
        let (resp_fut, mut send_body) = sr.send_request(req, false).map_err(io::Error::other)?;
        send_body
            .send_data(Bytes::copy_from_slice(dns_wire), true)
            .map_err(io::Error::other)?;
        let resp = resp_fut.await.map_err(io::Error::other)?;
        let status = resp.status().as_u16();
        let ct = resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let retry = resp
            .headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        let mut body_stream = resp.into_body();
        let mut out = Vec::new();
        while let Some(chunk) = body_stream.data().await {
            let b = chunk.map_err(io::Error::other)?;
            if out.len() + b.len() > 64_000 {
                break;
            }
            out.extend_from_slice(&b);
            let _ = body_stream.flow_control().release_capacity(b.len());
        }
        Ok((status, ct, retry, out))
    } else {
        let io = TokioIo::new(stream);
        let (mut sender, conn_driver) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(io::Error::other)?;
        tokio::spawn(async move {
            let _ = conn_driver.await;
        });
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri(path_pq)
            .header(http::header::HOST, authority)
            .header(http::header::ACCEPT, "application/dns-message")
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .header(http::header::CONTENT_LENGTH, dns_wire.len())
            .header(http::header::USER_AGENT, "")
            .body(Full::new(Bytes::copy_from_slice(dns_wire)))
            .map_err(io::Error::other)?;
        let resp = sender.send_request(req).await.map_err(io::Error::other)?;
        let status = resp.status().as_u16();
        let ct = resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let retry = resp
            .headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        let full = resp.into_body().collect().await.map_err(io::Error::other)?;
        let bytes = full.to_bytes();
        let take = bytes.len().min(64_000);
        Ok((status, ct, retry, bytes[..take].to_vec()))
    }
}

#[async_trait]
impl DnsTransport for DohPacketTransport {
    async fn send_query(&self, raw_dns: Vec<u8>) -> io::Result<()> {
        self.queue.write_to(raw_dns, &DummyAddr).await.map(|_| ())
    }

    async fn recv_response(&self) -> io::Result<Vec<u8>> {
        self.queue.read_from().await.map(|(p, _)| p)
    }

    fn close(&self) {
        self.queue.close();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResolverStrategy {
    #[default]
    RoundRobin,
    Best,
    Smart,
}

pub fn parse_resolver_strategy(s: &str) -> Result<ResolverStrategy, VayDnsError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "round-robin" | "round_robin" | "roundrobin" => Ok(ResolverStrategy::RoundRobin),
        "best" => Ok(ResolverStrategy::Best),
        "smart" => Ok(ResolverStrategy::Smart),
        other => Err(VayDnsError::Config(format!(
            "invalid resolver strategy {other:?}"
        ))),
    }
}

struct ResolverHealth {
    label: String,
    transport: Arc<dyn DnsTransport>,
    healthy: AtomicBool,
    consec_failures: AtomicUsize,
    avg_rtt_us: AtomicU64,
    last_send_ns: AtomicU64,
}

/// Multi-resolver DNS pool (`RoundRobin` / `Best` / `Smart`) with EWMA RTT tracking,
/// failure threshold marking, and periodic probe recovery (`multidns` branch parity).
pub struct MultiResolverTransport {
    entries: Vec<Arc<ResolverHealth>>,
    strategy: ResolverStrategy,
    rr_cursor: AtomicUsize,
    merged_queue: Arc<QueuePacketConn<DummyAddr>>,
    closed: Arc<AtomicBool>,
    epoch: Instant,
}

impl MultiResolverTransport {
    pub fn new(
        resolvers: Vec<(String, Arc<dyn DnsTransport>)>,
        strategy: ResolverStrategy,
        domain: Name,
        healthcheck_interval: Duration,
        queue_size: usize,
        overflow_mode: QueueOverflowMode,
    ) -> Result<Arc<Self>, VayDnsError> {
        if resolvers.is_empty() {
            return Err(VayDnsError::Config("empty resolver list".to_string()));
        }
        let merged_queue = QueuePacketConn::new(None, queue_size, overflow_mode);
        let closed = Arc::new(AtomicBool::new(false));
        let epoch = Instant::now();

        let entries: Vec<Arc<ResolverHealth>> = resolvers
            .into_iter()
            .map(|(label, transport)| {
                Arc::new(ResolverHealth {
                    label,
                    transport,
                    healthy: AtomicBool::new(true),
                    consec_failures: AtomicUsize::new(0),
                    avg_rtt_us: AtomicU64::new(0),
                    last_send_ns: AtomicU64::new(0),
                })
            })
            .collect();

        for entry in &entries {
            let e = entry.clone();
            let q = merged_queue.clone();
            let closed_cl = closed.clone();
            tokio::spawn(async move {
                while !closed_cl.load(Ordering::Acquire) {
                    match e.transport.recv_response().await {
                        Ok(resp) => {
                            e.consec_failures.store(0, Ordering::Relaxed);
                            e.healthy.store(true, Ordering::Release);
                            let sent_ns = e.last_send_ns.load(Ordering::Relaxed);
                            if sent_ns > 0 {
                                let now_ns = epoch.elapsed().as_nanos() as u64;
                                if now_ns >= sent_ns {
                                    let sample_us = ((now_ns - sent_ns) / 1000).max(1);
                                    let prev = e.avg_rtt_us.load(Ordering::Relaxed);
                                    let next = if prev == 0 {
                                        sample_us
                                    } else {
                                        (sample_us * 3 + prev * 7) / 10
                                    };
                                    e.avg_rtt_us.store(next, Ordering::Relaxed);
                                }
                            }
                            q.queue_incoming(resp, DummyAddr).await;
                        }
                        Err(_) => {
                            let fails = e.consec_failures.fetch_add(1, Ordering::Relaxed) + 1;
                            if fails >= 5 {
                                e.healthy.store(false, Ordering::Release);
                            }
                            if closed_cl.load(Ordering::Acquire) {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            });
        }

        if !healthcheck_interval.is_zero() {
            let entries_hc = entries.clone();
            let closed_hc = closed.clone();
            let merged_hc = merged_queue.clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(healthcheck_interval);
                ticker.tick().await;
                loop {
                    tokio::select! {
                        _ = merged_hc.close_notify().notified() => break,
                        _ = ticker.tick() => {}
                    }
                    if closed_hc.load(Ordering::Acquire) {
                        break;
                    }
                    for e in &entries_hc {
                        if let Ok(probe_wire) = build_probe_query(&domain) {
                            let now_ns = epoch.elapsed().as_nanos() as u64;
                            e.last_send_ns.store(now_ns.max(1), Ordering::Relaxed);
                            if e.transport.send_query(probe_wire).await.is_err() {
                                let fails = e.consec_failures.fetch_add(1, Ordering::Relaxed) + 1;
                                if fails >= 5 {
                                    e.healthy.store(false, Ordering::Release);
                                }
                            }
                        }
                    }
                }
            });
        }

        Ok(Arc::new(Self {
            entries,
            strategy,
            rr_cursor: AtomicUsize::new(0),
            merged_queue,
            closed,
            epoch,
        }))
    }

    pub fn mark_resolver_unhealthy(&self, index: usize) {
        if let Some(e) = self.entries.get(index) {
            e.healthy.store(false, Ordering::Release);
            e.consec_failures.store(5, Ordering::Relaxed);
        }
    }

    pub fn resolver_healthy(&self, index: usize) -> bool {
        self.entries
            .get(index)
            .is_some_and(|e| e.healthy.load(Ordering::Acquire))
    }

    pub fn resolver_labels(&self) -> Vec<(String, bool, u64)> {
        self.entries
            .iter()
            .map(|e| {
                (
                    e.label.clone(),
                    e.healthy.load(Ordering::Acquire),
                    e.avg_rtt_us.load(Ordering::Relaxed),
                )
            })
            .collect()
    }

    fn select_entry(&self) -> &Arc<ResolverHealth> {
        let healthy: Vec<&Arc<ResolverHealth>> = self
            .entries
            .iter()
            .filter(|e| e.healthy.load(Ordering::Acquire))
            .collect();
        let candidates: &[&Arc<ResolverHealth>] = if healthy.is_empty() {
            // All marked unhealthy: fall back to trying all entries so recovery can occur.
            let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % self.entries.len();
            return &self.entries[idx];
        } else {
            &healthy
        };

        match self.strategy {
            ResolverStrategy::RoundRobin => {
                let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % candidates.len();
                candidates[idx]
            }
            ResolverStrategy::Best => candidates
                .iter()
                .copied()
                .min_by_key(|e| {
                    let rtt = e.avg_rtt_us.load(Ordering::Relaxed);
                    if rtt == 0 { u64::MAX / 2 } else { rtt }
                })
                .unwrap_or(candidates[0]),
            ResolverStrategy::Smart => {
                // Inverse-RTT weighted selection across healthy resolvers.
                let weights: Vec<u64> = candidates
                    .iter()
                    .map(|e| {
                        let rtt = e.avg_rtt_us.load(Ordering::Relaxed);
                        if rtt == 0 {
                            1_000
                        } else {
                            (1_000_000 / rtt.max(1)).clamp(1, 1_000_000)
                        }
                    })
                    .collect();
                let sum: u64 = weights.iter().sum();
                if sum == 0 {
                    return candidates[0];
                }
                let mut pick = rand::thread_rng().next_u64() % sum;
                for (c, &w) in candidates.iter().zip(weights.iter()) {
                    if pick < w {
                        return c;
                    }
                    pick -= w;
                }
                candidates[0]
            }
        }
    }
}

fn build_probe_query(domain: &Name) -> Result<Vec<u8>, VayDnsError> {
    let mut nonce = [0u8; 5];
    rand::thread_rng().fill_bytes(&mut nonce);
    let qname = encode_payload_as_labels(&nonce, domain)?;
    let id = (rand::thread_rng().next_u32() & 0xffff) as u16;
    let msg = Message {
        id,
        flags: 0x0100,
        question: vec![Question {
            name: qname,
            qtype: RR_TYPE_TXT,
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
    msg.to_wire()
}

#[async_trait]
impl DnsTransport for MultiResolverTransport {
    async fn send_query(&self, raw_dns: Vec<u8>) -> io::Result<()> {
        let entry = self.select_entry();
        let now_ns = self.epoch.elapsed().as_nanos() as u64;
        entry.last_send_ns.store(now_ns.max(1), Ordering::Relaxed);
        match entry.transport.send_query(raw_dns).await {
            Ok(()) => Ok(()),
            Err(e) => {
                let fails = entry.consec_failures.fetch_add(1, Ordering::Relaxed) + 1;
                if fails >= 5 {
                    entry.healthy.store(false, Ordering::Release);
                }
                Err(e)
            }
        }
    }

    async fn recv_response(&self) -> io::Result<Vec<u8>> {
        self.merged_queue.read_from().await.map(|(p, _)| p)
    }

    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.merged_queue.close();
            for e in &self.entries {
                e.transport.close();
            }
        }
    }
}
