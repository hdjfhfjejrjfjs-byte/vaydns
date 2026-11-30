use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use data_encoding::BASE32_NOPAD;
use parking_lot::Mutex;
use sing::BoxStream;
use sing_mux::{MuxSession, SmuxConfig, SmuxSession};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

use crate::dns::{
    CLASS_IN, EXTENDED_RCODE_BAD_VERS, Message, Name, Question, RCODE_FORMAT_ERROR,
    RCODE_NAME_ERROR, RCODE_NO_ERROR, RCODE_NOT_IMPLEMENTED, RR_TYPE_A, RR_TYPE_AAAA,
    RR_TYPE_CNAME, RR_TYPE_MX, RR_TYPE_NS, RR_TYPE_OPT, RR_TYPE_SRV, RR_TYPE_TXT, Rr,
    encode_rdata_a, encode_rdata_aaaa, encode_rdata_cname, encode_rdata_mx, encode_rdata_ns,
    encode_rdata_srv, encode_rdata_txt, parse_record_type,
};
use crate::error::VayDnsError;
use crate::kcp_stream::{KcpListener, KcpParams};
use crate::noise::{KEY_LEN, NoiseStream, pubkey_from_privkey};
use crate::turbotunnel::{
    ClientId, DEFAULT_QUEUE_SIZE, QueueOverflowMode, QueuePacketConn, WireConfig,
};

const RESPONSE_TTL: u32 = 60;
const MAX_RESPONSE_DELAY: Duration = Duration::from_millis(250);
const FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

pub type StreamHandler =
    Arc<dyn Fn(BoxStream) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

#[derive(Default, Debug)]
pub struct ServerStats {
    pub total_queries: AtomicU64,
    pub valid_queries: AtomicU64,
}

#[derive(Clone)]
pub struct ServerConfig {
    pub domain: String,
    pub privkey: [u8; KEY_LEN],
    pub record_type: String,
    pub max_udp_payload: usize,
    pub dnstt_compat: bool,
    pub client_id_size: usize,
    pub idle_timeout: Duration,
    pub keep_alive: Duration,
    pub queue_size: usize,
    pub kcp_window_size: u32,
    pub overflow_mode: QueueOverflowMode,
    pub fallback_udp: Option<SocketAddr>,
    pub upstream_tcp: Option<String>,
    pub stream_handler: Option<StreamHandler>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            domain: String::new(),
            privkey: [0u8; KEY_LEN],
            record_type: "txt".to_string(),
            max_udp_payload: 1232,
            dnstt_compat: false,
            client_id_size: 2,
            idle_timeout: Duration::from_secs(60),
            keep_alive: Duration::from_secs(10),
            queue_size: DEFAULT_QUEUE_SIZE,
            kcp_window_size: 0,
            overflow_mode: QueueOverflowMode::Drop,
            fallback_udp: None,
            upstream_tcp: None,
            stream_handler: None,
        }
    }
}

type FallbackSessionMap = Arc<Mutex<HashMap<SocketAddr, (Arc<UdpSocket>, Instant)>>>;

struct PendingResponse {
    resp: Message,
    addr: SocketAddr,
    client_id: ClientId,
}

/// Authoritative DNS tunnel server (`vaydns-server` / `dnstt-server` parity).
pub struct Server {
    local_addr: SocketAddr,
    pubkey: [u8; KEY_LEN],
    stats: Arc<ServerStats>,
    closed: Arc<AtomicBool>,
    tt_conn: Arc<QueuePacketConn<ClientId>>,
}

impl Server {
    pub async fn bind_udp(bind_addr: SocketAddr, cfg: ServerConfig) -> Result<Self, VayDnsError> {
        let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
        Self::serve_udp_socket(sock, cfg)
    }

    pub fn serve_udp_socket(
        dns_sock: Arc<UdpSocket>,
        cfg: ServerConfig,
    ) -> Result<Self, VayDnsError> {
        let local_addr = dns_sock.local_addr()?;
        let domain = Name::parse(&cfg.domain)?;
        let mut record_type = parse_record_type(&cfg.record_type)?;
        let wire_config = if cfg.dnstt_compat {
            record_type = RR_TYPE_TXT;
            WireConfig::dnstt_compat()
        } else {
            WireConfig::vaydns(cfg.client_id_size)
        };
        let pubkey = pubkey_from_privkey(&cfg.privkey);
        let max_udp_payload = cfg.max_udp_payload.max(512);

        let max_encoded_payload = match record_type {
            RR_TYPE_CNAME | RR_TYPE_NS | RR_TYPE_MX | RR_TYPE_SRV => {
                compute_max_encoded_payload_name_based(&domain)
            }
            RR_TYPE_A => compute_max_encoded_payload_multi_rr(max_udp_payload, record_type, 4),
            RR_TYPE_AAAA => compute_max_encoded_payload_multi_rr(max_udp_payload, record_type, 16),
            _ => compute_max_encoded_payload_txt(max_udp_payload, record_type),
        };
        if max_encoded_payload < 82 {
            return Err(VayDnsError::Config(format!(
                "maximum UDP payload {max_udp_payload} leaves insufficient downstream space ({max_encoded_payload} bytes)"
            )));
        }
        let kcp_mtu = max_encoded_payload - 2;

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

        let tt_conn = QueuePacketConn::new(
            Some(cfg.idle_timeout.saturating_mul(2).max(Duration::from_secs(30))),
            queue_size,
            cfg.overflow_mode,
        );

        let kcp_params = KcpParams {
            mtu: kcp_mtu,
            snd_wnd: kcp_wnd,
            rcv_wnd: kcp_wnd,
            nodelay: false,
            interval_ms: 20,
            fast_resend: 0,
            nocwnd: true,
            stream_mode: true,
        };
        let listener = Arc::new(KcpListener::serve_queue(tt_conn.clone(), kcp_params));

        let closed = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(ServerStats::default());

        // Accept KCP sessions -> Noise -> Smux v2 -> Stream handler
        let listener_acc = listener.clone();
        let closed_acc = closed.clone();
        let privkey = cfg.privkey;
        let idle_timeout = cfg.idle_timeout;
        let keep_alive = cfg.keep_alive;
        let handler = cfg.stream_handler.clone();
        let upstream_tcp = cfg.upstream_tcp.clone();
        tokio::spawn(async move {
            while !closed_acc.load(Ordering::Acquire) {
                let Ok(kcp_stream) = listener_acc.accept().await else {
                    break;
                };
                let handler_cl = handler.clone();
                let upstream_cl = upstream_tcp.clone();
                tokio::spawn(async move {
                    let Ok(Ok(noise_stream)) = tokio::time::timeout(
                        Duration::from_secs(15),
                        NoiseStream::accept_server(Box::new(kcp_stream), &privkey),
                    )
                    .await
                    else {
                        return;
                    };
                    let smux_cfg = SmuxConfig {
                        version: 2,
                        max_stream_buffer: 1_048_576,
                        keep_alive_interval: (!keep_alive.is_zero()).then_some(keep_alive),
                        keep_alive_timeout: (!idle_timeout.is_zero()).then_some(idle_timeout),
                        half_close: true,
                    };
                    let mux = SmuxSession::with_config(Box::new(noise_stream), false, false, smux_cfg);
                    while let Ok(mut stream) = mux.accept_stream().await {
                        if let Some(h) = &handler_cl {
                            let fut = h(stream);
                            tokio::spawn(fut);
                        } else if let Some(target) = upstream_cl.clone() {
                            tokio::spawn(async move {
                                if let Ok(mut tcp) = TcpStream::connect(&target).await {
                                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
                                }
                            });
                        }
                    }
                });
            }
        });

        let (rec_tx, mut rec_rx) = mpsc::channel::<PendingResponse>(256);

        // Downstream DNS response packer task
        let sock_tx = dns_sock.clone();
        let tt_tx = tt_conn.clone();
        let domain_tx = domain.clone();
        let closed_tx = closed.clone();
        tokio::spawn(async move {
            let mut next_rec: Option<PendingResponse> = None;
            loop {
                if closed_tx.load(Ordering::Acquire) {
                    break;
                }
                let mut rec = match next_rec.take() {
                    Some(r) => r,
                    None => match rec_rx.recv().await {
                        Some(r) => r,
                        None => break,
                    },
                };

                if rec.resp.rcode() == RCODE_NO_ERROR && rec.resp.question.len() == 1 {
                    let q0 = rec.resp.question[0].clone();
                    rec.resp.answer = vec![Rr {
                        name: q0.name.clone(),
                        rr_type: q0.qtype,
                        class: q0.qclass,
                        ttl: RESPONSE_TTL,
                        data: Vec::new(),
                    }];

                    let mut payload = Vec::new();
                    let mut remaining = max_encoded_payload as isize;
                    let mut first_wait = true;

                    loop {
                        let pkt_opt = if let Some(imm) = tt_tx.try_pop_outgoing(&rec.client_id) {
                            Some(imm)
                        } else if first_wait {
                            tokio::select! {
                                p = tt_tx.pop_outgoing(&rec.client_id) => p,
                                incoming = rec_rx.recv() => {
                                    next_rec = incoming;
                                    None
                                }
                                _ = tokio::time::sleep(MAX_RESPONSE_DELAY) => None,
                            }
                        } else {
                            None
                        };
                        first_wait = false;

                        let Some(p) = pkt_opt else {
                            break;
                        };
                        if p.is_empty() {
                            break;
                        }

                        remaining -= (2 + p.len()) as isize;
                        if !payload.is_empty() && remaining < 0 {
                            tt_tx.stash(&rec.client_id, p);
                            break;
                        }
                        if let Ok(len_u16) = u16::try_from(p.len()) {
                            payload.extend_from_slice(&len_u16.to_be_bytes());
                            payload.extend_from_slice(&p);
                        }
                    }

                    if encode_response_payload(&mut rec.resp, &payload, &domain_tx).is_err() {
                        continue;
                    }
                }

                if let Ok(mut wire) = rec.resp.to_wire() {
                    if wire.len() > max_udp_payload {
                        wire.truncate(max_udp_payload);
                        if wire.len() >= 3 {
                            wire[2] |= 0x02; // TC = 1
                        }
                    }
                    let _ = sock_tx.send_to(&wire, rec.addr).await;
                }
            }
        });

        // Upstream UDP receiver + optional fallback NAT
        let fallback_sessions: FallbackSessionMap = Arc::new(Mutex::new(HashMap::new()));
        let sock_rx = dns_sock;
        let tt_rx = tt_conn.clone();
        let closed_rx = closed.clone();
        let stats_rx = stats.clone();
        let fallback_target = cfg.fallback_udp;

        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    _ = tt_rx.close_notify().notified() => break,
                    res = sock_rx.recv_from(&mut buf) => {
                        let Ok((n, peer_addr)) = res else { break };
                        if closed_rx.load(Ordering::Acquire) {
                            break;
                        }
                        stats_rx.total_queries.fetch_add(1, Ordering::Relaxed);
                        let pkt_slice = &buf[..n];

                        let Ok(query) = Message::from_wire(pkt_slice) else {
                            if let Some(fb_addr) = fallback_target {
                                forward_fallback_udp(&sock_rx, &fallback_sessions, pkt_slice, peer_addr, fb_addr).await;
                            }
                            continue;
                        };

                        let (Some(mut resp), payload_opt) = response_for_query(
                            &query,
                            &domain,
                            record_type,
                            max_udp_payload,
                        ) else {
                            continue;
                        };

                        let mut client_id = ClientId(Vec::new());
                        if let Some(payload) = payload_opt {
                            if payload.len() < wire_config.client_id_size {
                                if resp.rcode() == RCODE_NO_ERROR {
                                    resp.flags |= RCODE_NAME_ERROR;
                                }
                            } else {
                                client_id = ClientId::from_bytes(&payload[..wire_config.client_id_size]);
                                let mut rest = &payload[wire_config.client_id_size..];
                                while let Some(kcp_pkt) = next_upstream_packet(&mut rest, wire_config.is_dnstt()) {
                                    if !kcp_pkt.is_empty() {
                                        tt_rx.queue_incoming(kcp_pkt, client_id.clone()).await;
                                    }
                                }
                            }
                        }

                        if resp.rcode() == RCODE_NO_ERROR {
                            stats_rx.valid_queries.fetch_add(1, Ordering::Relaxed);
                        }
                        let _ = rec_tx.try_send(PendingResponse {
                            resp,
                            addr: peer_addr,
                            client_id,
                        });
                    }
                }
            }
            listener.close();
        });

        Ok(Self {
            local_addr,
            pubkey,
            stats,
            closed,
            tt_conn,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn pubkey(&self) -> &[u8; KEY_LEN] {
        &self.pubkey
    }

    pub fn pubkey_hex(&self) -> String {
        hex::encode(self.pubkey)
    }

    pub fn stats(&self) -> Arc<ServerStats> {
        self.stats.clone()
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.tt_conn.close();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.close();
    }
}

async fn forward_fallback_udp(
    main_sock: &Arc<UdpSocket>,
    sessions: &FallbackSessionMap,
    packet: &[u8],
    client_addr: SocketAddr,
    fallback_addr: SocketAddr,
) {
    let existing = {
        let mut map = sessions.lock();
        let now = Instant::now();
        map.retain(|_, (_, ts)| now.duration_since(*ts) < FALLBACK_IDLE_TIMEOUT);
        if let Some((sock, ts)) = map.get_mut(&client_addr) {
            *ts = now;
            Some(sock.clone())
        } else {
            None
        }
    };

    let proxy_sock = match existing {
        Some(s) => s,
        None => {
            let bind_addr: SocketAddr = if fallback_addr.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            let Ok(s) = UdpSocket::bind(bind_addr).await else {
                return;
            };
            let s = Arc::new(s);
            sessions
                .lock()
                .insert(client_addr, (s.clone(), Instant::now()));
            let s_rx = s.clone();
            let main_cl = main_sock.clone();
            tokio::spawn(async move {
                let mut rbuf = vec![0u8; 65535];
                while let Ok(Ok((n, _))) =
                    tokio::time::timeout(FALLBACK_IDLE_TIMEOUT, s_rx.recv_from(&mut rbuf)).await
                {
                    let _ = main_cl.send_to(&rbuf[..n], client_addr).await;
                }
            });
            s
        }
    };
    let _ = proxy_sock.send_to(packet, fallback_addr).await;
}

fn next_upstream_packet(rest: &mut &[u8], is_dnstt: bool) -> Option<Vec<u8>> {
    if is_dnstt {
        loop {
            if rest.is_empty() {
                return None;
            }
            let prefix = rest[0];
            *rest = &rest[1..];
            if prefix >= 224 {
                let pad_len = usize::from(prefix - 224);
                if rest.len() < pad_len {
                    return None;
                }
                *rest = &rest[pad_len..];
            } else {
                let len = usize::from(prefix);
                if rest.len() < len {
                    return None;
                }
                let out = rest[..len].to_vec();
                *rest = &rest[len..];
                return Some(out);
            }
        }
    } else {
        if rest.is_empty() {
            return None;
        }
        let len = usize::from(rest[0]);
        *rest = &rest[1..];
        if rest.len() < len {
            return None;
        }
        let out = rest[..len].to_vec();
        *rest = &rest[len..];
        Some(out)
    }
}

fn response_for_query(
    query: &Message,
    domain: &Name,
    expected_qtype: u16,
    max_udp_payload: usize,
) -> (Option<Message>, Option<Vec<u8>>) {
    if query.flags & 0x8000 != 0 {
        return (None, None);
    }

    let mut resp = Message {
        id: query.id,
        flags: 0x8000,
        question: query.question.clone(),
        answer: Vec::new(),
        authority: Vec::new(),
        additional: Vec::new(),
    };

    let mut payload_size = 0usize;
    for rr in &query.additional {
        if rr.rr_type != RR_TYPE_OPT {
            continue;
        }
        if !resp.additional.is_empty() {
            resp.flags |= RCODE_FORMAT_ERROR;
            return (Some(resp), None);
        }
        resp.additional.push(Rr {
            name: Name::default(),
            rr_type: RR_TYPE_OPT,
            class: 4096,
            ttl: 0,
            data: Vec::new(),
        });
        let version = (rr.ttl >> 16) & 0xff;
        if version != 0 {
            resp.flags |= EXTENDED_RCODE_BAD_VERS & 0x0f;
            resp.additional[0].ttl = u32::from(EXTENDED_RCODE_BAD_VERS >> 4) << 24;
            return (Some(resp), None);
        }
        payload_size = usize::from(rr.class);
    }
    if payload_size < 512 {
        payload_size = 512;
    }

    if query.question.len() != 1 {
        resp.flags |= RCODE_FORMAT_ERROR;
        return (Some(resp), None);
    }
    let question = &query.question[0];
    let Some(prefix) = question.name.trim_suffix(domain) else {
        resp.flags |= RCODE_NAME_ERROR;
        return (Some(resp), None);
    };
    resp.flags |= 0x0400; // AA = 1

    if query.opcode() != 0 {
        resp.flags |= RCODE_NOT_IMPLEMENTED;
        return (Some(resp), None);
    }

    if question.qtype != expected_qtype {
        resp.flags |= RCODE_NAME_ERROR;
        return (Some(resp), None);
    }

    let mut upper = Vec::new();
    for label in &prefix.0 {
        for &b in label {
            upper.push(b.to_ascii_uppercase());
        }
    }
    let decoded = if upper.is_empty() {
        Vec::new()
    } else {
        match BASE32_NOPAD.decode(&upper) {
            Ok(d) => d,
            Err(_) => {
                resp.flags |= RCODE_NAME_ERROR;
                return (Some(resp), None);
            }
        }
    };

    if payload_size < max_udp_payload {
        resp.flags |= RCODE_FORMAT_ERROR;
        return (Some(resp), None);
    }

    (Some(resp), Some(decoded))
}

fn encode_response_payload(
    resp: &mut Message,
    data: &[u8],
    domain: &Name,
) -> Result<(), VayDnsError> {
    let q0 = resp.question[0].clone();
    match q0.qtype {
        RR_TYPE_A | RR_TYPE_AAAA => {
            let chunks = if q0.qtype == RR_TYPE_A {
                encode_rdata_a(data)
            } else {
                encode_rdata_aaaa(data)
            };
            resp.answer = chunks
                .into_iter()
                .map(|chunk| Rr {
                    name: q0.name.clone(),
                    rr_type: q0.qtype,
                    class: q0.qclass,
                    ttl: RESPONSE_TTL,
                    data: chunk,
                })
                .collect();
        }
        RR_TYPE_CNAME => {
            resp.answer[0].data = encode_rdata_cname(data, domain)?;
        }
        RR_TYPE_NS => {
            resp.answer[0].data = encode_rdata_ns(data, domain)?;
        }
        RR_TYPE_MX => {
            resp.answer[0].data = encode_rdata_mx(data, domain)?;
        }
        RR_TYPE_SRV => {
            resp.answer[0].data = encode_rdata_srv(data, domain)?;
        }
        _ => {
            resp.answer[0].data = encode_rdata_txt(data);
        }
    }
    Ok(())
}

fn max_length_name() -> Name {
    Name::new(vec![
        vec![b'A'; 63],
        vec![b'A'; 63],
        vec![b'A'; 63],
        vec![b'A'; 61],
    ])
    .expect("255-octet max name")
}

fn compute_max_encoded_payload_txt(limit: usize, qtype: u16) -> usize {
    let max_name = max_length_name();
    let q_limit = u16::try_from(limit).unwrap_or(u16::MAX);
    let query = Message {
        id: 0,
        flags: 0,
        question: vec![Question {
            name: max_name.clone(),
            qtype,
            qclass: CLASS_IN,
        }],
        answer: Vec::new(),
        authority: Vec::new(),
        additional: vec![Rr {
            name: Name::default(),
            rr_type: RR_TYPE_OPT,
            class: q_limit,
            ttl: 0,
            data: Vec::new(),
        }],
    };
    let (Some(mut resp), _) = response_for_query(&query, &Name::default(), qtype, limit) else {
        return 0;
    };
    resp.answer = vec![Rr {
        name: max_name,
        rr_type: qtype,
        class: CLASS_IN,
        ttl: RESPONSE_TTL,
        data: Vec::new(),
    }];

    let mut low = 0usize;
    let mut high = 32768usize;
    while low + 1 < high {
        let mid = (low + high) / 2;
        resp.answer[0].data = encode_rdata_txt(&vec![0u8; mid]);
        if resp.to_wire().is_ok_and(|w| w.len() <= limit) {
            low = mid;
        } else {
            high = mid;
        }
    }
    low
}

fn compute_max_encoded_payload_name_based(domain: &Name) -> usize {
    let available = 255usize.saturating_sub(domain.wire_len());
    if available == 0 {
        return 0;
    }
    let encoded_bytes = available * 63 / 64;
    encoded_bytes * 5 / 8
}

fn compute_max_encoded_payload_multi_rr(limit: usize, qtype: u16, chunk_size: usize) -> usize {
    let max_name = max_length_name();
    let q_limit = u16::try_from(limit).unwrap_or(u16::MAX);
    let query = Message {
        id: 0,
        flags: 0,
        question: vec![Question {
            name: max_name.clone(),
            qtype,
            qclass: CLASS_IN,
        }],
        answer: Vec::new(),
        authority: Vec::new(),
        additional: vec![Rr {
            name: Name::default(),
            rr_type: RR_TYPE_OPT,
            class: q_limit,
            ttl: 0,
            data: Vec::new(),
        }],
    };
    let (Some(mut resp), _) = response_for_query(&query, &Name::default(), qtype, limit) else {
        return 0;
    };

    let mut low = 0usize;
    let mut high = 32768usize;
    while low + 1 < high {
        let mid = (low + high) / 2;
        let num_chunks = (2 + mid).div_ceil(chunk_size);
        resp.answer = (0..num_chunks)
            .map(|_| Rr {
                name: max_name.clone(),
                rr_type: qtype,
                class: CLASS_IN,
                ttl: RESPONSE_TTL,
                data: vec![0u8; chunk_size],
            })
            .collect();
        if resp.to_wire().is_ok_and(|w| w.len() <= limit) {
            low = mid;
        } else {
            high = mid;
        }
    }
    low
}
