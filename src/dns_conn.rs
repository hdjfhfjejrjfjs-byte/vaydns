use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rand::RngCore;
use tokio::sync::mpsc;

use crate::dns::{
    CLASS_IN, Message, Name, Question, RCODE_NO_ERROR, RR_TYPE_A, RR_TYPE_AAAA, RR_TYPE_CNAME,
    RR_TYPE_MX, RR_TYPE_NS, RR_TYPE_OPT, RR_TYPE_SRV, Rr, decode_rdata_a, decode_rdata_aaaa,
    decode_rdata_cname, decode_rdata_mx, decode_rdata_ns, decode_rdata_srv, decode_rdata_txt,
    dns_name_capacity, encode_payload_as_labels,
};
use crate::error::VayDnsError;
use crate::transport::DnsTransport;
use crate::turbotunnel::{
    ClientId, DummyAddr, ForgedStats, QueueOverflowMode, QueuePacketConn, RateLimiter, WireConfig,
};

const INIT_POLL_DELAY: Duration = Duration::from_millis(500);
const MAX_POLL_DELAY: Duration = Duration::from_secs(10);
const POLL_DELAY_MULTIPLIER: f64 = 2.0;
const POLL_LIMIT: usize = 8;
const POLL_NONCE_LEN: usize = 4;

#[derive(Clone, Debug)]
pub struct DnsConnOptions {
    pub domain: Name,
    pub record_type: u16,
    pub wire_config: WireConfig,
    pub authoritative: bool,
    pub max_qps: f64,
    pub max_qname_len: usize,
    pub max_num_labels: usize,
    pub queue_size: usize,
    pub overflow_mode: QueueOverflowMode,
}

impl DnsConnOptions {
    pub fn upstream_mtu(&self) -> Result<usize, VayDnsError> {
        let mut cap = dns_name_capacity(&self.domain);
        if self.max_qname_len > 0 && self.max_qname_len < 253 {
            let domain_wire = self.domain.wire_len();
            if self.max_qname_len <= domain_wire {
                return Err(VayDnsError::Config(format!(
                    "domain {} exceeds max_qname_len {}",
                    self.domain, self.max_qname_len
                )));
            }
            let avail_wire = self.max_qname_len - domain_wire;
            let enc_cap = avail_wire * 63 / 64;
            cap = cap.min(enc_cap * 5 / 8);
        }
        if self.max_num_labels > 0 {
            let enc_cap = self.max_num_labels * 63;
            cap = cap.min(enc_cap * 5 / 8);
        }
        let max_pkt = if self.wire_config.is_dnstt() {
            223usize
        } else {
            255usize
        };
        let overhead = self.wire_config.client_id_size
            + 1
            + if self.wire_config.is_dnstt() { 4 } else { 0 };
        if cap <= overhead + 28 {
            return Err(VayDnsError::Config(format!(
                "domain {} leaves insufficient QNAME capacity ({cap} bytes)",
                self.domain
            )));
        }
        Ok((cap - overhead).min(max_pkt))
    }
}

/// Encodes KCP packets into DNS queries and decodes DNS responses back into KCP packets,
/// driving adaptive empty polling for downstream traffic.
pub struct DnsPacketConn {
    client_id: ClientId,
    queue: Arc<QueuePacketConn<DummyAddr>>,
    transport: Arc<dyn DnsTransport>,
    forged_stats: Arc<ForgedStats>,
    closed: Arc<AtomicBool>,
}

impl DnsPacketConn {
    pub fn new(transport: Arc<dyn DnsTransport>, opts: DnsConnOptions) -> Arc<Self> {
        let client_id = ClientId::random(opts.wire_config.client_id_size);
        let queue = QueuePacketConn::new(None, opts.queue_size, opts.overflow_mode);
        let forged_stats = transport
            .forged_stats()
            .unwrap_or_else(|| Arc::new(ForgedStats::default()));
        let closed = Arc::new(AtomicBool::new(false));
        let limiter = RateLimiter::new(opts.max_qps);
        let (poll_tx, mut poll_rx) = mpsc::channel::<()>(POLL_LIMIT);

        let conn = Arc::new(Self {
            client_id: client_id.clone(),
            queue: queue.clone(),
            transport: transport.clone(),
            forged_stats: forged_stats.clone(),
            closed: closed.clone(),
        });

        // Sender + adaptive poller task
        let q_tx = queue.clone();
        let tr_tx = transport.clone();
        let closed_tx = closed.clone();
        let opts_tx = opts.clone();
        let cid_tx = client_id;
        tokio::spawn(async move {
            let mut poll_delay = INIT_POLL_DELAY;
            let timer = tokio::time::sleep(poll_delay);
            tokio::pin!(timer);

            loop {
                if closed_tx.load(Ordering::Acquire) {
                    break;
                }

                enum SendItem {
                    Packet(Vec<u8>),
                    Poll,
                    Closed,
                }

                let item = tokio::select! {
                    _ = q_tx.close_notify().notified() => SendItem::Closed,
                    pkt_opt = q_tx.pop_outgoing(&DummyAddr) => {
                        match pkt_opt {
                            Some(p) => SendItem::Packet(p),
                            None => SendItem::Closed,
                        }
                    }
                    recv_poll = poll_rx.recv() => {
                        match recv_poll {
                            Some(()) => SendItem::Poll,
                            None => SendItem::Closed,
                        }
                    }
                    _ = &mut timer => SendItem::Poll,
                };

                match item {
                    SendItem::Closed => break,
                    SendItem::Packet(p) => {
                        poll_delay = INIT_POLL_DELAY;
                        timer
                            .as_mut()
                            .reset(tokio::time::Instant::now() + poll_delay);
                        if let Some(lim) = &limiter {
                            lim.wait().await;
                        }
                        if let Ok(wire) = build_dns_query(&cid_tx, Some(&p), &opts_tx) {
                            let _ = tr_tx.send_query(wire).await;
                        }
                    }
                    SendItem::Poll => {
                        let next_secs =
                            (poll_delay.as_secs_f64() * POLL_DELAY_MULTIPLIER).min(MAX_POLL_DELAY.as_secs_f64());
                        poll_delay = Duration::from_secs_f64(next_secs);
                        timer
                            .as_mut()
                            .reset(tokio::time::Instant::now() + poll_delay);
                        if let Some(lim) = &limiter {
                            lim.wait().await;
                        }
                        if let Ok(wire) = build_dns_query(&cid_tx, None, &opts_tx) {
                            let _ = tr_tx.send_query(wire).await;
                        }
                    }
                }
            }
        });

        // Receiver task
        let q_rx = queue;
        let tr_rx = transport;
        let closed_rx = closed;
        let stats_rx = forged_stats;
        tokio::spawn(async move {
            while !closed_rx.load(Ordering::Acquire) {
                let Ok(raw) = tr_rx.recv_response().await else {
                    break;
                };
                let Ok(resp) = Message::from_wire(&raw) else {
                    continue;
                };
                if resp.flags & 0x8000 == 0 {
                    continue;
                }
                let rcode = resp.rcode();
                if rcode != RCODE_NO_ERROR {
                    stats_rx.record(rcode);
                    continue;
                }
                let Ok(payload) = extract_dns_response_payload(&resp, opts.record_type, &opts.domain)
                else {
                    continue;
                };
                if payload.is_empty() {
                    continue;
                }
                let mut off = 0usize;
                let mut got_any = false;
                while off + 2 <= payload.len() {
                    let pkt_len = usize::from(u16::from_be_bytes([payload[off], payload[off + 1]]));
                    off += 2;
                    if off + pkt_len > payload.len() {
                        break;
                    }
                    q_rx.queue_incoming(payload[off..off + pkt_len].to_vec(), DummyAddr)
                        .await;
                    off += pkt_len;
                    got_any = true;
                }
                if got_any {
                    for _ in 0..2 {
                        if poll_tx.try_send(()).is_err() {
                            break;
                        }
                    }
                }
            }
            q_rx.close();
        });

        conn
    }

    pub fn queue(&self) -> Arc<QueuePacketConn<DummyAddr>> {
        self.queue.clone()
    }

    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    pub fn forged_stats(&self) -> Arc<ForgedStats> {
        self.forged_stats.clone()
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.queue.close();
            self.transport.close();
        }
    }
}

fn build_dns_query(
    client_id: &ClientId,
    pkt: Option<&[u8]>,
    opts: &DnsConnOptions,
) -> Result<Vec<u8>, VayDnsError> {
    let mut raw = Vec::with_capacity(64 + pkt.map_or(0, |p| p.len()));
    raw.extend_from_slice(client_id.as_bytes());

    let mut rng = rand::thread_rng();
    if opts.wire_config.is_dnstt() {
        let pad_len: usize = if pkt.is_some() { 3 } else { 8 };
        raw.push((224 + pad_len) as u8);
        let start = raw.len();
        raw.resize(start + pad_len, 0);
        rng.fill_bytes(&mut raw[start..]);
        if let Some(p) = pkt {
            if p.len() >= 224 {
                return Err(VayDnsError::Dns(
                    "packet exceeds 223-byte dnstt-compat limit".to_string(),
                ));
            }
            raw.push(p.len() as u8);
            raw.extend_from_slice(p);
        }
    } else if let Some(p) = pkt {
        let len = u8::try_from(p.len()).map_err(|_| {
            VayDnsError::Dns("packet exceeds 255-byte QNAME packet limit".to_string())
        })?;
        raw.push(len);
        raw.extend_from_slice(p);
    } else {
        // VayDNS poll query: [ClientID:N][Nonce:4] for recursive resolver cache busting.
        let start = raw.len();
        raw.resize(start + POLL_NONCE_LEN, 0);
        rng.fill_bytes(&mut raw[start..]);
        raw[start] |= 0x80;
    }

    let qname = encode_payload_as_labels(&raw, &opts.domain)?;
    let id = (rng.next_u32() & 0xffff) as u16;
    let flags = if opts.authoritative { 0x0000 } else { 0x0100 };

    let msg = Message {
        id,
        flags,
        question: vec![Question {
            name: qname,
            qtype: opts.record_type,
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

pub fn extract_dns_response_payload(
    resp: &Message,
    expected_type: u16,
    domain: &Name,
) -> Result<Vec<u8>, VayDnsError> {
    match expected_type {
        RR_TYPE_A => {
            let chunks: Vec<&[u8]> = resp
                .answer
                .iter()
                .filter(|rr| rr.rr_type == RR_TYPE_A)
                .map(|rr| rr.data.as_slice())
                .collect();
            if chunks.is_empty() {
                return Ok(Vec::new());
            }
            decode_rdata_a(chunks)
        }
        RR_TYPE_AAAA => {
            let chunks: Vec<&[u8]> = resp
                .answer
                .iter()
                .filter(|rr| rr.rr_type == RR_TYPE_AAAA)
                .map(|rr| rr.data.as_slice())
                .collect();
            if chunks.is_empty() {
                return Ok(Vec::new());
            }
            decode_rdata_aaaa(chunks)
        }
        _ => {
            for rr in &resp.answer {
                if rr.rr_type != expected_type {
                    continue;
                }
                return match expected_type {
                    RR_TYPE_CNAME => decode_rdata_cname(&rr.data, domain),
                    RR_TYPE_NS => decode_rdata_ns(&rr.data, domain),
                    RR_TYPE_MX => decode_rdata_mx(&rr.data, domain),
                    RR_TYPE_SRV => decode_rdata_srv(&rr.data, domain),
                    _ => decode_rdata_txt(&rr.data),
                };
            }
            Ok(Vec::new())
        }
    }
}
