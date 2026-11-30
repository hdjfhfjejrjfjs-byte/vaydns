use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rand::RngCore;
use tokio::sync::{Notify, mpsc};

use crate::error::VayDnsError;

pub const DEFAULT_QUEUE_SIZE: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QueueOverflowMode {
    #[default]
    Drop,
    Block,
}

pub fn parse_queue_overflow_mode(s: &str) -> Result<QueueOverflowMode, VayDnsError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "drop" => Ok(QueueOverflowMode::Drop),
        "block" => Ok(QueueOverflowMode::Block),
        other => Err(VayDnsError::Config(format!(
            "invalid queue overflow mode {other:?} (expected \"drop\" or \"block\")"
        ))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireConfig {
    pub client_id_size: usize,
    pub compat: bool,
}

impl Default for WireConfig {
    fn default() -> Self {
        Self {
            client_id_size: 2,
            compat: false,
        }
    }
}

impl WireConfig {
    pub fn vaydns(client_id_size: usize) -> Self {
        Self {
            client_id_size: client_id_size.max(1),
            compat: false,
        }
    }

    pub fn dnstt_compat() -> Self {
        Self {
            client_id_size: 8,
            compat: true,
        }
    }

    pub fn is_dnstt(&self) -> bool {
        self.compat
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ClientId(pub Vec<u8>);

impl ClientId {
    pub fn random(size: usize) -> Self {
        let mut b = vec![0u8; size.max(1)];
        rand::thread_rng().fill_bytes(&mut b);
        Self(b)
    }

    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClientId({})", hex::encode(&self.0))
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(&self.0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct DummyAddr;

struct RemotePeerQueue {
    last_seen: Mutex<Instant>,
    send_tx: mpsc::Sender<Vec<u8>>,
    send_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>>,
    stash: Mutex<Option<Vec<u8>>>,
    notify: Arc<Notify>,
}

/// Async packet queue mirroring `turbotunnel.QueuePacketConn` with per-peer
/// outgoing queues, single-packet stash, and optional idle peer eviction.
pub struct QueuePacketConn<A: Clone + Eq + Hash + Send + Sync + 'static> {
    incoming_tx: mpsc::Sender<(Vec<u8>, A)>,
    incoming_rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, A)>>,
    remotes: Arc<Mutex<HashMap<A, Arc<RemotePeerQueue>>>>,
    queue_size: usize,
    overflow_mode: QueueOverflowMode,
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
}

impl<A: Clone + Eq + Hash + Send + Sync + 'static> QueuePacketConn<A> {
    pub fn new(
        timeout: Option<Duration>,
        queue_size: usize,
        overflow_mode: QueueOverflowMode,
    ) -> Arc<Self> {
        let qsize = if queue_size == 0 {
            DEFAULT_QUEUE_SIZE
        } else {
            queue_size
        };
        let (incoming_tx, incoming_rx) = mpsc::channel(qsize);
        let remotes: Arc<Mutex<HashMap<A, Arc<RemotePeerQueue>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let close_notify = Arc::new(Notify::new());

        if let Some(ttl) = timeout.filter(|d| !d.is_zero()) {
            let remotes_bg = remotes.clone();
            let closed_bg = closed.clone();
            let close_notify_bg = close_notify.clone();
            let sweep = (ttl / 2).max(Duration::from_millis(250));
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = close_notify_bg.notified() => break,
                        _ = tokio::time::sleep(sweep) => {}
                    }
                    if closed_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let now = Instant::now();
                    remotes_bg
                        .lock()
                        .retain(|_, peer| now.duration_since(*peer.last_seen.lock()) < ttl);
                }
            });
        }

        Arc::new(Self {
            incoming_tx,
            incoming_rx: tokio::sync::Mutex::new(incoming_rx),
            remotes,
            queue_size: qsize,
            overflow_mode,
            closed,
            close_notify,
        })
    }

    fn peer_entry(&self, addr: &A) -> Arc<RemotePeerQueue> {
        let mut guard = self.remotes.lock();
        if let Some(existing) = guard.get(addr) {
            *existing.last_seen.lock() = Instant::now();
            return existing.clone();
        }
        let (send_tx, send_rx) = mpsc::channel(self.queue_size);
        let entry = Arc::new(RemotePeerQueue {
            last_seen: Mutex::new(Instant::now()),
            send_tx,
            send_rx: Arc::new(tokio::sync::Mutex::new(send_rx)),
            stash: Mutex::new(None),
            notify: Arc::new(Notify::new()),
        });
        guard.insert(addr.clone(), entry.clone());
        entry
    }

    pub async fn queue_incoming(&self, pkt: Vec<u8>, addr: A) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        match self.overflow_mode {
            QueueOverflowMode::Drop => {
                let _ = self.incoming_tx.try_send((pkt, addr));
            }
            QueueOverflowMode::Block => {
                tokio::select! {
                    _ = self.close_notify.notified() => {}
                    _ = self.incoming_tx.send((pkt, addr)) => {}
                }
            }
        }
    }

    pub fn try_queue_incoming(&self, pkt: Vec<u8>, addr: A) {
        if !self.closed.load(Ordering::Acquire) {
            let _ = self.incoming_tx.try_send((pkt, addr));
        }
    }

    pub async fn read_from(&self) -> io::Result<(Vec<u8>, A)> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "packet queue closed",
            ));
        }
        let mut rx = self.incoming_rx.lock().await;
        tokio::select! {
            _ = self.close_notify.notified() => Err(io::Error::new(io::ErrorKind::BrokenPipe, "packet queue closed")),
            res = rx.recv() => res.ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "packet queue closed")),
        }
    }

    pub async fn write_to(&self, pkt: Vec<u8>, addr: &A) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "packet queue closed",
            ));
        }
        let len = pkt.len();
        let entry = self.peer_entry(addr);
        match self.overflow_mode {
            QueueOverflowMode::Drop => {
                if entry.send_tx.try_send(pkt).is_ok() {
                    entry.notify.notify_one();
                }
            }
            QueueOverflowMode::Block => {
                tokio::select! {
                    _ = self.close_notify.notified() => {
                        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "packet queue closed"));
                    }
                    res = entry.send_tx.send(pkt) => {
                        if res.is_ok() {
                            entry.notify.notify_one();
                        }
                    }
                }
            }
        }
        Ok(len)
    }

    pub fn stash(&self, addr: &A, pkt: Vec<u8>) -> bool {
        let entry = self.peer_entry(addr);
        let mut guard = entry.stash.lock();
        if guard.is_none() {
            *guard = Some(pkt);
            entry.notify.notify_one();
            true
        } else {
            false
        }
    }

    pub fn try_pop_outgoing(&self, addr: &A) -> Option<Vec<u8>> {
        let entry = self.peer_entry(addr);
        if let Some(stashed) = entry.stash.lock().take() {
            return Some(stashed);
        }
        let mut rx = entry.send_rx.try_lock().ok()?;
        rx.try_recv().ok()
    }

    pub async fn pop_outgoing(&self, addr: &A) -> Option<Vec<u8>> {
        let entry = self.peer_entry(addr);
        loop {
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            if let Some(stashed) = entry.stash.lock().take() {
                return Some(stashed);
            }
            let notified = entry.notify.notified();
            {
                let mut rx = entry.send_rx.lock().await;
                if let Ok(pkt) = rx.try_recv() {
                    return Some(pkt);
                }
            }
            tokio::select! {
                _ = self.close_notify.notified() => return None,
                _ = notified => {}
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn close_notify(&self) -> &Notify {
        &self.close_notify
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.close_notify.notify_waiters();
            let peers: Vec<Arc<RemotePeerQueue>> =
                self.remotes.lock().values().cloned().collect();
            for p in peers {
                p.notify.notify_waiters();
            }
        }
    }
}

/// Atomic counters for non-NOERROR DNS responses skipped by UDP workers.
#[derive(Default, Debug)]
pub struct ForgedStats {
    total: AtomicU64,
    by_rcode: [AtomicU64; 16],
}

impl ForgedStats {
    pub fn record(&self, rcode: u16) {
        self.total.fetch_add(1, Ordering::Relaxed);
        self.by_rcode[(rcode & 0x0f) as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    pub fn rcode_count(&self, rcode: u16) -> u64 {
        self.by_rcode[(rcode & 0x0f) as usize].load(Ordering::Relaxed)
    }
}

/// Token-bucket QPS limiter used by `DnsPacketConn`.
pub struct RateLimiter {
    rate_qps: f64,
    state: Mutex<(f64, Instant)>,
    burst: f64,
}

impl RateLimiter {
    pub fn new(max_qps: f64) -> Option<Arc<Self>> {
        if max_qps <= 0.0 || !max_qps.is_finite() {
            return None;
        }
        let burst = max_qps.ceil().max(2.0);
        Some(Arc::new(Self {
            rate_qps: max_qps,
            state: Mutex::new((burst, Instant::now())),
            burst,
        }))
    }

    pub async fn wait(&self) {
        loop {
            let sleep_dur = {
                let mut guard = self.state.lock();
                let now = Instant::now();
                let elapsed = now.duration_since(guard.1).as_secs_f64();
                guard.1 = now;
                guard.0 = (guard.0 + elapsed * self.rate_qps).min(self.burst);
                if guard.0 >= 1.0 {
                    guard.0 -= 1.0;
                    None
                } else {
                    let needed = (1.0 - guard.0) / self.rate_qps;
                    Some(Duration::from_secs_f64(needed.max(0.001)))
                }
            };
            match sleep_dur {
                None => return,
                Some(d) => tokio::time::sleep(d).await,
            }
        }
    }
}

/// Parses weighted label lists such as `"2*apple,orange,10*cookie"`.
pub fn parse_weighted_list(s: &str) -> Result<(Vec<u32>, Vec<String>), VayDnsError> {
    #[derive(Clone)]
    enum Tok {
        Eof,
        Comma,
        Asterisk,
        Text(String),
    }

    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let next_tok = |i: &mut usize| -> Result<Tok, VayDnsError> {
        if *i >= bytes.len() {
            return Ok(Tok::Eof);
        }
        if bytes[*i] == b',' {
            *i += 1;
            return Ok(Tok::Comma);
        }
        if bytes[*i] == b'*' {
            *i += 1;
            return Ok(Tok::Asterisk);
        }
        let mut out = Vec::new();
        while *i < bytes.len() && bytes[*i] != b',' && bytes[*i] != b'*' {
            if bytes[*i] == b'\\' {
                *i += 1;
                if *i >= bytes.len() {
                    return Err(VayDnsError::Config(
                        "trailing backslash in weighted list".to_string(),
                    ));
                }
            }
            out.push(bytes[*i]);
            *i += 1;
        }
        let text = String::from_utf8(out)
            .map_err(|e| VayDnsError::Config(format!("invalid UTF-8 in weighted list: {e}")))?;
        Ok(Tok::Text(text))
    };

    let mut weights = Vec::new();
    let mut labels = Vec::new();

    loop {
        let first = next_tok(&mut idx)?;
        let first_text = match first {
            Tok::Text(t) => t,
            _ => {
                return Err(VayDnsError::Config(
                    "expected entry in weighted list".to_string(),
                ));
            }
        };

        let saved = idx;
        let peek = next_tok(&mut idx)?;
        let (weight, label) = match peek {
            Tok::Asterisk => {
                let w: u32 = first_text.parse().map_err(|e| {
                    VayDnsError::Config(format!("invalid weight {first_text:?}: {e}"))
                })?;
                match next_tok(&mut idx)? {
                    Tok::Text(lbl) => (w, lbl),
                    _ => {
                        return Err(VayDnsError::Config(
                            "expected label after '*'".to_string(),
                        ));
                    }
                }
            }
            _ => {
                idx = saved;
                (1u32, first_text)
            }
        };

        weights.push(weight);
        labels.push(label);

        match next_tok(&mut idx)? {
            Tok::Eof => break,
            Tok::Comma => continue,
            _ => {
                return Err(VayDnsError::Config(
                    "expected ',' or end of weighted list".to_string(),
                ));
            }
        }
    }

    Ok((weights, labels))
}

/// Cryptographically samples an index according to `weights`.
pub fn sample_weighted(weights: &[u32]) -> Result<usize, VayDnsError> {
    let sum: u64 = weights.iter().map(|&w| u64::from(w)).sum();
    if sum == 0 {
        return Err(VayDnsError::Config(
            "total weight in weighted list is zero".to_string(),
        ));
    }
    let mut rng = rand::thread_rng();
    let mut r = rng.next_u64() % sum;
    for (i, &w) in weights.iter().enumerate() {
        let wu = u64::from(w);
        if r < wu {
            return Ok(i);
        }
        r -= wu;
    }
    Ok(weights.len() - 1)
}
