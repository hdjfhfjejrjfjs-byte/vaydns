use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::Hash;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use parking_lot::Mutex;
use sing::{AsyncStream, Socksaddr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};

use crate::turbotunnel::QueuePacketConn;

pub const IKCP_OVERHEAD: usize = 24;
pub const IKCP_CMD_PUSH: u8 = 81;
pub const IKCP_CMD_ACK: u8 = 82;
pub const IKCP_CMD_WASK: u8 = 83;
pub const IKCP_CMD_WINS: u8 = 84;

const IKCP_ASK_SEND: u32 = 1;
const IKCP_ASK_TELL: u32 = 2;
const IKCP_RTO_NDL: u32 = 30;
const IKCP_RTO_MIN: u32 = 100;
const IKCP_RTO_DEF: u32 = 200;
const IKCP_RTO_MAX: u32 = 60_000;
const IKCP_PROBE_INIT: u32 = 7_000;
const IKCP_PROBE_LIMIT: u32 = 120_000;

#[derive(Debug, Clone)]
pub struct KcpParams {
    pub mtu: usize,
    pub snd_wnd: u32,
    pub rcv_wnd: u32,
    pub nodelay: bool,
    pub interval_ms: u32,
    pub fast_resend: u32,
    pub nocwnd: bool,
    pub stream_mode: bool,
}

impl Default for KcpParams {
    fn default() -> Self {
        Self {
            mtu: 1200,
            snd_wnd: 128,
            rcv_wnd: 128,
            nodelay: false,
            interval_ms: 20,
            fast_resend: 0,
            nocwnd: true,
            stream_mode: true,
        }
    }
}

#[derive(Clone, Debug)]
struct Segment {
    conv: u32,
    cmd: u8,
    frg: u8,
    wnd: u16,
    ts: u32,
    sn: u32,
    una: u32,
    data: Vec<u8>,
    resend_ts: u32,
    rto: u32,
    fastack: u32,
    xmit: u32,
}

impl Segment {
    fn new_data(conv: u32, frg: u8, data: Vec<u8>) -> Self {
        Self {
            conv,
            cmd: IKCP_CMD_PUSH,
            frg,
            wnd: 0,
            ts: 0,
            sn: 0,
            una: 0,
            data,
            resend_ts: 0,
            rto: IKCP_RTO_DEF,
            fastack: 0,
            xmit: 0,
        }
    }

    fn encode_header(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.conv.to_le_bytes());
        out.push(self.cmd);
        out.push(self.frg);
        out.extend_from_slice(&self.wnd.to_le_bytes());
        out.extend_from_slice(&self.ts.to_le_bytes());
        out.extend_from_slice(&self.sn.to_le_bytes());
        out.extend_from_slice(&self.una.to_le_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
    }
}

/// Standard 24-byte little-endian skywind3000 KCP state machine compatible with `xtaci/kcp-go/v5`
/// (`block = nil`, `dataShards = 0`, `parityShards = 0`).
pub struct KcpEngine {
    conv: u32,
    mtu: usize,
    mss: usize,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    snd_wnd: u32,
    rcv_wnd: u32,
    rmt_wnd: u32,
    cwnd: u32,
    ssthresh: u32,
    rx_rttval: i32,
    rx_srtt: i32,
    rx_rto: u32,
    rx_minrto: u32,
    nodelay: bool,
    fast_resend: u32,
    nocwnd: bool,
    stream_mode: bool,
    probe: u32,
    ts_probe: u32,
    probe_wait: u32,
    snd_queue: VecDeque<Segment>,
    snd_buf: VecDeque<Segment>,
    rcv_buf: BTreeMap<u32, Segment>,
    rcv_queue: VecDeque<Segment>,
    acklist: Vec<(u32, u32)>,
}

impl KcpEngine {
    pub fn new(conv: u32, params: &KcpParams) -> Self {
        let mtu = params.mtu.max(IKCP_OVERHEAD + 8);
        let mss = mtu - IKCP_OVERHEAD;
        let snd_wnd = params.snd_wnd.max(1);
        let rcv_wnd = params.rcv_wnd.max(1).min(u32::from(u16::MAX));
        Self {
            conv,
            mtu,
            mss,
            snd_una: 0,
            snd_nxt: 0,
            rcv_nxt: 0,
            snd_wnd,
            rcv_wnd,
            rmt_wnd: rcv_wnd,
            cwnd: snd_wnd,
            ssthresh: 2,
            rx_rttval: 0,
            rx_srtt: 0,
            rx_rto: IKCP_RTO_DEF,
            rx_minrto: if params.nodelay {
                IKCP_RTO_NDL
            } else {
                IKCP_RTO_MIN
            },
            nodelay: params.nodelay,
            fast_resend: params.fast_resend,
            nocwnd: params.nocwnd,
            stream_mode: params.stream_mode,
            probe: 0,
            ts_probe: 0,
            probe_wait: 0,
            snd_queue: VecDeque::new(),
            snd_buf: VecDeque::new(),
            rcv_buf: BTreeMap::new(),
            rcv_queue: VecDeque::new(),
            acklist: Vec::new(),
        }
    }

    pub fn conv(&self) -> u32 {
        self.conv
    }

    pub fn waitsnd(&self) -> usize {
        self.snd_buf.len() + self.snd_queue.len()
    }

    pub fn send(&mut self, mut buf: &[u8]) {
        if buf.is_empty() {
            return;
        }
        if self.stream_mode
            && let Some(back) = self.snd_queue.back_mut()
            && back.data.len() < self.mss
        {
            let cap = self.mss - back.data.len();
            let extend = cap.min(buf.len());
            back.data.extend_from_slice(&buf[..extend]);
            back.frg = 0;
            buf = &buf[extend..];
        }
        if buf.is_empty() {
            return;
        }
        let count = buf.len().div_ceil(self.mss);
        for i in 0..count {
            let size = self.mss.min(buf.len());
            let frg = if self.stream_mode {
                0
            } else {
                (count - i - 1).min(255) as u8
            };
            self.snd_queue
                .push_back(Segment::new_data(self.conv, frg, buf[..size].to_vec()));
            buf = &buf[size..];
        }
    }

    pub fn drain_stream(&mut self, out: &mut BytesMut) -> usize {
        let mut total = 0usize;
        while let Some(seg) = self.rcv_queue.pop_front() {
            total += seg.data.len();
            out.extend_from_slice(&seg.data);
        }
        self.move_rcv_buf_to_queue();
        total
    }

    fn move_rcv_buf_to_queue(&mut self) {
        while self.rcv_queue.len() < self.rcv_wnd as usize {
            if let Some(seg) = self.rcv_buf.remove(&self.rcv_nxt) {
                self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                self.rcv_queue.push_back(seg);
            } else {
                break;
            }
        }
    }

    fn update_ack(&mut self, rtt: i32) {
        if self.rx_srtt == 0 {
            self.rx_srtt = rtt;
            self.rx_rttval = rtt / 2;
        } else {
            let delta = (rtt - self.rx_srtt).abs();
            self.rx_rttval = (3 * self.rx_rttval + delta) / 4;
            self.rx_srtt = (7 * self.rx_srtt + rtt).max(1) / 8;
            if self.rx_srtt < 1 {
                self.rx_srtt = 1;
            }
        }
        let rto = self.rx_srtt + (4 * self.rx_rttval).max(20);
        self.rx_rto = (rto as u32).clamp(self.rx_minrto, IKCP_RTO_MAX);
    }

    fn shrink_buf(&mut self) {
        self.snd_una = match self.snd_buf.front() {
            Some(seg) => seg.sn,
            None => self.snd_nxt,
        };
    }

    fn parse_una(&mut self, una: u32) {
        while let Some(front) = self.snd_buf.front() {
            if una.wrapping_sub(front.sn) as i32 > 0 {
                self.snd_buf.pop_front();
            } else {
                break;
            }
        }
    }

    fn parse_ack(&mut self, sn: u32) {
        if (sn.wrapping_sub(self.snd_una) as i32) < 0 || (sn.wrapping_sub(self.snd_nxt) as i32) >= 0
        {
            return;
        }
        if let Some(pos) = self.snd_buf.iter().position(|s| s.sn == sn) {
            self.snd_buf.remove(pos);
        }
    }

    fn parse_fastack(&mut self, sn: u32, ts: u32) {
        if (sn.wrapping_sub(self.snd_una) as i32) < 0 || (sn.wrapping_sub(self.snd_nxt) as i32) >= 0
        {
            return;
        }
        for seg in &mut self.snd_buf {
            if (sn.wrapping_sub(seg.sn) as i32) < 0 {
                break;
            }
            if sn != seg.sn && (ts.wrapping_sub(seg.ts) as i32) >= 0 {
                seg.fastack = seg.fastack.saturating_add(1);
            }
        }
    }

    pub fn input(&mut self, mut data: &[u8], current_ms: u32) -> Result<(), &'static str> {
        if data.len() < IKCP_OVERHEAD {
            return Err("packet shorter than KCP header");
        }
        let prev_una = self.snd_una;
        let mut maxack = 0u32;
        let mut latest_ts = 0u32;
        let mut flag = false;

        while data.len() >= IKCP_OVERHEAD {
            let conv = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            if conv != self.conv {
                return Err("KCP conversation ID mismatch");
            }
            let cmd = data[4];
            let frg = data[5];
            let wnd = u16::from_le_bytes([data[6], data[7]]);
            let ts = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
            let sn = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
            let una = u32::from_le_bytes([data[16], data[17], data[18], data[19]]);
            let len = u32::from_le_bytes([data[20], data[21], data[22], data[23]]) as usize;
            data = &data[IKCP_OVERHEAD..];
            if data.len() < len {
                return Err("truncated KCP segment payload");
            }
            let seg_payload = &data[..len];
            data = &data[len..];

            if !matches!(
                cmd,
                IKCP_CMD_PUSH | IKCP_CMD_ACK | IKCP_CMD_WASK | IKCP_CMD_WINS
            ) {
                return Err("unknown KCP command");
            }

            self.rmt_wnd = u32::from(wnd);
            self.parse_una(una);
            self.shrink_buf();

            match cmd {
                IKCP_CMD_ACK => {
                    let rtt = current_ms.wrapping_sub(ts) as i32;
                    if rtt >= 0 {
                        self.update_ack(rtt);
                    }
                    self.parse_ack(sn);
                    self.shrink_buf();
                    if !flag {
                        flag = true;
                        maxack = sn;
                        latest_ts = ts;
                    } else if (sn.wrapping_sub(maxack) as i32) > 0 {
                        maxack = sn;
                        latest_ts = ts;
                    }
                }
                IKCP_CMD_PUSH => {
                    if (sn.wrapping_sub(self.rcv_nxt.wrapping_add(self.rcv_wnd)) as i32) < 0 {
                        self.acklist.push((sn, ts));
                        if (sn.wrapping_sub(self.rcv_nxt) as i32) >= 0 {
                            self.rcv_buf.entry(sn).or_insert_with(|| Segment {
                                conv,
                                cmd,
                                frg,
                                wnd,
                                ts,
                                sn,
                                una,
                                data: seg_payload.to_vec(),
                                resend_ts: 0,
                                rto: self.rx_rto,
                                fastack: 0,
                                xmit: 0,
                            });
                            self.move_rcv_buf_to_queue();
                        }
                    }
                }
                IKCP_CMD_WASK => {
                    self.probe |= IKCP_ASK_TELL;
                }
                IKCP_CMD_WINS => {}
                _ => {}
            }
        }

        if flag {
            self.parse_fastack(maxack, latest_ts);
        }
        if (self.snd_una.wrapping_sub(prev_una) as i32) > 0 && self.cwnd < self.rmt_wnd {
            if self.cwnd < self.ssthresh {
                self.cwnd += 1;
            } else {
                self.cwnd = (self.cwnd + 1).min(self.rmt_wnd);
            }
        }
        Ok(())
    }

    fn wnd_unused(&self) -> u16 {
        let used = self.rcv_queue.len() as u32;
        if used < self.rcv_wnd {
            (self.rcv_wnd - used).min(u32::from(u16::MAX)) as u16
        } else {
            0
        }
    }

    pub fn flush(&mut self, current_ms: u32) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        let mut cur_pkt = Vec::with_capacity(self.mtu);

        let push_segment = |packets: &mut Vec<Vec<u8>>, cur_pkt: &mut Vec<u8>, seg: &Segment, mtu: usize| {
            let needed = IKCP_OVERHEAD + seg.data.len();
            if !cur_pkt.is_empty() && cur_pkt.len() + needed > mtu {
                packets.push(std::mem::replace(cur_pkt, Vec::with_capacity(mtu)));
            }
            seg.encode_header(cur_pkt);
            if !seg.data.is_empty() {
                cur_pkt.extend_from_slice(&seg.data);
            }
        };

        let wnd = self.wnd_unused();

        // 1. Flush ACKs
        let acks = std::mem::take(&mut self.acklist);
        for (sn, ts) in acks {
            let seg = Segment {
                conv: self.conv,
                cmd: IKCP_CMD_ACK,
                frg: 0,
                wnd,
                ts,
                sn,
                una: self.rcv_nxt,
                data: Vec::new(),
                resend_ts: 0,
                rto: 0,
                fastack: 0,
                xmit: 0,
            };
            push_segment(&mut packets, &mut cur_pkt, &seg, self.mtu);
        }

        // 2. Window probing when rmt_wnd == 0
        if self.rmt_wnd == 0 {
            if self.probe_wait == 0 {
                self.probe_wait = IKCP_PROBE_INIT;
                self.ts_probe = current_ms.wrapping_add(self.probe_wait);
            } else if (current_ms.wrapping_sub(self.ts_probe) as i32) >= 0 {
                if self.probe_wait < IKCP_PROBE_INIT {
                    self.probe_wait = IKCP_PROBE_INIT;
                }
                self.probe_wait += self.probe_wait / 2;
                if self.probe_wait > IKCP_PROBE_LIMIT {
                    self.probe_wait = IKCP_PROBE_LIMIT;
                }
                self.ts_probe = current_ms.wrapping_add(self.probe_wait);
                self.probe |= IKCP_ASK_SEND;
            }
        } else {
            self.ts_probe = 0;
            self.probe_wait = 0;
        }

        if (self.probe & IKCP_ASK_SEND) != 0 {
            let seg = Segment {
                conv: self.conv,
                cmd: IKCP_CMD_WASK,
                frg: 0,
                wnd,
                ts: current_ms,
                sn: 0,
                una: self.rcv_nxt,
                data: Vec::new(),
                resend_ts: 0,
                rto: 0,
                fastack: 0,
                xmit: 0,
            };
            push_segment(&mut packets, &mut cur_pkt, &seg, self.mtu);
        }
        if (self.probe & IKCP_ASK_TELL) != 0 {
            let seg = Segment {
                conv: self.conv,
                cmd: IKCP_CMD_WINS,
                frg: 0,
                wnd,
                ts: current_ms,
                sn: 0,
                una: self.rcv_nxt,
                data: Vec::new(),
                resend_ts: 0,
                rto: 0,
                fastack: 0,
                xmit: 0,
            };
            push_segment(&mut packets, &mut cur_pkt, &seg, self.mtu);
        }
        self.probe = 0;

        // 3. Move queued segments into flight window
        let mut cwnd = self.snd_wnd.min(self.rmt_wnd);
        if !self.nocwnd {
            cwnd = cwnd.min(self.cwnd);
        }
        while (self.snd_nxt.wrapping_sub(self.snd_una) as i32) < (cwnd as i32) {
            if let Some(mut newseg) = self.snd_queue.pop_front() {
                newseg.conv = self.conv;
                newseg.cmd = IKCP_CMD_PUSH;
                newseg.wnd = wnd;
                newseg.ts = current_ms;
                newseg.sn = self.snd_nxt;
                self.snd_nxt = self.snd_nxt.wrapping_add(1);
                newseg.una = self.rcv_nxt;
                newseg.resend_ts = current_ms;
                newseg.rto = self.rx_rto;
                newseg.fastack = 0;
                newseg.xmit = 0;
                self.snd_buf.push_back(newseg);
            } else {
                break;
            }
        }

        // 4. Transmit / retransmit in-flight segments
        let resent = if self.fast_resend > 0 {
            self.fast_resend
        } else {
            u32::MAX
        };
        let rtomin = if !self.nodelay { self.rx_rto >> 3 } else { 0 };
        let mut lost = false;
        let mut change = false;

        for seg in &mut self.snd_buf {
            let mut need_send = false;
            if seg.xmit == 0 {
                need_send = true;
                seg.xmit = 1;
                seg.rto = self.rx_rto;
                seg.resend_ts = current_ms.wrapping_add(seg.rto).wrapping_add(rtomin);
            } else if (current_ms.wrapping_sub(seg.resend_ts) as i32) >= 0 {
                need_send = true;
                seg.xmit = seg.xmit.saturating_add(1);
                if !self.nodelay {
                    seg.rto = seg.rto.saturating_add(self.rx_rto.max(seg.rto / 2));
                } else {
                    let step = seg.rto / 2;
                    seg.rto = seg.rto.saturating_add(step.max(IKCP_RTO_NDL));
                }
                seg.rto = seg.rto.min(IKCP_RTO_MAX);
                seg.resend_ts = current_ms.wrapping_add(seg.rto);
                lost = true;
            } else if seg.fastack >= resent {
                need_send = true;
                seg.xmit = seg.xmit.saturating_add(1);
                seg.fastack = 0;
                seg.resend_ts = current_ms.wrapping_add(seg.rto);
                change = true;
            }

            if need_send {
                seg.ts = current_ms;
                seg.wnd = wnd;
                seg.una = self.rcv_nxt;
                push_segment(&mut packets, &mut cur_pkt, seg, self.mtu);
            }
        }

        if !cur_pkt.is_empty() {
            packets.push(cur_pkt);
        }

        if change && !self.nocwnd {
            let inflight = self.snd_nxt.wrapping_sub(self.snd_una);
            self.ssthresh = (inflight / 2).max(2);
            self.cwnd = self.ssthresh + resent;
        }
        if lost && !self.nocwnd {
            self.ssthresh = (cwnd / 2).max(2);
            self.cwnd = 1;
        }

        packets
    }
}

pub fn peek_kcp_conv(pkt: &[u8]) -> Option<u32> {
    if pkt.len() < IKCP_OVERHEAD {
        return None;
    }
    let cmd = pkt[4];
    if !matches!(
        cmd,
        IKCP_CMD_PUSH | IKCP_CMD_ACK | IKCP_CMD_WASK | IKCP_CMD_WINS
    ) {
        return None;
    }
    Some(u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]))
}

struct SessionShared {
    engine: Mutex<KcpEngine>,
    rx_buf: Mutex<BytesMut>,
    read_waker: Mutex<Option<Waker>>,
    write_waker: Mutex<Option<Waker>>,
    flush_notify: Notify,
    closed: AtomicBool,
    epoch: Instant,
    max_waitsnd: usize,
}

impl SessionShared {
    fn now_ms(&self) -> u32 {
        self.epoch.elapsed().as_millis() as u32
    }

    fn feed_packet(&self, pkt: &[u8]) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let now = self.now_ms();
        let (read_ready, write_ready) = {
            let mut eng = self.engine.lock();
            if eng.input(pkt, now).is_err() {
                return;
            }
            let mut rx = self.rx_buf.lock();
            let drained = eng.drain_stream(&mut rx);
            (drained > 0, eng.waitsnd() < self.max_waitsnd)
        };
        if read_ready && let Some(w) = self.read_waker.lock().take() {
            w.wake();
        }
        if write_ready && let Some(w) = self.write_waker.lock().take() {
            w.wake();
        }
        self.flush_notify.notify_one();
    }

    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            if let Some(w) = self.read_waker.lock().take() {
                w.wake();
            }
            if let Some(w) = self.write_waker.lock().take() {
                w.wake();
            }
            self.flush_notify.notify_waiters();
        }
    }
}

/// Async stream backed by `KcpEngine` over `QueuePacketConn<A>`.
pub struct KcpStream {
    shared: Arc<SessionShared>,
    local_addr: Socksaddr,
    remote_addr: Socksaddr,
}

impl KcpStream {
    pub fn conv(&self) -> u32 {
        self.shared.engine.lock().conv()
    }

    pub fn connect_over_queue<A>(
        conv: u32,
        peer_addr: A,
        queue: Arc<QueuePacketConn<A>>,
        params: KcpParams,
    ) -> Self
    where
        A: Clone + Eq + Hash + Send + Sync + 'static,
    {
        let max_waitsnd = (params.snd_wnd as usize * 4).max(64);
        let interval = Duration::from_millis(u64::from(params.interval_ms.max(10)));
        let shared = Arc::new(SessionShared {
            engine: Mutex::new(KcpEngine::new(conv, &params)),
            rx_buf: Mutex::new(BytesMut::with_capacity(16384)),
            read_waker: Mutex::new(None),
            write_waker: Mutex::new(None),
            flush_notify: Notify::new(),
            closed: AtomicBool::new(false),
            epoch: Instant::now(),
            max_waitsnd,
        });

        let shared_rx = shared.clone();
        let queue_rx = queue.clone();
        tokio::spawn(async move {
            while let Ok((pkt, _)) = queue_rx.read_from().await {
                if shared_rx.closed.load(Ordering::Acquire) {
                    break;
                }
                shared_rx.feed_packet(&pkt);
            }
            shared_rx.close();
        });

        let shared_tx = shared.clone();
        let queue_tx = queue;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {}
                    _ = shared_tx.flush_notify.notified() => {}
                }
                if shared_tx.closed.load(Ordering::Acquire) || queue_tx.is_closed() {
                    break;
                }
                let out_pkts = {
                    let now = shared_tx.now_ms();
                    shared_tx.engine.lock().flush(now)
                };
                for pkt in out_pkts {
                    if queue_tx.write_to(pkt, &peer_addr).await.is_err() {
                        shared_tx.close();
                        return;
                    }
                }
            }
        });

        Self {
            shared,
            local_addr: Socksaddr::default(),
            remote_addr: Socksaddr::default(),
        }
    }
}

impl Drop for KcpStream {
    fn drop(&mut self) {
        self.shared.close();
    }
}

impl AsyncRead for KcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        {
            let mut rx = self.shared.rx_buf.lock();
            if !rx.is_empty() {
                let take = buf.remaining().min(rx.len());
                buf.put_slice(&rx.split_to(take));
                return Poll::Ready(Ok(()));
            }
        }
        if self.shared.closed.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        *self.shared.read_waker.lock() = Some(cx.waker().clone());
        // Re-check under lock to avoid lost wakeup.
        let mut rx = self.shared.rx_buf.lock();
        if !rx.is_empty() {
            let take = buf.remaining().min(rx.len());
            buf.put_slice(&rx.split_to(take));
            return Poll::Ready(Ok(()));
        }
        if self.shared.closed.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
}

impl AsyncWrite for KcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.shared.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "KCP session closed",
            )));
        }
        {
            let mut eng = self.shared.engine.lock();
            if eng.waitsnd() >= self.shared.max_waitsnd {
                *self.shared.write_waker.lock() = Some(cx.waker().clone());
                return Poll::Pending;
            }
            eng.send(data);
        }
        self.shared.flush_notify.notify_one();
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.flush_notify.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.close();
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for KcpStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.local_addr.clone())
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        Ok(self.remote_addr.clone())
    }
}

/// Server-side KCP listener demultiplexing `(PeerAddr, conv)` sessions over `QueuePacketConn<A>`.
pub struct KcpListener {
    accept_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<KcpStream>>,
    closed: Arc<AtomicBool>,
}

type SessionMap<A> = Arc<Mutex<HashMap<(A, u32), Arc<SessionShared>>>>;

impl KcpListener {
    pub fn serve_queue<A>(queue: Arc<QueuePacketConn<A>>, params: KcpParams) -> Self
    where
        A: Clone + Eq + Hash + Send + Sync + 'static,
    {
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let closed = Arc::new(AtomicBool::new(false));
        let sessions: SessionMap<A> = Arc::new(Mutex::new(HashMap::new()));

        let closed_bg = closed.clone();
        tokio::spawn(async move {
            while let Ok((pkt, peer_addr)) = queue.read_from().await {
                if closed_bg.load(Ordering::Acquire) {
                    break;
                }
                let Some(conv) = peek_kcp_conv(&pkt) else {
                    continue;
                };
                let key = (peer_addr.clone(), conv);
                let existing = {
                    let mut map = sessions.lock();
                    map.retain(|_, s| !s.closed.load(Ordering::Acquire));
                    map.get(&key).cloned()
                };

                if let Some(sess) = existing {
                    sess.feed_packet(&pkt);
                    continue;
                }

                // Only instantiate a new server KCP session on an initial PUSH/WASK segment.
                let cmd = pkt[4];
                if cmd != IKCP_CMD_PUSH && cmd != IKCP_CMD_WASK {
                    continue;
                }

                let max_waitsnd = (params.snd_wnd as usize * 4).max(64);
                let interval = Duration::from_millis(u64::from(params.interval_ms.max(10)));
                let shared = Arc::new(SessionShared {
                    engine: Mutex::new(KcpEngine::new(conv, &params)),
                    rx_buf: Mutex::new(BytesMut::with_capacity(16384)),
                    read_waker: Mutex::new(None),
                    write_waker: Mutex::new(None),
                    flush_notify: Notify::new(),
                    closed: AtomicBool::new(false),
                    epoch: Instant::now(),
                    max_waitsnd,
                });
                shared.feed_packet(&pkt);
                sessions.lock().insert(key.clone(), shared.clone());

                let shared_tx = shared.clone();
                let queue_tx = queue.clone();
                let sessions_tx = sessions.clone();
                let peer_for_tx = peer_addr.clone();
                tokio::spawn(async move {
                    let mut ticker = tokio::time::interval(interval);
                    loop {
                        tokio::select! {
                            _ = ticker.tick() => {}
                            _ = shared_tx.flush_notify.notified() => {}
                        }
                        if shared_tx.closed.load(Ordering::Acquire) || queue_tx.is_closed() {
                            break;
                        }
                        let out_pkts = {
                            let now = shared_tx.now_ms();
                            shared_tx.engine.lock().flush(now)
                        };
                        for out in out_pkts {
                            if queue_tx.write_to(out, &peer_for_tx).await.is_err() {
                                shared_tx.close();
                                break;
                            }
                        }
                    }
                    sessions_tx.lock().remove(&key);
                });

                let stream = KcpStream {
                    shared,
                    local_addr: Socksaddr::default(),
                    remote_addr: Socksaddr::default(),
                };
                if accept_tx.send(stream).is_err() {
                    break;
                }
            }
        });

        Self {
            accept_rx: tokio::sync::Mutex::new(accept_rx),
            closed,
        }
    }

    pub async fn accept(&self) -> io::Result<KcpStream> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "KCP listener closed",
            ));
        }
        let mut rx = self.accept_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "KCP listener closed"))
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }
}
