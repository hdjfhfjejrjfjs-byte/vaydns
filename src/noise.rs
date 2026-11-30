use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, BytesMut};
use rand::RngCore;
use sing::{AsyncStream, BoxStream, Socksaddr};
use snow::TransportState;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::error::VayDnsError;

pub const KEY_LEN: usize = 32;
pub const NOISE_PATTERN: &str = "Noise_NK_25519_ChaChaPoly_BLAKE2s";
pub const NOISE_PROLOGUE: &[u8] = b"dnstt 2020-04-13";
const MAX_PLAINTEXT_CHUNK: usize = 4096;
const AEAD_TAG_LEN: usize = 16;

pub fn generate_privkey() -> [u8; KEY_LEN] {
    let mut raw = [0u8; KEY_LEN];
    rand::thread_rng().fill_bytes(&mut raw);
    // Apply standard RFC 7748 X25519 clamping so the saved hex matches Go's GeneratePrivkey.
    raw[0] &= 248;
    raw[31] &= 127;
    raw[31] |= 64;
    raw
}

pub fn pubkey_from_privkey(privkey: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let secret = StaticSecret::from(*privkey);
    *PublicKey::from(&secret).as_bytes()
}

pub fn decode_key(hex_str: &str) -> Result<[u8; KEY_LEN], VayDnsError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| VayDnsError::Config(format!("invalid hex key: {e}")))?;
    if bytes.len() != KEY_LEN {
        return Err(VayDnsError::Config(format!(
            "expected {KEY_LEN}-byte key, got {} bytes",
            bytes.len()
        )));
    }
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&bytes);
    Ok(key)
}

pub fn encode_key(key: &[u8; KEY_LEN]) -> String {
    hex::encode(key)
}

async fn write_prefixed_msg<W: AsyncWrite + Unpin>(w: &mut W, msg: &[u8]) -> io::Result<()> {
    let len = u16::try_from(msg.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Noise frame exceeds u16"))?;
    let mut frame = Vec::with_capacity(2 + msg.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(msg);
    w.write_all(&frame).await?;
    w.flush().await
}

async fn read_prefixed_msg<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 2];
    r.read_exact(&mut len_buf).await?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }
    Ok(payload)
}

/// Encrypted stream speaking `Noise_NK_25519_ChaChaPoly_BLAKE2s` with 2-byte big-endian
/// length-prefixed frames (`dnstt` / `vaydns` wire protocol).
pub struct NoiseStream {
    inner: BoxStream,
    transport: TransportState,
    rx_wire: BytesMut,
    rx_plain: BytesMut,
    tx_wire: BytesMut,
    pending_plain_len: usize,
    eof: bool,
}

impl NoiseStream {
    pub async fn connect_client(
        mut inner: BoxStream,
        server_pubkey: &[u8; KEY_LEN],
    ) -> Result<Self, VayDnsError> {
        let params: snow::params::NoiseParams = NOISE_PATTERN
            .parse()
            .map_err(|e| VayDnsError::Noise(format!("invalid Noise pattern: {e}")))?;
        let mut hs = snow::Builder::new(params)
            .prologue(NOISE_PROLOGUE)
            .remote_public_key(server_pubkey)
            .build_initiator()
            .map_err(|e| VayDnsError::Noise(format!("build initiator failed: {e}")))?;

        let mut buf = vec![0u8; 256];
        let n1 = hs
            .write_message(&[], &mut buf)
            .map_err(|e| VayDnsError::Noise(format!("initiator write msg1: {e}")))?;
        write_prefixed_msg(&mut inner, &buf[..n1]).await?;

        let msg2 = read_prefixed_msg(&mut inner).await?;
        hs.read_message(&msg2, &mut buf)
            .map_err(|e| VayDnsError::Noise(format!("initiator read msg2: {e}")))?;

        let transport = hs
            .into_transport_mode()
            .map_err(|e| VayDnsError::Noise(format!("into_transport_mode: {e}")))?;

        Ok(Self::from_parts(inner, transport))
    }

    pub async fn accept_server(
        mut inner: BoxStream,
        server_privkey: &[u8; KEY_LEN],
    ) -> Result<Self, VayDnsError> {
        let params: snow::params::NoiseParams = NOISE_PATTERN
            .parse()
            .map_err(|e| VayDnsError::Noise(format!("invalid Noise pattern: {e}")))?;
        let mut hs = snow::Builder::new(params)
            .prologue(NOISE_PROLOGUE)
            .local_private_key(server_privkey)
            .build_responder()
            .map_err(|e| VayDnsError::Noise(format!("build responder failed: {e}")))?;

        let mut buf = vec![0u8; 256];
        let msg1 = read_prefixed_msg(&mut inner).await?;
        hs.read_message(&msg1, &mut buf)
            .map_err(|e| VayDnsError::Noise(format!("responder read msg1: {e}")))?;

        let n2 = hs
            .write_message(&[], &mut buf)
            .map_err(|e| VayDnsError::Noise(format!("responder write msg2: {e}")))?;
        write_prefixed_msg(&mut inner, &buf[..n2]).await?;

        let transport = hs
            .into_transport_mode()
            .map_err(|e| VayDnsError::Noise(format!("into_transport_mode: {e}")))?;

        Ok(Self::from_parts(inner, transport))
    }

    fn from_parts(inner: BoxStream, transport: TransportState) -> Self {
        Self {
            inner,
            transport,
            rx_wire: BytesMut::with_capacity(8192),
            rx_plain: BytesMut::with_capacity(8192),
            tx_wire: BytesMut::with_capacity(8192),
            pending_plain_len: 0,
            eof: false,
        }
    }

    fn drain_tx_wire(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx_wire.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_wire) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Noise inner write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.tx_wire.advance(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for NoiseStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !self.rx_plain.is_empty() {
                let take = buf.remaining().min(self.rx_plain.len());
                buf.put_slice(&self.rx_plain.split_to(take));
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }

            if self.rx_wire.len() >= 2 {
                let frame_len = usize::from(u16::from_be_bytes([self.rx_wire[0], self.rx_wire[1]]));
                if self.rx_wire.len() >= 2 + frame_len {
                    self.rx_wire.advance(2);
                    let cipher_frame = self.rx_wire.split_to(frame_len);
                    let mut out = vec![0u8; frame_len];
                    let plain_len = self
                        .transport
                        .read_message(&cipher_frame, &mut out)
                        .map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("Noise decrypt failed: {e}"),
                            )
                        })?;
                    self.rx_plain.extend_from_slice(&out[..plain_len]);
                    continue;
                }
            }

            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        if !self.rx_wire.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated Noise frame at EOF",
                            )));
                        }
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.rx_wire.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for NoiseStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if !self.tx_wire.is_empty() {
            match self.drain_tx_wire(cx) {
                Poll::Ready(Ok(())) => {
                    if self.pending_plain_len > 0 {
                        let acked = self.pending_plain_len;
                        self.pending_plain_len = 0;
                        return Poll::Ready(Ok(acked.min(data.len())));
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        let chunk_len = data.len().min(MAX_PLAINTEXT_CHUNK);
        let mut cipher = vec![0u8; chunk_len + AEAD_TAG_LEN];
        let enc_len = self
            .transport
            .write_message(&data[..chunk_len], &mut cipher)
            .map_err(|e| io::Error::other(format!("Noise encrypt failed: {e}")))?;

        let frame_len = u16::try_from(enc_len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Noise frame overflow"))?;
        self.tx_wire.extend_from_slice(&frame_len.to_be_bytes());
        self.tx_wire.extend_from_slice(&cipher[..enc_len]);

        match self.drain_tx_wire(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(chunk_len)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                self.pending_plain_len = chunk_len;
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.drain_tx_wire(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.drain_tx_wire(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl AsyncStream for NoiseStream {
    fn local_addr(&self) -> io::Result<Socksaddr> {
        self.inner.local_addr()
    }

    fn remote_addr(&self) -> io::Result<Socksaddr> {
        self.inner.remote_addr()
    }
}
