use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VayDnsError {
    #[error("DNS format error: {0}")]
    Dns(String),
    #[error("Noise protocol error: {0}")]
    Noise(String),
    #[error("KCP protocol error: {0}")]
    Kcp(String),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl From<VayDnsError> for io::Error {
    fn from(err: VayDnsError) -> Self {
        match err {
            VayDnsError::Io(e) => e,
            other => io::Error::other(other.to_string()),
        }
    }
}
