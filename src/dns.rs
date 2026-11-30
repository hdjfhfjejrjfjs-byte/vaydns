use std::collections::HashMap;
use std::fmt;

use data_encoding::BASE32_NOPAD;

use crate::error::VayDnsError;

pub const RR_TYPE_A: u16 = 1;
pub const RR_TYPE_NS: u16 = 2;
pub const RR_TYPE_CNAME: u16 = 5;
pub const RR_TYPE_MX: u16 = 15;
pub const RR_TYPE_TXT: u16 = 16;
pub const RR_TYPE_AAAA: u16 = 28;
pub const RR_TYPE_SRV: u16 = 33;
pub const RR_TYPE_OPT: u16 = 41;

pub const CLASS_IN: u16 = 1;

pub const RCODE_NO_ERROR: u16 = 0;
pub const RCODE_FORMAT_ERROR: u16 = 1;
pub const RCODE_SERVER_FAILURE: u16 = 2;
pub const RCODE_NAME_ERROR: u16 = 3;
pub const RCODE_NOT_IMPLEMENTED: u16 = 4;
pub const RCODE_REFUSED: u16 = 5;
pub const EXTENDED_RCODE_BAD_VERS: u16 = 16;

pub const MAX_LABEL_LENGTH: usize = 63;
pub const MAX_NAME_LENGTH: usize = 255;
const COMPRESSION_POINTER_LIMIT: usize = 10;

pub fn parse_record_type(s: &str) -> Result<u16, VayDnsError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "txt" => Ok(RR_TYPE_TXT),
        "cname" => Ok(RR_TYPE_CNAME),
        "a" => Ok(RR_TYPE_A),
        "aaaa" => Ok(RR_TYPE_AAAA),
        "mx" => Ok(RR_TYPE_MX),
        "ns" => Ok(RR_TYPE_NS),
        "srv" => Ok(RR_TYPE_SRV),
        other => Err(VayDnsError::Config(format!(
            "unsupported DNS record type {other:?}"
        ))),
    }
}

pub fn record_type_name(rr_type: u16) -> &'static str {
    match rr_type {
        RR_TYPE_TXT => "TXT",
        RR_TYPE_CNAME => "CNAME",
        RR_TYPE_A => "A",
        RR_TYPE_AAAA => "AAAA",
        RR_TYPE_MX => "MX",
        RR_TYPE_NS => "NS",
        RR_TYPE_SRV => "SRV",
        RR_TYPE_OPT => "OPT",
        _ => "UNKNOWN",
    }
}

/// Sequence of DNS labels (excluding trailing empty root label).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Name(pub Vec<Vec<u8>>);

impl Name {
    pub fn new(labels: Vec<Vec<u8>>) -> Result<Self, VayDnsError> {
        let mut wire_len = 1usize;
        for label in &labels {
            if label.is_empty() {
                return Err(VayDnsError::Dns("zero-length label".to_string()));
            }
            if label.len() > MAX_LABEL_LENGTH {
                return Err(VayDnsError::Dns("label exceeds 63 octets".to_string()));
            }
            wire_len += 1 + label.len();
        }
        if wire_len > MAX_NAME_LENGTH {
            return Err(VayDnsError::Dns("name exceeds 255 octets".to_string()));
        }
        Ok(Self(labels))
    }

    pub fn parse(s: &str) -> Result<Self, VayDnsError> {
        let trimmed = s.strip_suffix('.').unwrap_or(s);
        if trimmed.is_empty() {
            return Self::new(Vec::new());
        }
        let labels: Vec<Vec<u8>> = trimmed.split('.').map(|p| p.as_bytes().to_vec()).collect();
        Self::new(labels)
    }

    pub fn labels(&self) -> &[Vec<u8>] {
        &self.0
    }

    pub fn wire_len(&self) -> usize {
        1 + self.0.iter().map(|l| 1 + l.len()).sum::<usize>()
    }

    /// Trims a case-insensitive domain suffix and returns the leading labels.
    pub fn trim_suffix(&self, suffix: &Name) -> Option<Name> {
        if self.0.len() < suffix.0.len() {
            return None;
        }
        let split = self.0.len() - suffix.0.len();
        for (a, b) in self.0[split..].iter().zip(suffix.0.iter()) {
            if !a.eq_ignore_ascii_case(b) {
                return None;
            }
        }
        Some(Name(self.0[..split].to_vec()))
    }

    fn canonical_key(&self) -> String {
        self.0
            .iter()
            .map(|l| {
                l.iter()
                    .map(|b| b.to_ascii_lowercase() as char)
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join(".")
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return write!(f, ".");
        }
        for (idx, label) in self.0.iter().enumerate() {
            if idx > 0 {
                write!(f, ".")?;
            }
            for &b in label {
                if b == b'-' || b.is_ascii_alphanumeric() {
                    write!(f, "{}", b as char)?;
                } else {
                    write!(f, "\\{b:03}")?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rr {
    pub name: Name,
    pub rr_type: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub question: Vec<Question>,
    pub answer: Vec<Rr>,
    pub authority: Vec<Rr>,
    pub additional: Vec<Rr>,
}

impl Message {
    pub fn opcode(&self) -> u16 {
        (self.flags >> 11) & 0x0f
    }

    pub fn rcode(&self) -> u16 {
        self.flags & 0x000f
    }

    pub fn from_wire(buf: &[u8]) -> Result<Self, VayDnsError> {
        let mut cur = WireCursor { buf, pos: 0 };
        let id = cur.read_u16()?;
        let flags = cur.read_u16()?;
        let qd_count = cur.read_u16()? as usize;
        let an_count = cur.read_u16()? as usize;
        let ns_count = cur.read_u16()? as usize;
        let ar_count = cur.read_u16()? as usize;

        let mut question = Vec::with_capacity(qd_count.min(16));
        for _ in 0..qd_count {
            let name = cur.read_name()?;
            let qtype = cur.read_u16()?;
            let qclass = cur.read_u16()?;
            question.push(Question {
                name,
                qtype,
                qclass,
            });
        }

        let mut answer = Vec::with_capacity(an_count.min(64));
        for _ in 0..an_count {
            answer.push(cur.read_rr()?);
        }

        let mut authority = Vec::with_capacity(ns_count.min(16));
        for _ in 0..ns_count {
            authority.push(cur.read_rr()?);
        }

        let mut additional = Vec::with_capacity(ar_count.min(16));
        for _ in 0..ar_count {
            additional.push(cur.read_rr()?);
        }

        if cur.pos != buf.len() {
            return Err(VayDnsError::Dns("trailing bytes in DNS message".to_string()));
        }

        Ok(Self {
            id,
            flags,
            question,
            answer,
            authority,
            additional,
        })
    }

    pub fn to_wire(&self) -> Result<Vec<u8>, VayDnsError> {
        let qd = u16::try_from(self.question.len())
            .map_err(|_| VayDnsError::Dns("too many questions".to_string()))?;
        let an = u16::try_from(self.answer.len())
            .map_err(|_| VayDnsError::Dns("too many answers".to_string()))?;
        let ns = u16::try_from(self.authority.len())
            .map_err(|_| VayDnsError::Dns("too many authority records".to_string()))?;
        let ar = u16::try_from(self.additional.len())
            .map_err(|_| VayDnsError::Dns("too many additional records".to_string()))?;

        let mut w = WireBuilder::default();
        w.write_u16(self.id);
        w.write_u16(self.flags);
        w.write_u16(qd);
        w.write_u16(an);
        w.write_u16(ns);
        w.write_u16(ar);

        for q in &self.question {
            w.write_name(&q.name)?;
            w.write_u16(q.qtype);
            w.write_u16(q.qclass);
        }
        for rr in &self.answer {
            w.write_rr(rr)?;
        }
        for rr in &self.authority {
            w.write_rr(rr)?;
        }
        for rr in &self.additional {
            w.write_rr(rr)?;
        }

        Ok(w.buf)
    }
}

struct WireCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireCursor<'a> {
    fn read_u8(&mut self) -> Result<u8, VayDnsError> {
        if self.pos >= self.buf.len() {
            return Err(VayDnsError::Dns("unexpected EOF".to_string()));
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_u16(&mut self) -> Result<u16, VayDnsError> {
        let hi = self.read_u8()?;
        let lo = self.read_u8()?;
        Ok(u16::from_be_bytes([hi, lo]))
    }

    fn read_u32(&mut self) -> Result<u32, VayDnsError> {
        let b0 = self.read_u8()?;
        let b1 = self.read_u8()?;
        let b2 = self.read_u8()?;
        let b3 = self.read_u8()?;
        Ok(u32::from_be_bytes([b0, b1, b2, b3]))
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], VayDnsError> {
        if self.pos + len > self.buf.len() {
            return Err(VayDnsError::Dns("unexpected EOF".to_string()));
        }
        let s = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    fn read_name(&mut self) -> Result<Name, VayDnsError> {
        let mut labels = Vec::new();
        let mut saved_pos: Option<usize> = None;
        let mut pointers = 0usize;

        loop {
            let b = self.read_u8()?;
            match b & 0xc0 {
                0x00 => {
                    if b == 0 {
                        break;
                    }
                    let label = self.read_slice(b as usize)?.to_vec();
                    labels.push(label);
                }
                0xc0 => {
                    let lo = self.read_u8()?;
                    let offset = usize::from(u16::from_be_bytes([b & 0x3f, lo]));
                    if saved_pos.is_none() {
                        saved_pos = Some(self.pos);
                    }
                    pointers += 1;
                    if pointers > COMPRESSION_POINTER_LIMIT {
                        return Err(VayDnsError::Dns(
                            "too many compression pointers".to_string(),
                        ));
                    }
                    if offset >= self.buf.len() {
                        return Err(VayDnsError::Dns(
                            "compression pointer out of bounds".to_string(),
                        ));
                    }
                    self.pos = offset;
                }
                _ => {
                    return Err(VayDnsError::Dns("reserved label flag bits".to_string()));
                }
            }
        }

        if let Some(end_pos) = saved_pos {
            self.pos = end_pos;
        }

        Name::new(labels)
    }

    fn read_rr(&mut self) -> Result<Rr, VayDnsError> {
        let name = self.read_name()?;
        let rr_type = self.read_u16()?;
        let class = self.read_u16()?;
        let ttl = self.read_u32()?;
        let rd_len = self.read_u16()? as usize;
        let start_pos = self.pos;

        // Decompress embedded domain names for CNAME/NS/MX/SRV so upper layers receive uncompressed RDATA.
        let data = match rr_type {
            RR_TYPE_CNAME | RR_TYPE_NS if rd_len > 0 => {
                let target = self.read_name()?;
                if self.pos != start_pos + rd_len {
                    return Err(VayDnsError::Dns("RDATA name length mismatch".to_string()));
                }
                encode_uncompressed_name(&target)?
            }
            RR_TYPE_MX if rd_len >= 2 => {
                let pref = self.read_slice(2)?;
                let mut out = pref.to_vec();
                let target = self.read_name()?;
                if self.pos != start_pos + rd_len {
                    return Err(VayDnsError::Dns("MX RDATA length mismatch".to_string()));
                }
                out.extend_from_slice(&encode_uncompressed_name(&target)?);
                out
            }
            RR_TYPE_SRV if rd_len >= 6 => {
                let hdr = self.read_slice(6)?;
                let mut out = hdr.to_vec();
                let target = self.read_name()?;
                if self.pos != start_pos + rd_len {
                    return Err(VayDnsError::Dns("SRV RDATA length mismatch".to_string()));
                }
                out.extend_from_slice(&encode_uncompressed_name(&target)?);
                out
            }
            _ => self.read_slice(rd_len)?.to_vec(),
        };

        Ok(Rr {
            name,
            rr_type,
            class,
            ttl,
            data,
        })
    }
}

#[derive(Default)]
struct WireBuilder {
    buf: Vec<u8>,
    names: HashMap<String, u16>,
}

impl WireBuilder {
    fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_name(&mut self, name: &Name) -> Result<(), VayDnsError> {
        for i in 0..name.0.len() {
            let suffix = Name(name.0[i..].to_vec());
            let key = suffix.canonical_key();
            if let Some(&ptr) = self.names.get(&key) {
                self.write_u16(0xc000 | ptr);
                return Ok(());
            }
            let pos = self.buf.len();
            if pos <= 0x3fff {
                self.names.insert(key, pos as u16);
            }
            let label = &name.0[i];
            if label.is_empty() || label.len() > MAX_LABEL_LENGTH {
                return Err(VayDnsError::Dns("invalid label length".to_string()));
            }
            self.buf.push(label.len() as u8);
            self.buf.extend_from_slice(label);
        }
        self.buf.push(0);
        Ok(())
    }

    fn write_rr(&mut self, rr: &Rr) -> Result<(), VayDnsError> {
        let rd_len = u16::try_from(rr.data.len())
            .map_err(|_| VayDnsError::Dns("RDATA exceeds u16".to_string()))?;
        self.write_name(&rr.name)?;
        self.write_u16(rr.rr_type);
        self.write_u16(rr.class);
        self.write_u32(rr.ttl);
        self.write_u16(rd_len);
        self.buf.extend_from_slice(&rr.data);
        Ok(())
    }
}

pub fn encode_uncompressed_name(name: &Name) -> Result<Vec<u8>, VayDnsError> {
    let mut out = Vec::with_capacity(name.wire_len());
    for label in &name.0 {
        if label.is_empty() || label.len() > MAX_LABEL_LENGTH {
            return Err(VayDnsError::Dns("invalid label length".to_string()));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
    Ok(out)
}

pub fn decode_uncompressed_name(buf: &[u8]) -> Result<Name, VayDnsError> {
    let mut cur = WireCursor { buf, pos: 0 };
    let name = cur.read_name()?;
    if cur.pos != buf.len() {
        return Err(VayDnsError::Dns("trailing bytes in RDATA name".to_string()));
    }
    Ok(name)
}

/// Encodes raw bytes as 255-octet character-strings in TXT RDATA.
pub fn encode_rdata_txt(mut p: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(p.len() + (p.len() / 255) + 1);
    while p.len() > 255 {
        out.push(255);
        out.extend_from_slice(&p[..255]);
        p = &p[255..];
    }
    out.push(p.len() as u8);
    out.extend_from_slice(p);
    out
}

/// Decodes TXT RDATA character-strings back to raw bytes.
pub fn decode_rdata_txt(mut p: &[u8]) -> Result<Vec<u8>, VayDnsError> {
    let mut out = Vec::with_capacity(p.len());
    while !p.is_empty() {
        let n = p[0] as usize;
        if p.len() - 1 < n {
            return Err(VayDnsError::Dns("truncated TXT character-string".to_string()));
        }
        out.extend_from_slice(&p[1..1 + n]);
        p = &p[1 + n..];
    }
    Ok(out)
}

pub fn encode_payload_as_labels(payload: &[u8], domain: &Name) -> Result<Name, VayDnsError> {
    let mut labels = Vec::new();
    if !payload.is_empty() {
        let encoded = BASE32_NOPAD.encode(payload).to_ascii_lowercase();
        let bytes = encoded.as_bytes();
        let mut off = 0;
        while off < bytes.len() {
            let end = (off + MAX_LABEL_LENGTH).min(bytes.len());
            labels.push(bytes[off..end].to_vec());
            off = end;
        }
    }
    labels.extend(domain.0.iter().cloned());
    Name::new(labels)
}

pub fn decode_payload_from_labels(name: &Name, domain: &Name) -> Result<Vec<u8>, VayDnsError> {
    let prefix = name
        .trim_suffix(domain)
        .ok_or_else(|| VayDnsError::Dns("domain suffix mismatch".to_string()))?;
    if prefix.0.is_empty() {
        return Ok(Vec::new());
    }
    let mut joined = Vec::new();
    for label in &prefix.0 {
        for &b in label {
            joined.push(b.to_ascii_uppercase());
        }
    }
    BASE32_NOPAD
        .decode(&joined)
        .map_err(|e| VayDnsError::Dns(format!("base32 decode error: {e}")))
}

fn encode_payload_as_name_wire(payload: &[u8], domain: &Name) -> Result<Vec<u8>, VayDnsError> {
    let name = encode_payload_as_labels(payload, domain)?;
    encode_uncompressed_name(&name)
}

fn decode_payload_from_name_wire(data: &[u8], domain: &Name) -> Result<Vec<u8>, VayDnsError> {
    let name = decode_uncompressed_name(data)?;
    decode_payload_from_labels(&name, domain)
}

pub fn encode_rdata_cname(p: &[u8], domain: &Name) -> Result<Vec<u8>, VayDnsError> {
    encode_payload_as_name_wire(p, domain)
}

pub fn decode_rdata_cname(data: &[u8], domain: &Name) -> Result<Vec<u8>, VayDnsError> {
    decode_payload_from_name_wire(data, domain)
}

pub fn encode_rdata_ns(p: &[u8], domain: &Name) -> Result<Vec<u8>, VayDnsError> {
    encode_payload_as_name_wire(p, domain)
}

pub fn decode_rdata_ns(data: &[u8], domain: &Name) -> Result<Vec<u8>, VayDnsError> {
    decode_payload_from_name_wire(data, domain)
}

pub fn encode_rdata_mx(p: &[u8], domain: &Name) -> Result<Vec<u8>, VayDnsError> {
    let name_wire = encode_payload_as_name_wire(p, domain)?;
    let mut out = Vec::with_capacity(2 + name_wire.len());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&name_wire);
    Ok(out)
}

pub fn decode_rdata_mx(data: &[u8], domain: &Name) -> Result<Vec<u8>, VayDnsError> {
    if data.len() < 2 {
        return Err(VayDnsError::Dns("MX RDATA shorter than 2 bytes".to_string()));
    }
    decode_payload_from_name_wire(&data[2..], domain)
}

pub fn encode_rdata_srv(p: &[u8], domain: &Name) -> Result<Vec<u8>, VayDnsError> {
    let name_wire = encode_payload_as_name_wire(p, domain)?;
    let mut out = Vec::with_capacity(6 + name_wire.len());
    out.extend_from_slice(&[0u8; 6]);
    out.extend_from_slice(&name_wire);
    Ok(out)
}

pub fn decode_rdata_srv(data: &[u8], domain: &Name) -> Result<Vec<u8>, VayDnsError> {
    if data.len() < 6 {
        return Err(VayDnsError::Dns("SRV RDATA shorter than 6 bytes".to_string()));
    }
    decode_payload_from_name_wire(&data[6..], domain)
}

fn encode_rdata_multi_rr(p: &[u8], chunk_size: usize) -> Vec<Vec<u8>> {
    let mut buf = Vec::with_capacity(2 + p.len());
    buf.extend_from_slice(&(p.len() as u16).to_be_bytes());
    buf.extend_from_slice(p);

    let mut chunks = Vec::new();
    let mut off = 0;
    while off < buf.len() {
        let mut chunk = vec![0u8; chunk_size];
        let take = chunk_size.min(buf.len() - off);
        chunk[..take].copy_from_slice(&buf[off..off + take]);
        off += take;
        chunks.push(chunk);
    }
    chunks
}

fn decode_rdata_multi_rr<I: IntoIterator<Item = B>, B: AsRef<[u8]>>(
    chunks: I,
) -> Result<Vec<u8>, VayDnsError> {
    let mut data = Vec::new();
    for c in chunks {
        data.extend_from_slice(c.as_ref());
    }
    if data.len() < 2 {
        return Err(VayDnsError::Dns(
            "multi-RR RDATA shorter than 2 bytes".to_string(),
        ));
    }
    let n = usize::from(u16::from_be_bytes([data[0], data[1]]));
    if data.len() - 2 < n {
        return Err(VayDnsError::Dns(
            "multi-RR RDATA truncated payload".to_string(),
        ));
    }
    Ok(data[2..2 + n].to_vec())
}

pub fn encode_rdata_a(p: &[u8]) -> Vec<Vec<u8>> {
    encode_rdata_multi_rr(p, 4)
}

pub fn decode_rdata_a<I: IntoIterator<Item = B>, B: AsRef<[u8]>>(
    chunks: I,
) -> Result<Vec<u8>, VayDnsError> {
    decode_rdata_multi_rr(chunks)
}

pub fn encode_rdata_aaaa(p: &[u8]) -> Vec<Vec<u8>> {
    encode_rdata_multi_rr(p, 16)
}

pub fn decode_rdata_aaaa<I: IntoIterator<Item = B>, B: AsRef<[u8]>>(
    chunks: I,
) -> Result<Vec<u8>, VayDnsError> {
    decode_rdata_multi_rr(chunks)
}

/// Computes maximum raw bytes encodable before `domain` in a 255-octet DNS QNAME.
pub fn dns_name_capacity(domain: &Name) -> usize {
    // Base32 expands 5 bytes to 8 chars; every 63 chars consumes 1 length octet.
    let available = MAX_NAME_LENGTH.saturating_sub(domain.wire_len());
    if available <= 1 {
        return 0;
    }
    // Conservative exact check via binary search so label boundaries are exact.
    let mut low = 0usize;
    let mut high = 256usize;
    while low + 1 < high {
        let mid = (low + high) / 2;
        if encode_payload_as_labels(&vec![0u8; mid], domain).is_ok() {
            low = mid;
        } else {
            high = mid;
        }
    }
    low
}
