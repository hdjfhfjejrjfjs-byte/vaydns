#![forbid(unsafe_code)]

pub mod client;
pub mod dns;
pub mod dns_conn;
pub mod error;
pub mod kcp_stream;
pub mod noise;
pub mod server;
pub mod transport;
pub mod turbotunnel;

pub use client::{ClientConfig, ResolverEndpoint, Tunnel, test_dns_tunnel_domain};
pub use dns::{
    CLASS_IN, Message, Name, Question, RCODE_NO_ERROR, RR_TYPE_A, RR_TYPE_AAAA, RR_TYPE_CNAME,
    RR_TYPE_MX, RR_TYPE_NS, RR_TYPE_OPT, RR_TYPE_SRV, RR_TYPE_TXT, Rr, parse_record_type,
    record_type_name,
};
pub use dns_conn::{DnsConnOptions, DnsPacketConn};
pub use error::VayDnsError;
pub use kcp_stream::{IKCP_OVERHEAD, KcpEngine, KcpListener, KcpParams, KcpStream};
pub use noise::{KEY_LEN, NoiseStream, decode_key, encode_key, generate_privkey, pubkey_from_privkey};
pub use server::{Server, ServerConfig, ServerStats, StreamHandler};
pub use transport::{
    DnsTransport, DohPacketTransport, DotPacketTransport, MultiResolverTransport, ResolverStrategy,
    UdpPacketTransport, parse_resolver_strategy,
};
pub use turbotunnel::{
    ClientId, ForgedStats, QueueOverflowMode, QueuePacketConn, RateLimiter, WireConfig,
    parse_queue_overflow_mode, parse_weighted_list, sample_weighted,
};

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use bytes::BytesMut;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn test_dns_wire_and_all_rdata_roundtrips() {
        let domain = Name::parse("t.example.com").unwrap();
        let payload = b"vaydns-rdata-roundtrip-payload-0123456789ABCDEF";

        let txt = dns::encode_rdata_txt(payload);
        assert_eq!(dns::decode_rdata_txt(&txt).unwrap(), payload);

        let cname = dns::encode_rdata_cname(payload, &domain).unwrap();
        assert_eq!(dns::decode_rdata_cname(&cname, &domain).unwrap(), payload);

        let ns = dns::encode_rdata_ns(payload, &domain).unwrap();
        assert_eq!(dns::decode_rdata_ns(&ns, &domain).unwrap(), payload);

        let mx = dns::encode_rdata_mx(payload, &domain).unwrap();
        assert_eq!(dns::decode_rdata_mx(&mx, &domain).unwrap(), payload);

        let srv = dns::encode_rdata_srv(payload, &domain).unwrap();
        assert_eq!(dns::decode_rdata_srv(&srv, &domain).unwrap(), payload);

        let a_chunks = dns::encode_rdata_a(payload);
        assert_eq!(dns::decode_rdata_a(&a_chunks).unwrap(), payload);

        let aaaa_chunks = dns::encode_rdata_aaaa(payload);
        assert_eq!(dns::decode_rdata_aaaa(&aaaa_chunks).unwrap(), payload);

        // Verify DNS message compression & decompression of embedded CNAME RDATA
        let qname = dns::encode_payload_as_labels(b"hello", &domain).unwrap();
        let msg = Message {
            id: 0x1234,
            flags: 0x8400,
            question: vec![Question {
                name: qname.clone(),
                qtype: RR_TYPE_CNAME,
                qclass: CLASS_IN,
            }],
            answer: vec![Rr {
                name: qname,
                rr_type: RR_TYPE_CNAME,
                class: CLASS_IN,
                ttl: 60,
                data: cname,
            }],
            authority: Vec::new(),
            additional: Vec::new(),
        };
        let wire = msg.to_wire().unwrap();
        let parsed = Message::from_wire(&wire).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(
            dns::decode_rdata_cname(&parsed.answer[0].data, &domain).unwrap(),
            payload
        );
    }

    #[test]
    fn test_weighted_list_and_kcp_wire_header() {
        let (weights, labels) = parse_weighted_list("2*Firefox,Chrome,5*iOS\\_14").unwrap();
        assert_eq!(weights, vec![2, 1, 5]);
        assert_eq!(labels, vec!["Firefox", "Chrome", "iOS_14"]);
        let idx = sample_weighted(&weights).unwrap();
        assert!(idx < 3);

        // Verify standard 24-byte LE skywind3000 KCP wire header & out-of-order reassembly
        let params = KcpParams {
            mtu: 120,
            snd_wnd: 32,
            rcv_wnd: 32,
            nodelay: true,
            interval_ms: 10,
            fast_resend: 2,
            nocwnd: true,
            stream_mode: true,
        };
        let mut sender = KcpEngine::new(0xdead_beef, &params);
        let mut receiver = KcpEngine::new(0xdead_beef, &params);
        let msg = vec![0x5au8; 250];
        sender.send(&msg);
        let mut pkts = sender.flush(10);
        assert_eq!(pkts.len(), 3);
        // Header check: [conv:4 LE][cmd=81][frg=0][wnd:2 LE]...
        assert_eq!(&pkts[0][0..4], &0xdead_beefu32.to_le_bytes());
        assert_eq!(pkts[0][4], kcp_stream::IKCP_CMD_PUSH);
        assert_eq!(pkts[0][5], 0);

        // Deliver out-of-order: pkt 2, pkt 0, pkt 1
        let p2 = pkts.remove(2);
        let p0 = pkts.remove(0);
        let p1 = pkts.remove(0);
        receiver.input(&p2, 20).unwrap();
        receiver.input(&p0, 20).unwrap();
        receiver.input(&p1, 20).unwrap();

        let mut out = BytesMut::new();
        assert_eq!(receiver.drain_stream(&mut out), msg.len());
        assert_eq!(&out[..], &msg[..]);
    }

    #[tokio::test]
    async fn test_vaydns_and_dnstt_compat_e2e_with_multiresolver() {
        // Spin up a local echo TCP upstream server
        let echo_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_ln.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_ln.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // 1. VayDNS mode with CNAME record encoding + MultiResolver failover
        let privkey = generate_privkey();
        let srv = Server::bind_udp(
            "127.0.0.1:0".parse().unwrap(),
            ServerConfig {
                domain: "t.example.com".to_string(),
                privkey,
                record_type: "cname".to_string(),
                upstream_tcp: Some(echo_addr.to_string()),
                ..ServerConfig::default()
            },
        )
        .await
        .unwrap();
        let srv_addr = srv.local_addr();
        let pubkey_hex = srv.pubkey_hex();

        // Probe tester check
        let rtt = test_dns_tunnel_domain(
            srv_addr,
            "t.example.com",
            "cname",
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(rtt < Duration::from_secs(2));

        // Bind a dead UDP port to verify MultiResolver survives a dead resolver alongside live srv_addr
        let dead_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr: SocketAddr = dead_sock.local_addr().unwrap();
        drop(dead_sock);

        let tunnel = Tunnel::connect(ClientConfig {
            domain: "t.example.com".to_string(),
            pubkey_hex: pubkey_hex.clone(),
            resolvers: vec![
                ResolverEndpoint::Udp(dead_addr),
                ResolverEndpoint::Udp(srv_addr),
            ],
            record_type: "cname".to_string(),
            udp_workers: 4,
            udp_timeout: Duration::from_millis(250),
            authoritative: true,
            resolver_strategy: ResolverStrategy::RoundRobin,
            healthcheck_interval: Duration::from_millis(200),
            ..ClientConfig::default()
        })
        .await
        .unwrap();

        let mut stream = tunnel.open_stream().await.unwrap();
        let payload = b"vaydns-cname-multiresolver-e2e-payload-1234567890";
        stream.write_all(payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, payload);
        drop(stream);
        tunnel.close();
        srv.close();

        // 2. dnstt-compat mode (8-byte ClientID + 224+N padding prefixes + TXT RDATA)
        let compat_srv = Server::bind_udp(
            "127.0.0.1:0".parse().unwrap(),
            ServerConfig {
                domain: "d.example.org".to_string(),
                privkey,
                record_type: "txt".to_string(),
                dnstt_compat: true,
                upstream_tcp: Some(echo_addr.to_string()),
                ..ServerConfig::default()
            },
        )
        .await
        .unwrap();

        let compat_tunnel = Tunnel::connect(ClientConfig {
            domain: "d.example.org".to_string(),
            pubkey_hex,
            resolvers: vec![ResolverEndpoint::Udp(compat_srv.local_addr())],
            dnstt_compat: true,
            udp_workers: 4,
            udp_timeout: Duration::from_millis(400),
            authoritative: true,
            ..ClientConfig::default()
        })
        .await
        .unwrap();

        let mut cstream = compat_tunnel.open_stream().await.unwrap();
        let big_payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        cstream.write_all(&big_payload).await.unwrap();
        cstream.flush().await.unwrap();
        let mut big_echo = vec![0u8; big_payload.len()];
        cstream.read_exact(&mut big_echo).await.unwrap();
        assert_eq!(big_echo, big_payload);

        drop(cstream);
        compat_tunnel.close();
        compat_srv.close();
        let _ = Arc::strong_count(&compat_srv.stats());
    }
}
