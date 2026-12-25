//! Watches DNS answers on every interface, to name remote addresses.
//!
//! A packet socket receives copies of IP packets; a classic BPF filter in
//! the kernel passes only UDP packets to or from port 53 (DNS, IPv4 and
//! IPv6) and the first message of TLS connections to port 443, so the daemon
//! never sees other traffic. The latter names sites whose addresses were
//! looked up over encrypted DNS (see [`nwl_core::tls`]). Answers to apps through a
//! local stub resolver (systemd-resolved on 127.0.0.53) are seen on the
//! loopback interface. Needs root (`CAP_NET_RAW`).
//!
//! The kernel marks each packet as sent by this machine or received. Only
//! queries this machine *sent* are recorded, and only *received* answers
//! that match one (server, client port, id, question) are believed, so a
//! device on the network can't plant answers. (Someone who can see the
//! query on the wire can still race a forged answer, as with any plain
//! DNS.)

use nwl_core::dns::{header, parse_response, Answer, Exchange, QueryTracker};
use nwl_core::tls::server_name;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

/// How long a name from a handshake is kept (seconds): connections to a site
/// tend to come in groups.
const CLAIMED_TTL: u32 = 1800;

/// Classic BPF: accept UDP to or from port 53, and TCP segments to port 443
/// that start a TLS ClientHello, IPv4 or IPv6. Offsets are from the network
/// header (the socket is `SOCK_DGRAM`).
const FILTER: [(u16, u8, u8, u32); 30] = [
    (0x30, 0, 0, 0),       // 0: ldb [0]
    (0x54, 0, 0, 0xf0),    // 1: and #0xf0
    (0x15, 0, 5, 0x40),    // 2: IPv4? else 8
    (0x28, 0, 0, 6),       // 3: ldh [6] (fragment offset)
    (0x45, 24, 0, 0x1fff), // 4: a later fragment? drop
    (0xb1, 0, 0, 0),       // 5: ldxb 4*([0]&0xf) (header length)
    (0x30, 0, 0, 9),       // 6: ldb [9] (protocol)
    (0x05, 0, 0, 3),       // 7: ja 11
    (0x15, 0, 20, 0x60),   // 8: IPv6? else drop
    (0x01, 0, 0, 40),      // 9: ldx #40 (header length)
    (0x30, 0, 0, 6),       // 10: ldb [6] (next header)
    (0x15, 0, 4, 17),      // 11: UDP? else 16
    (0x48, 0, 0, 0),       // 12: ldh [x+0] (source port)
    (0x15, 14, 0, 53),     // 13: 53? accept
    (0x48, 0, 0, 2),       // 14: ldh [x+2] (destination port)
    (0x15, 12, 13, 53),    // 15: 53? accept : drop
    (0x15, 0, 12, 6),      // 16: TCP? else drop
    (0x48, 0, 0, 2),       // 17: ldh [x+2] (destination port)
    (0x15, 0, 10, 443),    // 18: 443? else drop
    (0x50, 0, 0, 12),      // 19: ldb [x+12] (data offset)
    (0x54, 0, 0, 0xf0),    // 20: and #0xf0
    (0x74, 0, 0, 2),       // 21: rsh #2
    (0x0c, 0, 0, 0),       // 22: add x
    (0x07, 0, 0, 0),       // 23: tax (now the start of the data)
    (0x48, 0, 0, 0),       // 24: ldh [x+0]
    (0x15, 0, 3, 0x1603),  // 25: a TLS handshake record? else drop
    (0x50, 0, 0, 5),       // 26: ldb [x+5]
    (0x15, 0, 1, 1),       // 27: ClientHello? else drop
    (0x06, 0, 0, 0xffff),  // 28: accept
    (0x06, 0, 0, 0),       // 29: drop
];

pub struct DnsWatcher {
    fd: libc::c_int,
}

impl DnsWatcher {
    pub fn open() -> io::Result<Self> {
        let proto = (libc::ETH_P_ALL as u16).to_be() as libc::c_int;
        // SAFETY: plain syscall; the result is checked.
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, proto) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let watcher = DnsWatcher { fd };
        let mut code: Vec<libc::sock_filter> =
            FILTER.iter().map(|&(code, jt, jf, k)| libc::sock_filter { code, jt, jf, k }).collect();
        let prog = libc::sock_fprog { len: code.len() as u16, filter: code.as_mut_ptr() };
        // SAFETY: `prog` points to `code`, valid for the duration of the call.
        let r = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                (&prog as *const libc::sock_fprog).cast(),
                std::mem::size_of::<libc::sock_fprog>() as u32,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(watcher)
    }

    /// Receives DNS traffic forever (until the socket fails), calling `sink`
    /// with the address answers of each response to one of our queries, and
    /// with the site each TLS connection of ours asks for.
    pub fn run(self, mut sink: impl FnMut(Vec<Answer>)) -> io::Error {
        let mut buf = vec![0u8; 1 << 16];
        let mut queries = QueryTracker::default();
        let start = Instant::now();
        loop {
            // SAFETY: an all-zero sockaddr_ll is valid.
            let mut from: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            let mut from_len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            // SAFETY: buf and from are valid for writes of the given sizes.
            let n = unsafe {
                libc::recvfrom(
                    self.fd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    0,
                    (&mut from as *mut libc::sockaddr_ll).cast(),
                    &mut from_len,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return err;
            }
            let Some(packet) = Packet::parse(&buf[..n as usize]) else { continue };
            let sent = from.sll_pkttype == libc::PACKET_OUTGOING;
            if packet.tcp {
                if let Some(name) = server_name(packet.payload).filter(|_| sent) {
                    let (ip, names) = (packet.dst, vec![name]);
                    sink(vec![Answer { ip, names, ttl: CLAIMED_TTL, claimed: true }]);
                }
                continue;
            }
            let Some((id, is_response, question)) = header(packet.payload) else { continue };
            let now = start.elapsed().as_millis() as u64;
            if !is_response && sent && packet.dst_port == 53 {
                let exchange =
                    Exchange { server: packet.dst, client: packet.src, client_port: packet.src_port, id };
                queries.sent(exchange, question, now);
            } else if is_response && !sent && packet.src_port == 53 {
                let exchange =
                    Exchange { server: packet.src, client: packet.dst, client_port: packet.dst_port, id };
                if queries.answers(exchange, &question, now) {
                    if let Some(answers) = parse_response(packet.payload).filter(|a| !a.is_empty()) {
                        sink(answers);
                    }
                }
            }
        }
    }
}

/// Addresses, ports and payload of a UDP or TCP packet (the filter passed
/// only those).
struct Packet<'a> {
    tcp: bool,
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &'a [u8],
}

impl<'a> Packet<'a> {
    fn parse(packet: &'a [u8]) -> Option<Self> {
        let (src, dst, header, protocol) = match packet.first()? >> 4 {
            4 => {
                let a: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
                let b: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
                (
                    IpAddr::V4(Ipv4Addr::from(a)),
                    IpAddr::V4(Ipv4Addr::from(b)),
                    (packet[0] & 0x0f) as usize * 4,
                    packet[9],
                )
            }
            6 => {
                let a: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
                let b: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
                (IpAddr::V6(Ipv6Addr::from(a)), IpAddr::V6(Ipv6Addr::from(b)), 40, packet[6])
            }
            _ => return None,
        };
        let ports = packet.get(header..header + 8)?;
        let tcp = protocol == 6;
        let data = if tcp { usize::from(*packet.get(header + 12)? >> 4) * 4 } else { 8 };
        Some(Packet {
            tcp,
            src,
            dst,
            src_port: u16::from_be_bytes([ports[0], ports[1]]),
            dst_port: u16::from_be_bytes([ports[2], ports[3]]),
            payload: packet.get(header + data..)?,
        })
    }
}

impl Drop for DnsWatcher {
    fn drop(&mut self) {
        // SAFETY: we own the descriptor.
        unsafe { libc::close(self.fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, UdpSocket};
    use std::sync::mpsc;
    use std::time::Duration;

    fn question(m: &mut Vec<u8>) {
        for label in ["test", "nattowok", "invalid"] {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.extend_from_slice(&[0, 0, 1, 0, 1]);
    }

    fn query(id: [u8; 2]) -> Vec<u8> {
        let mut m = vec![id[0], id[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        question(&mut m);
        m
    }

    /// A response to `test.nattowok.invalid` with one A record.
    fn response(id: [u8; 2], last: u8) -> Vec<u8> {
        let mut m = vec![id[0], id[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        question(&mut m);
        m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, last]);
        m
    }

    #[test]
    fn believes_only_answers_to_our_queries() {
        // Away from the host's own lookups, which the watcher would
        // rightly believe.
        if let Err(e) = crate::linux::private_network() {
            return crate::linux::skip_unless_required(&format!("network namespace: {e}"));
        }
        let watcher = match DnsWatcher::open() {
            Ok(w) => w,
            Err(e) => return crate::linux::skip_unless_required(&format!("packet socket: {e}")),
        };
        let server = match UdpSocket::bind("127.0.0.1:53") {
            Ok(s) => s,
            Err(e) => return crate::linux::skip_unless_required(&format!("binding port 53: {e}")),
        };
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            watcher.run(|answers| {
                let _ = tx.send(answers);
            })
        });
        std::thread::sleep(Duration::from_millis(100));
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        // An answer nobody asked for, from port 53.
        server.send_to(&response([0x55, 0x55], 66), client.local_addr().unwrap()).unwrap();
        client.send_to(&query([0xab, 0xcd]), "127.0.0.1:53").unwrap();
        let mut buf = [0u8; 512];
        let (_, from) = server.recv_from(&mut buf).unwrap();
        // A forged answer with the wrong id, then the real one.
        server.send_to(&response([0x11, 0x11], 88), from).unwrap();
        server.send_to(&response([0xab, 0xcd], 77), from).unwrap();
        // Not DNS at all.
        let other = UdpSocket::bind("127.0.0.1:0").unwrap();
        other.send_to(&response([0xab, 0xcd], 99), client.local_addr().unwrap()).unwrap();

        let answers = rx.recv_timeout(Duration::from_secs(5)).expect("the answer was seen");
        assert_eq!(answers[0].ip, "192.0.2.77".parse::<IpAddr>().unwrap());
        assert_eq!(answers[0].names, ["test.nattowok.invalid"]);
        let more: Vec<Answer> =
            rx.try_iter().chain(rx.recv_timeout(Duration::from_millis(300))).flatten().collect();
        assert!(more.is_empty(), "forged, unsolicited and repeated answers are ignored: {more:?}");
    }

    /// The site a TLS connection asks for names its address, IPv4 and IPv6;
    /// other connections and other data on port 443 don't get through.
    #[test]
    fn handshakes_name_their_site() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        if let Err(e) = crate::linux::private_network() {
            return crate::linux::skip_unless_required(&format!("network namespace: {e}"));
        }
        let watcher = match DnsWatcher::open() {
            Ok(w) => w,
            Err(e) => return crate::linux::skip_unless_required(&format!("packet socket: {e}")),
        };
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            watcher.run(|answers| {
                let _ = tx.send(answers);
            })
        });
        let send = |at: &str, data: &[u8]| {
            let server = TcpListener::bind(at).unwrap();
            let mut client = TcpStream::connect(at).unwrap();
            let (mut inn, _) = server.accept().unwrap();
            client.write_all(data).unwrap();
            let mut buf = vec![0u8; data.len()];
            inn.read_exact(&mut buf).unwrap();
            // The server's own data isn't a site we asked for.
            inn.write_all(&nwl_core::tls::client_hello("reply.example")).unwrap();
        };
        let hello = nwl_core::tls::client_hello;
        send("127.0.0.1:443", &hello("four.example"));
        send("127.0.0.1:8443", &hello("other-port.example"));
        send("127.0.0.1:443", &[0x17; 600]);
        let v6 = TcpListener::bind("[::1]:0").is_ok(); // some containers have none
        if v6 {
            send("[::1]:443", &hello("six.example"));
        }
        let mut got = Vec::new();
        while let Ok(a) = rx.recv_timeout(Duration::from_millis(500)) {
            got.extend(a);
        }
        let seen: Vec<_> = got.iter().map(|a| (a.ip.to_string(), a.names[0].as_str(), a.claimed)).collect();
        let want = [("127.0.0.1".into(), "four.example", true), ("::1".into(), "six.example", true)];
        assert_eq!(seen, want[..if v6 { 2 } else { 1 }]);
    }

    #[test]
    fn packets_are_parsed() {
        // IPv4 header (20 bytes) + UDP header + payload.
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 192, 0, 2, 53];
        p.extend_from_slice(&[0x9c, 0x40, 0, 53, 0, 0, 0, 0]);
        p.extend_from_slice(b"dns");
        let pk = Packet::parse(&p).unwrap();
        assert_eq!((pk.src.to_string(), pk.dst.to_string()), ("10.0.0.2".into(), "192.0.2.53".into()));
        assert_eq!((pk.src_port, pk.dst_port, pk.payload), (40000, 53, &b"dns"[..]));
        assert!(Packet::parse(&p[..25]).is_none(), "truncated");
    }

    /// Damaged and random packets: no panic, and the payload is always a
    /// slice of the packet.
    #[test]
    fn hostile_packets_are_survived() {
        let mut v4 = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 192, 0, 2, 53];
        v4.extend_from_slice(&[0, 53, 0x9c, 0x40, 0, 0, 0, 0]);
        v4.extend(response([1, 2], 3));
        let mut v6 = vec![0x60, 0, 0, 0, 0, 0, 17, 64];
        v6.extend([0x20, 1, 0x0d, 0xb8].iter().chain(&[0; 11]).chain(&[0x35]));
        v6.extend([0x20, 1, 0x0d, 0xb8].iter().chain(&[0; 11]).chain(&[2]));
        v6.extend_from_slice(&[0, 53, 0x9c, 0x40, 0, 0, 0, 0]);
        v6.extend(response([1, 2], 3));
        for p in nwl_core::garble::inputs(&[v4, v6], 200, 30_000, 0x5eed) {
            if let Some(pk) = Packet::parse(&p) {
                assert!(pk.payload.len() <= p.len());
                let _ = server_name(pk.payload);
                let _ = nwl_core::dns::header(pk.payload);
                let _ = nwl_core::dns::parse_response(pk.payload);
            }
        }
    }
}
