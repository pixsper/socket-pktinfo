//! Checks that `PktInfoUdpSocket::recv` behaves the same as `socket2::Socket::recv_from`
//! for edge cases (empty datagrams, truncation, would-block), on IPv4 and IPv6 loopback.

mod common;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use socket_pktinfo::PktInfoUdpSocket;
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Normalised outcome of a receive call so results from both sockets can be compared.
#[derive(Debug, PartialEq)]
enum Outcome {
    Ok {
        len: usize,
        src: SocketAddr,
        data: Vec<u8>,
    },
    Err {
        kind: io::ErrorKind,
        code: Option<i32>,
    },
}

fn outcome_of<T>(r: io::Result<T>, f: impl FnOnce(T) -> Outcome) -> Outcome {
    match r {
        Ok(v) => f(v),
        Err(e) => Outcome::Err {
            kind: e.kind(),
            code: e.raw_os_error(),
        },
    }
}

struct Pair {
    domain: Domain,
    reference: Socket,
    pktinfo: PktInfoUdpSocket,
    sender: Socket,
    reference_addr: SockAddr,
    pktinfo_addr: SockAddr,
}

fn loopback(domain: Domain) -> IpAddr {
    if domain == Domain::IPV4 {
        Ipv4Addr::LOCALHOST.into()
    } else {
        Ipv6Addr::LOCALHOST.into()
    }
}

fn pair(domain: Domain) -> io::Result<Pair> {
    let bind: SockAddr = SocketAddr::new(loopback(domain), 0).into();

    let reference = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    reference.set_read_timeout(Some(common::RECV_TIMEOUT))?;
    reference.bind(&bind)?;
    let pktinfo = PktInfoUdpSocket::new(domain)?;
    common::set_recv_timeout(&pktinfo);
    pktinfo.bind(&bind)?;
    let sender = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sender.bind(&bind)?;

    let reference_addr = reference.local_addr()?;
    let pktinfo_addr = pktinfo.try_clone_std()?.local_addr()?.into();

    Ok(Pair {
        domain,
        reference,
        pktinfo,
        sender,
        reference_addr,
        pktinfo_addr,
    })
}

impl Pair {
    /// Sends `payload` to both sockets, then receives on each with a buffer of `buf_len`.
    fn exchange(&self, payload: &[u8], buf_len: usize) -> (Outcome, Outcome) {
        self.sender
            .send_to(payload, &self.reference_addr)
            .expect("send to reference");
        self.sender
            .send_to(payload, &self.pktinfo_addr)
            .expect("send to pktinfo");
        self.wait_for_datagrams();
        (self.recv_reference(buf_len), self.recv_pktinfo(buf_len))
    }

    /// Blocks until both sockets have the datagram queued. On macOS, a receive into a
    /// zero-length buffer returns immediately if nothing has arrived yet instead of
    /// waiting, which would make the zero-length-buffer case racy. Peeking with a
    /// non-empty buffer waits; its result is irrelevant (Windows reports `WSAEMSGSIZE`).
    fn wait_for_datagrams(&self) {
        let _ = self.reference.peek_from(&mut [MaybeUninit::uninit(); 1]);
        let _ = self
            .pktinfo
            .try_clone_std()
            .expect("clone pktinfo socket")
            .peek_from(&mut [0u8; 1]);
    }

    fn recv_reference(&self, buf_len: usize) -> Outcome {
        let mut buf = vec![MaybeUninit::<u8>::uninit(); buf_len];
        let r = self.reference.recv_from(&mut buf);
        outcome_of(r, |(len, src)| Outcome::Ok {
            len,
            src: src.as_socket().expect("inet source address"),
            data: buf[..len]
                .iter()
                .map(|b| unsafe { b.assume_init() })
                .collect(),
        })
    }

    fn recv_pktinfo(&self, buf_len: usize) -> Outcome {
        let mut buf = vec![0u8; buf_len];
        let r = self.pktinfo.recv(&mut buf);
        outcome_of(r, |(len, info)| {
            assert_eq!(info.addr_dst, loopback(self.domain));
            Outcome::Ok {
                len,
                src: info.addr_src,
                data: buf[..len].to_vec(),
            }
        })
    }
}

fn run(domain: Domain, payload: &[u8], buf_len: usize) {
    let p = match pair(domain) {
        Ok(p) => p,
        Err(e) if domain == Domain::IPV6 => {
            common::skip_ipv6(&format!("IPv6 loopback unavailable: {}", e));
            return;
        }
        Err(e) => panic!("socket setup failed: {}", e),
    };
    let (reference, pktinfo) = p.exchange(payload, buf_len);
    println!(
        "{:?} payload={} buf={}\n  socket2: {:?}\n  pktinfo: {:?}",
        domain,
        payload.len(),
        buf_len,
        reference,
        pktinfo
    );
    // Every case here sends a datagram, so socket2's receive must not time out. Otherwise
    // both sockets could time out identically and the comparison would pass without
    // receiving anything. (Other errors are legitimate: on Windows, a datagram larger than
    // the buffer gives WSAEMSGSIZE.)
    assert!(
        !matches!(
            reference,
            Outcome::Err {
                kind: io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut,
                ..
            }
        ),
        "socket2 reference receive timed out, no datagram arrived: {:?}",
        reference
    );
    assert_eq!(pktinfo, reference);
}

#[test]
fn normal_datagram_v4() {
    run(Domain::IPV4, b"hello", 64);
}

#[test]
fn normal_datagram_v6() {
    run(Domain::IPV6, b"hello", 64);
}

#[test]
fn empty_datagram_v4() {
    run(Domain::IPV4, &[], 64);
}

#[test]
fn empty_datagram_v6() {
    run(Domain::IPV6, &[], 64);
}

#[test]
fn truncated_datagram_v4() {
    run(Domain::IPV4, &[0xAB; 100], 4);
}

#[test]
fn truncated_datagram_v6() {
    run(Domain::IPV6, &[0xAB; 100], 4);
}

#[test]
fn zero_length_buffer_v4() {
    run(Domain::IPV4, b"hello", 0);
}

#[test]
fn would_block_v4() {
    let p = pair(Domain::IPV4).unwrap();
    p.reference.set_nonblocking(true).unwrap();
    p.pktinfo.set_nonblocking(true).unwrap();
    let reference = p.recv_reference(64);
    let pktinfo = p.recv_pktinfo(64);
    println!("would-block\n  socket2: {reference:?}\n  pktinfo: {pktinfo:?}");
    assert_eq!(pktinfo, reference);
}
