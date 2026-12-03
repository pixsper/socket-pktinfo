//! Small library to allow cross-platform handling of IP_PKTINFO and IPV6_PKTINFO with socket2 crate.
//!
//! Primary use case for this crate is to determine if a UDP packet was sent to a unicast, broadcast or multicast IP address.
//!
//! Library implements a cross-platform wrapper [`crate::PktInfoUdpSocket`] around [`socket2::Socket`] which returns data extracted from
//! the IP_PKTINFO and IPV6_PKTINFO control messages.
//!
//! Supports Windows, Linux, macOS, FreeBSD and illumos, which are tested in CI, as well as
//! NetBSD, OpenBSD and DragonFly BSD. On FreeBSD, OpenBSD and DragonFly BSD, which have no
//! IP_PKTINFO, IPv4 packet info is read from the IP_RECVDSTADDR and IP_RECVIF control messages.
//!
//! # Examples
//!
//! ```no_run
//! use socket2::Domain;
//! use socket_pktinfo::PktInfoUdpSocket;
//! use std::net::{Ipv4Addr, SocketAddrV4};
//!
//! fn main() -> std::io::Result<()> {
//!     let mut buf = [0; 1024];
//!     let socket = PktInfoUdpSocket::new(Domain::IPV4)?;
//!     socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8000).into())?;
//!
//!     match socket.recv(&mut buf) {
//!         Ok((bytes_received, info)) => {
//!             println!(
//!                 "{} bytes received on interface index {} from src {} with destination ip {}",
//!                 bytes_received, info.if_index, info.addr_src, info.addr_dst
//!             );
//!         }
//!         Err(e) => {
//!             eprintln!("Error receiving packet - {}", e);
//!         }
//!     }
//!
//!     Ok(())
//! }
//! ```

#![allow(clippy::unnecessary_cast)]

#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use win::*;

#[cfg(not(windows))]
mod unix;
#[cfg(not(windows))]
pub use unix::*;

/// Buffer for control (ancillary) messages, aligned for the platform's control-message
/// header (`cmsghdr`/`WSACMSGHDR`), whose alignment is at most 8 bytes. Packet info needs
/// well under 100 bytes; the spare room avoids truncating it if other control messages
/// are enabled on the socket.
#[repr(C, align(8))]
struct ControlBuffer([u8; 256]);

impl ControlBuffer {
    fn new() -> Self {
        ControlBuffer([0; 256])
    }
}

/// The error `recv` returns when the OS reports a receive with no datagram: macOS with a
/// zero-length buffer before a datagram arrives, or after the socket is shut down for
/// reading (Windows `WSAESHUTDOWN`).
fn no_datagram_error() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::WouldBlock, "No datagram received")
}

/// Source, destination and receiving interface of a UDP datagram.
#[derive(Debug, Clone)]
pub struct PktInfo {
    /// Interface index
    pub if_index: u64,
    /// Source address
    pub addr_src: std::net::SocketAddr,
    /// Header destination address
    pub addr_dst: std::net::IpAddr,
}
