// The network-interface dev-dependency does not build on illumos (see Cargo.toml).
#![cfg(not(target_os = "illumos"))]

mod common;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use socket_pktinfo::PktInfoUdpSocket;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};

/// Receives unicast and multicast IPv6 datagrams on a specific interface and checks the
/// destination address and interface index reported in `PktInfo`.
#[test]
fn ipv6_test() -> io::Result<()> {
    let Some((interface, IpAddr::V6(local_ip))) =
        common::test_interface(common::TEST_IFACE_V6_VAR, |ip| ip.is_ipv6())
    else {
        common::skip_ipv6("no non-loopback interface with an IPv6 address");
        return Ok(());
    };

    println!(
        "Testing using network interface {} (index {}), ip {}",
        interface.name, interface.index, local_ip
    );

    // Link-local addresses need the interface as scope id; others must not have one.
    let scope_id = if local_ip.segments()[0] & 0xffc0 == 0xfe80 {
        interface.index
    } else {
        0
    };

    // Use the narrowest scope that suits the interface, so the group never leaves the
    // host or its link: interface-local (ff01::) on loopback, link-local (ff02::)
    // otherwise. macOS rejects link-local multicast on lo0 with EHOSTUNREACH, apparently
    // because Local Network privacy treats it as local-network traffic.
    let multicast_addr: Ipv6Addr = if local_ip.is_loopback() {
        "ff01::5afe".parse().unwrap()
    } else {
        "ff02::5afe".parse().unwrap()
    };

    let mut buf = [0; 8972];
    let socket = PktInfoUdpSocket::new(Domain::IPV6)?;
    common::set_recv_timeout(&socket);
    socket.join_multicast_v6(&multicast_addr, interface.index)?;
    socket.set_multicast_loop_v6(true)?;
    socket.set_multicast_hops_v6(255)?;
    // Bind to the unspecified address: Linux and the BSDs only deliver multicast to
    // sockets bound to the group or wildcard address, not to a unicast address.
    socket.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0).into())?;
    let port = socket.try_clone_std()?.local_addr()?.port();

    let local_addr: SockAddr = SocketAddrV6::new(local_ip, port, 0, scope_id).into();
    let multicast_socket_addr: SockAddr =
        SocketAddrV6::new(multicast_addr, port, 0, interface.index).into();

    {
        let output_socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        output_socket.send_to(b"Hello", &local_addr)?;
    }

    let (len, info) = socket.recv(&mut buf)?;
    println!(
        "Unicast packet received on interface index {} from src {} with destination ip {}",
        info.if_index, info.addr_src, info.addr_dst
    );
    assert_eq!(&buf[..len], b"Hello");
    assert_eq!(info.addr_dst, IpAddr::V6(local_ip));

    if common::skip_v6_multicast() {
        println!(
            "Skipping IPv6 multicast check: {} is set",
            common::SKIP_V6_MULTICAST_VAR
        );
        return Ok(());
    }

    {
        let output_socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        output_socket.set_multicast_if_v6(interface.index)?;
        output_socket.set_multicast_loop_v6(true)?;
        output_socket.send_to(b"Hello", &multicast_socket_addr)?;
    }

    let (len, info) = socket.recv(&mut buf)?;
    println!(
        "Multicast packet received on interface index {} from src {} with destination ip {}",
        info.if_index, info.addr_src, info.addr_dst,
    );
    assert_eq!(&buf[..len], b"Hello");
    assert_eq!(info.addr_dst, IpAddr::V6(multicast_addr));
    assert_eq!(info.if_index, u64::from(interface.index));

    Ok(())
}
