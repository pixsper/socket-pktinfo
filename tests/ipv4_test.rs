// The network-interface dev-dependency does not build on illumos (see Cargo.toml).
#![cfg(not(target_os = "illumos"))]

mod common;

use network_interface::{Addr, NetworkInterface};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use socket_pktinfo::{PktInfo, PktInfoUdpSocket};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn ipv4_test() -> io::Result<()> {
    let (interface, local_ip) =
        common::test_interface(common::TEST_IFACE_V4_VAR, |ip| ip.is_ipv4())
            .expect("Can't run test without any IPv4 network interfaces");
    let IpAddr::V4(local_ip) = local_ip else {
        unreachable!()
    };

    println!(
        "Testing using network interface {} (index {}), ip {}",
        interface.name, interface.index, local_ip
    );

    let multicast_addr = Ipv4Addr::new(238, 10, 20, 31);

    let mut buf = [0; 1024];
    let socket = PktInfoUdpSocket::new(Domain::IPV4)?;
    common::set_recv_timeout(&socket);
    socket.set_multicast_if_v4(&local_ip)?;
    socket.join_multicast_v4(&multicast_addr, &local_ip)?;
    socket.set_multicast_loop_v4(true)?;
    socket.set_multicast_ttl_v4(255)?;
    // An ephemeral port, so no other socket can share the port and take the datagrams.
    socket.bind(&SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).into())?;

    let bound = socket.try_clone_std()?.local_addr()?;
    assert_eq!(bound.ip(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let port = bound.port();

    let local_addr: SockAddr = SocketAddr::new(IpAddr::V4(local_ip), port).into();
    let multicast_socket_addr: SockAddr = SocketAddr::new(multicast_addr.into(), port).into();

    {
        let output_socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        let data = "Hello";
        output_socket.send_to(data.as_bytes(), &local_addr)?;
    }

    let (_, info) = socket.recv(&mut buf)?;
    println!(
        "Unicast packet received on interface index {} from src {} with destination ip {}",
        info.if_index, info.addr_src, info.addr_dst,
    );
    assert_eq!(info.addr_dst, IpAddr::V4(local_ip));

    // Loopback interfaces can't broadcast. macOS CI tests on loopback, as Local Network
    // privacy blocks broadcast and multicast on real interfaces there.
    if local_ip.is_loopback() {
        println!(
            "Skipping broadcast checks: interface {} is a loopback interface",
            interface.name
        );
    } else {
        // The test interface's subnet broadcast address. The limited broadcast address
        // isn't used here: FreeBSD 14 routes it via the default gateway as unicast, so it
        // never loops back to local sockets.
        match subnet_broadcast(&interface, local_ip) {
            Some(broadcast_ip) => {
                let (_, info) = send_broadcast_and_recv(&socket, &mut buf, broadcast_ip, port)?;
                assert_eq!(info.addr_dst, IpAddr::V4(broadcast_ip));
            }
            None => println!(
                "Skipping subnet broadcast check: {} has no netmask or a /31 or /32 prefix",
                local_ip
            ),
        }

        // The limited broadcast address (255.255.255.255), on platforms that loop it back.
        #[cfg(any(target_os = "linux", windows))]
        {
            let (_, info) = send_broadcast_and_recv(&socket, &mut buf, Ipv4Addr::BROADCAST, port)?;
            assert_eq!(info.addr_dst, IpAddr::V4(Ipv4Addr::BROADCAST));
        }
    }

    {
        let output_socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        output_socket.set_multicast_if_v4(&local_ip)?;
        output_socket.set_multicast_loop_v4(true)?;
        let data = "Hello";
        output_socket.send_to(data.as_bytes(), &multicast_socket_addr)?;
    }

    let (_, info) = socket.recv(&mut buf)?;
    println!(
        "Multicast packet received on interface index {} from src {} with destination ip {}",
        info.if_index, info.addr_src, info.addr_dst,
    );
    assert_eq!(info.addr_dst, IpAddr::V4(multicast_addr));

    Ok(())
}

/// Returns the subnet broadcast address of `local_ip` on `interface`, or `None` if it has
/// no netmask or a /31 or /32 prefix, where there is no separate broadcast address.
fn subnet_broadcast(interface: &NetworkInterface, local_ip: Ipv4Addr) -> Option<Ipv4Addr> {
    interface.addr.iter().find_map(|a| match a {
        Addr::V4(v4) if v4.ip == local_ip => v4
            .netmask
            .filter(|mask| u32::from(*mask).count_ones() < 31)
            .map(|mask| Ipv4Addr::from(u32::from(local_ip) | !u32::from(mask))),
        _ => None,
    })
}

/// Sends a broadcast datagram to `broadcast_ip:port` and receives it on `socket`.
fn send_broadcast_and_recv(
    socket: &PktInfoUdpSocket,
    buf: &mut [u8],
    broadcast_ip: Ipv4Addr,
    port: u16,
) -> io::Result<(usize, PktInfo)> {
    let output_socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    output_socket.set_broadcast(true)?;
    output_socket.send_to(b"Hello", &SocketAddr::new(broadcast_ip.into(), port).into())?;

    let (len, info) = socket.recv(buf)?;
    println!(
        "Broadcast packet to {} received on interface index {} from src {} with destination ip {}",
        broadcast_ip, info.if_index, info.addr_src, info.addr_dst,
    );
    assert_eq!(&buf[..len], b"Hello");
    Ok((len, info))
}
