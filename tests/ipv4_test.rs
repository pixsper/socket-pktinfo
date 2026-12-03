mod common;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use socket_pktinfo::PktInfoUdpSocket;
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

    let port = 8000;
    let multicast_addr = Ipv4Addr::new(238, 10, 20, 31);
    let local_addr: SockAddr = SocketAddr::new(IpAddr::V4(local_ip), port).into();
    // The test interface's subnet broadcast address. The limited broadcast address
    // (255.255.255.255) isn't used: FreeBSD 14 routes it via the default gateway as
    // unicast, so it never loops back to local sockets.
    let broadcast_ip = interface
        .addr
        .iter()
        .find_map(|a| match a {
            network_interface::Addr::V4(v4) if v4.ip == local_ip => v4
                .netmask
                .map(|mask| Ipv4Addr::from(u32::from(local_ip) | !u32::from(mask))),
            _ => None,
        })
        .expect("test interface address has no netmask");
    let broadcast_socket_addr: SockAddr = SocketAddr::new(broadcast_ip.into(), port).into();
    let multicast_socket_addr: SockAddr = SocketAddr::new(multicast_addr.into(), port).into();

    let mut buf = [0; 1024];
    let socket = PktInfoUdpSocket::new(Domain::IPV4)?;
    common::set_recv_timeout(&socket);
    socket.set_reuse_address(true)?;
    socket.set_multicast_if_v4(&local_ip)?;
    socket.join_multicast_v4(&multicast_addr, &local_ip)?;
    socket.set_multicast_loop_v4(true)?;
    socket.set_multicast_ttl_v4(255)?;
    socket.bind(&SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port).into())?;

    let std_udp_socket = socket.try_clone_std()?;
    assert!(
        std_udp_socket.local_addr()? == SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    );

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
    if !local_ip.is_loopback() {
        {
            let output_socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
            output_socket.set_broadcast(true)?;
            let data = "Hello";
            output_socket.send_to(data.as_bytes(), &broadcast_socket_addr)?;
        }

        let (_, info) = socket.recv(&mut buf)?;
        println!(
            "Broadcast packet received on interface index {} from src {} with destination ip {}",
            info.if_index, info.addr_src, info.addr_dst,
        );
        assert_eq!(info.addr_dst, IpAddr::V4(broadcast_ip));
    } else {
        println!(
            "Skipping broadcast check: interface {} is a loopback interface",
            interface.name
        );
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
