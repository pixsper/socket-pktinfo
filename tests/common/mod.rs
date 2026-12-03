//! Helpers shared by the integration tests.
#![allow(dead_code)]

#[cfg(not(target_os = "illumos"))]
use network_interface::{NetworkInterface, NetworkInterfaceConfig};
#[cfg(not(target_os = "illumos"))]
use std::net::IpAddr;

/// When set (to anything but `0`), IPv6 tests fail instead of being skipped if IPv6 is
/// unavailable. CI sets this so a runner without IPv6 can't produce a silent pass.
pub const REQUIRE_IPV6_VAR: &str = "SOCKET_PKTINFO_REQUIRE_IPV6";

/// Name of the network interface the IPv4 interface test should use. If unset, the first
/// non-loopback interface with an IPv4 address is used.
pub const TEST_IFACE_V4_VAR: &str = "SOCKET_PKTINFO_TEST_IFACE_V4";

/// Name of the network interface the IPv6 interface test should use. If unset, the first
/// non-loopback interface with an IPv6 address is used.
pub const TEST_IFACE_V6_VAR: &str = "SOCKET_PKTINFO_TEST_IFACE_V6";

/// When set (to anything but `0`), the IPv6 test skips its multicast step. Only for
/// environments that block IPv6 multicast, such as macOS CI runners, where Local Network
/// privacy makes IPv6 multicast sends fail with EHOSTUNREACH even on loopback.
pub const SKIP_V6_MULTICAST_VAR: &str = "SOCKET_PKTINFO_SKIP_V6_MULTICAST";

fn flag_set(var: &str) -> bool {
    std::env::var(var).is_ok_and(|v| !v.is_empty() && v != "0")
}

pub fn skip_v6_multicast() -> bool {
    flag_set(SKIP_V6_MULTICAST_VAR)
}

/// Read timeout for test sockets, so a lost datagram fails the test instead of hanging it.
pub const RECV_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Sets [`RECV_TIMEOUT`] on `socket`.
pub fn set_recv_timeout(socket: &socket_pktinfo::PktInfoUdpSocket) {
    socket
        .try_clone_std()
        .and_then(|s| s.set_read_timeout(Some(RECV_TIMEOUT)))
        .expect("failed to set read timeout");
}

pub fn ipv6_required() -> bool {
    flag_set(REQUIRE_IPV6_VAR)
}

/// Skips the current IPv6 test with `reason`, or panics if IPv6 testing is required.
pub fn skip_ipv6(reason: &str) {
    if ipv6_required() {
        panic!(
            "IPv6 is required ({}) but unavailable: {}",
            REQUIRE_IPV6_VAR, reason
        );
    }
    eprintln!("skipping IPv6 test: {}", reason);
}

/// Returns the interface to test with and its first address matching `want`, or `None` if
/// no suitable interface exists. If the environment variable `iface_var` is set, the
/// interface with that name is used instead of the first non-loopback match.
#[cfg(not(target_os = "illumos"))]
pub fn test_interface(
    iface_var: &str,
    want: impl Fn(&IpAddr) -> bool,
) -> Option<(NetworkInterface, IpAddr)> {
    let mut interfaces = NetworkInterface::show().expect("failed to list network interfaces");
    interfaces.sort_by_key(|n| n.index);

    let pick = |n: &NetworkInterface| n.addr.iter().map(|a| a.ip()).find(|ip| want(ip));

    if let Ok(name) = std::env::var(iface_var) {
        let iface = interfaces
            .into_iter()
            .find(|n| n.name == name && pick(n).is_some())
            .unwrap_or_else(|| {
                panic!(
                    "{}={} names no interface with a suitable address",
                    iface_var, name
                )
            });
        let ip = pick(&iface).unwrap();
        return Some((iface, ip));
    }

    interfaces
        .into_iter()
        .filter(|n| !n.addr.iter().any(|a| a.ip().is_loopback()))
        .find_map(|n| pick(&n).map(|ip| (n, ip)))
}
