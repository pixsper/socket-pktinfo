# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.3] - 2026-12-03

### Fixed

- Unix: receiving an empty datagram returns `Ok(0)`, as `socket2::Socket::recv_from`
  does, instead of an error.
- Unix: the control-message buffer is aligned for `cmsghdr`. It was a `Vec<u8>`, so
  reading control messages from it was undefined behaviour.
- Unix: `recv` no longer panics when the control data is too short to hold a header.
- macOS: a receive into a zero-length buffer that returns before a datagram arrives
  reports a `WouldBlock` "No datagram received" error instead of returning an
  unspecified source address.
- Windows: `recv` reads the control-data length returned by `WSARecvMsg` and walks every
  control message using the `WSA_CMSG_*` alignment rules. It previously compared the
  length it passed in and only looked at the first message.
- Windows: the source address length comes from `WSARecvMsg`, and a non-IP source is an
  error instead of a panic.
- Windows: errors are read with `WSAGetLastError`, and `WSAESHUTDOWN` (socket shut down
  for reading) reports the same `WouldBlock` "No datagram received" error as Unix.
- Windows: fixed `non_snake_case` lint warnings on newer toolchains.

### Changed

- Platform support now mirrors socket2. The crate builds on NetBSD, OpenBSD, DragonFly BSD
  and illumos. OpenBSD and DragonFly BSD read IPv4 packet info from `IP_RECVDSTADDR` and
  `IP_RECVIF`, as FreeBSD does. `join_multicast_v4_n`, `leave_multicast_v4_n` and
  `set_reuse_port` are only available on the platforms where socket2 provides them
  ([#8](https://github.com/pixsper/socket-pktinfo/pull/8), thanks @PuffyWithEyes).
- Documentation lists every supported platform, and the README and crate example compile
  without warnings.
- The published package no longer includes the `.github` and `.idea` directories.

### Testing

- CI runs the tests on Linux, macOS, Windows, FreeBSD 14 and 15, and OmniOS (illumos),
  including IPv6.
- New tests check that `recv` behaves like `socket2::Socket::recv_from` for normal, empty
  and truncated datagrams, zero-length buffers and would-block, on IPv4 and IPv6.

[0.4.3]: https://github.com/pixsper/socket-pktinfo/compare/v0.4.2...v0.4.3
