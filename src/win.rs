use std::fmt::{Debug, Formatter};
use std::io::{Error, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::io::{AsRawSocket, RawSocket};
use std::{io, mem, ptr};

use socket2::{Domain, InterfaceIndexOrAddress, Protocol, SockAddr, SockAddrStorage, Socket, Type};
use windows_sys::core::{PCSTR, PSTR};
use windows_sys::Win32::Networking::WinSock::{
    self, CMSGHDR, IN6_PKTINFO, IN_PKTINFO, IPPROTO_IP, IPPROTO_IPV6, IPV6_PKTINFO, IP_PKTINFO,
    LPFN_WSARECVMSG, LPWSAOVERLAPPED_COMPLETION_ROUTINE, SIO_GET_EXTENSION_FUNCTION_POINTER,
    SOCKET, WSABUF, WSAESHUTDOWN, WSAID_WSARECVMSG, WSAMSG,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

use crate::{no_datagram_error, ControlBuffer, PktInfo};

/// Alignment of control-message headers and data, as `WSA_CMSGHDR_ALIGN` and
/// `WSA_CMSGDATA_ALIGN` in `ws2def.h` (8 bytes on 64-bit Windows, 4 on 32-bit).
const CMSG_ALIGN: usize = mem::align_of::<usize>();

const fn cmsg_align(len: usize) -> usize {
    (len + CMSG_ALIGN - 1) & !(CMSG_ALIGN - 1)
}

/// Offset of a control message's data from its header (`WSA_CMSG_DATA`).
const CMSG_DATA_OFFSET: usize = cmsg_align(mem::size_of::<CMSGHDR>());

unsafe fn setsockopt<T>(socket: RawSocket, opt: i32, val: i32, payload: T) -> io::Result<()>
where
    T: Copy,
{
    let payload = &payload as *const T as PCSTR;
    if WinSock::setsockopt(socket as _, opt, val, payload, mem::size_of::<T>() as i32) == 0 {
        Ok(())
    } else {
        Err(Error::from_raw_os_error(WinSock::WSAGetLastError()))
    }
}

type WSARecvMsgExtension = unsafe extern "system" fn(
    s: SOCKET,
    msg: *mut WSAMSG,
    bytes_received: *mut u32,
    overlapped: *mut OVERLAPPED,
    completion_routine: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;

fn locate_wsarecvmsg(socket: RawSocket) -> io::Result<WSARecvMsgExtension> {
    let mut fn_pointer: usize = 0;
    let mut byte_len: u32 = 0;

    let r = unsafe {
        WinSock::WSAIoctl(
            socket as _,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            &WSAID_WSARECVMSG as *const _ as *mut _,
            mem::size_of_val(&WSAID_WSARECVMSG) as u32,
            &mut fn_pointer as *const _ as *mut _,
            mem::size_of_val(&fn_pointer) as u32,
            &mut byte_len,
            ptr::null_mut(),
            None,
        )
    };
    if r != 0 {
        return Err(Error::from_raw_os_error(unsafe {
            WinSock::WSAGetLastError()
        }));
    }

    if mem::size_of::<LPFN_WSARECVMSG>() != byte_len as _ {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            "Locating fn pointer to WSARecvMsg returned different expected bytes",
        ));
    }
    let cast_to_fn: LPFN_WSARECVMSG = unsafe { mem::transmute(fn_pointer) };

    match cast_to_fn {
        None => Err(io::Error::new(
            io::ErrorKind::Other,
            "WSARecvMsg extension not found",
        )),
        Some(extension) => Ok(extension),
    }
}

pub struct PktInfoUdpSocket {
    socket: Socket,
    domain: Domain,
    wsarecvmsg: WSARecvMsgExtension,
}

impl Debug for PktInfoUdpSocket {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.socket.fmt(f)
    }
}

impl AsRawSocket for PktInfoUdpSocket {
    fn as_raw_socket(&self) -> RawSocket {
        self.socket.as_raw_socket()
    }
}

impl PktInfoUdpSocket {
    pub fn new(domain: Domain) -> io::Result<PktInfoUdpSocket> {
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;

        match domain {
            Domain::IPV4 => unsafe {
                setsockopt(socket.as_raw_socket(), IPPROTO_IP, IP_PKTINFO, true as i32)?;
            },
            Domain::IPV6 => unsafe {
                setsockopt(
                    socket.as_raw_socket(),
                    IPPROTO_IPV6,
                    IPV6_PKTINFO,
                    true as i32,
                )?;
            },
            _ => return Err(Error::from(ErrorKind::Unsupported)),
        }

        let wsarecvmsg: WSARecvMsgExtension = locate_wsarecvmsg(socket.as_raw_socket())?;

        Ok(PktInfoUdpSocket {
            socket,
            domain,
            wsarecvmsg,
        })
    }

    pub fn domain(&self) -> Domain {
        self.domain
    }
    pub fn set_reuse_address(&self, reuse: bool) -> io::Result<()> {
        self.socket.set_reuse_address(reuse)
    }

    pub fn join_multicast_v4(&self, addr: &Ipv4Addr, interface: &Ipv4Addr) -> io::Result<()> {
        self.socket.join_multicast_v4(addr, interface)
    }

    /// Drop membership in a multicast group for IPv4.
    pub fn leave_multicast_v4(&self, addr: &Ipv4Addr, interface: &Ipv4Addr) -> io::Result<()> {
        self.socket.leave_multicast_v4(addr, interface)
    }

    pub fn join_multicast_v4_n(
        &self,
        addr: &Ipv4Addr,
        interface: &InterfaceIndexOrAddress,
    ) -> io::Result<()> {
        self.socket.join_multicast_v4_n(addr, interface)
    }

    pub fn leave_multicast_v4_n(
        &self,
        addr: &Ipv4Addr,
        interface: &InterfaceIndexOrAddress,
    ) -> io::Result<()> {
        self.socket.leave_multicast_v4_n(addr, interface)
    }

    pub fn set_multicast_if_v4(&self, interface: &Ipv4Addr) -> io::Result<()> {
        self.socket.set_multicast_if_v4(interface)
    }

    pub fn set_multicast_loop_v4(&self, loop_v4: bool) -> io::Result<()> {
        self.socket.set_multicast_loop_v4(loop_v4)
    }

    pub fn set_multicast_ttl_v4(&self, ttl: u32) -> io::Result<()> {
        self.socket.set_multicast_ttl_v4(ttl)
    }

    pub fn join_multicast_v6(&self, addr: &Ipv6Addr, interface: u32) -> io::Result<()> {
        self.socket.join_multicast_v6(addr, interface)
    }

    /// Drop membership in a multicast group for IPv6.
    pub fn leave_multicast_v6(&self, addr: &Ipv6Addr, interface: u32) -> io::Result<()> {
        self.socket.leave_multicast_v6(addr, interface)
    }

    pub fn set_multicast_if_v6(&self, interface: u32) -> io::Result<()> {
        self.socket.set_multicast_if_v6(interface)
    }

    pub fn set_multicast_loop_v6(&self, loop_v6: bool) -> io::Result<()> {
        self.socket.set_multicast_loop_v6(loop_v6)
    }

    pub fn set_multicast_hops_v6(&self, hops: u32) -> io::Result<()> {
        self.socket.set_multicast_hops_v6(hops)
    }

    pub fn set_nonblocking(&self, reuse: bool) -> io::Result<()> {
        self.socket.set_nonblocking(reuse)
    }

    pub fn bind(&self, addr: &SockAddr) -> io::Result<()> {
        self.socket.bind(addr)
    }

    pub fn send(&self, buf: &[u8]) -> io::Result<usize> {
        self.socket.send(buf)
    }

    pub fn send_to(&self, buf: &[u8], addr: &SockAddr) -> io::Result<usize> {
        self.socket.send_to(buf, addr)
    }

    pub fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, PktInfo)> {
        let mut data = WSABUF {
            buf: buf.as_mut_ptr() as PSTR,
            len: buf.len() as u32,
        };

        let mut control_buffer = ControlBuffer::new();
        let control = WSABUF {
            buf: control_buffer.0.as_mut_ptr(),
            len: mem::size_of_val(&control_buffer.0) as u32,
        };

        let mut addr = SockAddrStorage::zeroed();
        let mut wsa_msg = WSAMSG {
            name: &mut addr as *mut _ as *mut _,
            namelen: addr.size_of(),
            lpBuffers: &mut data,
            Control: control,
            dwBufferCount: 1,
            dwFlags: 0,
        };

        let mut read_bytes = 0;
        let r = unsafe {
            (self.wsarecvmsg)(
                self.socket.as_raw_socket() as _,
                &mut wsa_msg,
                &mut read_bytes,
                ptr::null_mut(),
                None,
            )
        };

        if r != 0 {
            let code = unsafe { WinSock::WSAGetLastError() };
            // socket2 reports a receive on a socket shut down for reading as Ok(0). There
            // is no datagram, and so no packet info, so report it as no datagram received.
            if code == WSAESHUTDOWN {
                return Err(no_datagram_error());
            }
            return Err(Error::from_raw_os_error(code));
        }

        let addr_src = unsafe { SockAddr::new(addr, wsa_msg.namelen) }
            .as_socket()
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "Source address is not IP"))?;

        // WSARecvMsg sets Control.len to the length of the control data it wrote.
        let control_len = (wsa_msg.Control.len as usize).min(control_buffer.0.len());
        let control_data = &control_buffer.0[..control_len];

        let mut addr_dst = None;
        let mut if_index = 0;
        for (level, kind, data) in ControlMessages::new(control_data) {
            match (level, kind) {
                (IPPROTO_IP, IP_PKTINFO) if data.len() >= mem::size_of::<IN_PKTINFO>() => {
                    let info: IN_PKTINFO =
                        unsafe { ptr::read_unaligned(data.as_ptr() as *const _) };
                    addr_dst = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(unsafe {
                        info.ipi_addr.S_un.S_addr
                    }))));
                    if_index = info.ipi_ifindex as u64;
                    break;
                }
                (IPPROTO_IPV6, IPV6_PKTINFO) if data.len() >= mem::size_of::<IN6_PKTINFO>() => {
                    let info: IN6_PKTINFO =
                        unsafe { ptr::read_unaligned(data.as_ptr() as *const _) };
                    addr_dst = Some(IpAddr::V6(Ipv6Addr::from(unsafe { info.ipi6_addr.u.Byte })));
                    if_index = info.ipi6_ifindex as u64;
                    break;
                }
                _ => {}
            }
        }

        match addr_dst {
            None => Err(Error::new(
                ErrorKind::NotFound,
                "Failed to read PKTINFO from socket",
            )),
            Some(addr_dst) => Ok((
                read_bytes as usize,
                PktInfo {
                    if_index,
                    addr_src,
                    addr_dst,
                },
            )),
        }
    }

    /// Creates a new independently owned std UdpSocket from this PktInfoUdpSocket.
    ///
    /// This is useful to mix and match functionality from this crate with stdlib or other crates.
    pub fn try_clone_std(&self) -> io::Result<std::net::UdpSocket> {
        Ok(self.socket.try_clone()?.into())
    }
}

/// Iterates over the control messages in a buffer filled by `WSARecvMsg`, following the
/// `WSA_CMSG_FIRSTHDR`/`WSA_CMSG_NXTHDR` macros, yielding `(level, type, data)`. Stops at
/// the first header that is truncated or claims more data than the buffer holds.
struct ControlMessages<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> ControlMessages<'a> {
    fn new(buf: &'a [u8]) -> Self {
        ControlMessages { buf, offset: 0 }
    }
}

impl<'a> Iterator for ControlMessages<'a> {
    type Item = (i32, i32, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let rest = self.buf.get(self.offset..)?;
        if rest.len() < mem::size_of::<CMSGHDR>() {
            return None;
        }
        let header: CMSGHDR = unsafe { ptr::read_unaligned(rest.as_ptr() as *const _) };
        let cmsg_len = header.cmsg_len;
        if cmsg_len < CMSG_DATA_OFFSET || cmsg_len > rest.len() {
            self.offset = self.buf.len();
            return None;
        }
        let data = &rest[CMSG_DATA_OFFSET..cmsg_len];
        self.offset += cmsg_align(cmsg_len);
        Some((header.cmsg_level, header.cmsg_type, data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_cmsg(buf: &mut Vec<u8>, level: i32, kind: i32, data: &[u8]) {
        let header = CMSGHDR {
            cmsg_len: CMSG_DATA_OFFSET + data.len(),
            cmsg_level: level,
            cmsg_type: kind,
        };
        let start = buf.len();
        buf.resize(start + CMSG_DATA_OFFSET, 0);
        unsafe { ptr::write_unaligned(buf[start..].as_mut_ptr() as *mut CMSGHDR, header) };
        buf.extend_from_slice(data);
        buf.resize(start + cmsg_align(header.cmsg_len), 0);
    }

    #[test]
    fn control_messages_walks_all_messages() {
        let mut buf = Vec::new();
        push_cmsg(&mut buf, 1, 2, &[0xAA; 3]);
        push_cmsg(&mut buf, IPPROTO_IP, IP_PKTINFO, &[0xBB; 8]);
        let messages: Vec<_> = ControlMessages::new(&buf).collect();
        assert_eq!(
            messages,
            vec![
                (1, 2, &[0xAA; 3][..]),
                (IPPROTO_IP, IP_PKTINFO, &[0xBB; 8][..])
            ]
        );
    }

    #[test]
    fn control_messages_stops_at_truncated_message() {
        let mut buf = Vec::new();
        push_cmsg(&mut buf, 1, 2, &[0xAA; 3]);
        push_cmsg(&mut buf, IPPROTO_IP, IP_PKTINFO, &[0xBB; 8]);
        buf.truncate(buf.len() - 1);
        assert_eq!(ControlMessages::new(&buf).count(), 1);
        assert_eq!(ControlMessages::new(&buf[..4]).count(), 0);
    }
}
