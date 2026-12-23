// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! TCP over IPv4 with separate steps for creating and connecting a socket, which the standard library
//! does in one call. A thread can then act as another account in only one of the steps.

use std::io::{Error, Result as IoResult};
use std::net::{SocketAddrV4, TcpStream};
use std::os::windows::io::{AsRawSocket, FromRawSocket, RawSocket};
use std::ptr::null;
use std::sync::OnceLock;

use windows_sys::Win32::Networking::WinSock::{
    connect as connect_socket, WSASocketW, WSAStartup, AF_INET, INVALID_SOCKET, IN_ADDR,
    IPPROTO_TCP, SOCKADDR_IN, SOCKET, SOCK_STREAM, WSADATA, WSA_FLAG_NO_HANDLE_INHERIT,
    WSA_FLAG_OVERLAPPED,
};

const WINSOCK_VERSION: u16 = 0x0202;

/// Winsock must be started once per process; it ends with the process.
fn start_winsock() -> IoResult<()> {
    static STARTED: OnceLock<i32> = OnceLock::new();
    // SAFETY: a supported version and a local out-structure.
    let code =
        *STARTED.get_or_init(|| unsafe { WSAStartup(WINSOCK_VERSION, &mut WSADATA::default()) });
    if code == 0 {
        Ok(())
    } else {
        Err(Error::from_raw_os_error(code))
    }
}

/// A new TCP socket that is not connected yet.
pub fn create() -> IoResult<TcpStream> {
    start_winsock()?;
    // SAFETY: valid constants and no protocol information.
    let socket = unsafe {
        WSASocketW(
            i32::from(AF_INET),
            SOCK_STREAM,
            IPPROTO_TCP,
            null(),
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if socket == INVALID_SOCKET {
        return Err(Error::last_os_error());
    }
    // SAFETY: the socket is valid, and nothing else owns it.
    Ok(unsafe { TcpStream::from_raw_socket(socket as RawSocket) })
}

/// Connects a socket from [`create`]. Waits as long as Windows does, so it is for loopback only.
pub fn connect(stream: &TcpStream, address: SocketAddrV4) -> IoResult<()> {
    let mut name = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: address.port().to_be(),
        ..SOCKADDR_IN::default()
    };
    name.sin_addr = IN_ADDR::default();
    name.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.ip().octets());
    let length = i32::try_from(size_of::<SOCKADDR_IN>()).unwrap_or(i32::MAX);
    let socket = SOCKET::try_from(stream.as_raw_socket()).map_err(Error::other)?;
    // SAFETY: the stream keeps the socket open; the name is a SOCKADDR_IN of the stated length.
    let result = unsafe { connect_socket(socket, (&raw const name).cast(), length) };
    if result == 0 {
        Ok(())
    } else {
        Err(Error::last_os_error())
    }
}
