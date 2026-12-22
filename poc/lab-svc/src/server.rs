// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! An echo server for TCP and UDP on IPv4 and IPv6, the inbound side of a test.
//!
//! Its threads run until the process ends, so use it only for services in their own process.

use std::io::Result as IoResult;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::time::Duration;

use poc_log::Logger;
use serde_json::json;

/// Every address of the computer. Only for the sandbox: Windows Firewall may ask the user about it.
pub const ANY_HOST: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
];
/// Pause after a failed call, so that a lasting error does not use a whole processor.
const ERROR_PAUSE: Duration = Duration::from_millis(10);
const MAX_DATAGRAM: usize = 1500;

fn echo_streams(listener: &TcpListener) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            std::thread::sleep(ERROR_PAUSE);
            continue;
        };
        // An error ends this connection only; the client reports it.
        std::thread::spawn(move || std::io::copy(&mut &stream, &mut &stream));
    }
}

fn echo_datagrams(socket: &UdpSocket) {
    let mut buffer = [0; MAX_DATAGRAM];
    loop {
        // Windows reports an unreachable earlier client as an error of the next receive call.
        match socket.recv_from(&mut buffer) {
            Ok((length, client)) => drop(socket.send_to(&buffer[..length], client)),
            Err(_) => std::thread::sleep(ERROR_PAUSE),
        }
    }
}

fn serve_tcp(address: SocketAddr) -> IoResult<SocketAddr> {
    let listener = TcpListener::bind(address)?;
    let bound = listener.local_addr();
    std::thread::spawn(move || echo_streams(&listener));
    bound
}

fn serve_udp(address: SocketAddr) -> IoResult<SocketAddr> {
    let socket = UdpSocket::bind(address)?;
    let bound = socket.local_addr();
    std::thread::spawn(move || echo_datagrams(&socket));
    bound
}

/// Starts a TCP and a UDP server per host address and logs whether each could be opened. Returns
/// the addresses that are served.
pub fn serve(
    log: &Logger,
    service: &str,
    hosts: [IpAddr; 2],
    port: u16,
) -> Vec<(&'static str, SocketAddr)> {
    let mut served = Vec::new();
    for address in hosts.map(|host| SocketAddr::new(host, port)) {
        for (protocol, result) in [("tcp", serve_tcp(address)), ("udp", serve_udp(address))] {
            let mut details =
                json!({ "service": service, "protocol": protocol, "address": address.to_string() });
            let outcome = match result {
                Ok(bound) => {
                    served.push((protocol, bound));
                    "ok"
                }
                Err(error) => {
                    let code = error.raw_os_error().and_then(|c| u32::try_from(c).ok());
                    details["error"] = json!(code.map(poc_log::error_value));
                    "error"
                }
            };
            log.event("serve", outcome, details);
        }
    }
    served
}
