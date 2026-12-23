// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Servers that answer delegated probes and log who asked: HTTP for downloads, DNS for lookups.
//!
//! Both wait a moment before they answer, so that a test can see the open endpoint of the client.

use std::io::{BufRead, BufReader, ErrorKind, Result as IoResult, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use poc_log::Logger;
use serde_json::json;

const HTTP_DELAY: Duration = Duration::from_millis(300);
/// Well below the second after which the DNS Client asks again.
const DNS_DELAY: Duration = Duration::from_millis(200);
const READ_TIMEOUT: Duration = Duration::from_secs(2);
const ERROR_PAUSE: Duration = Duration::from_millis(10);
const MAX_HEADERS: usize = 64;
const MAX_DATAGRAM: usize = 1500;
const BODY: &[u8] = b"Test content of the warden lab service, served over loopback.\r\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Http,
    Dns,
}

/// A server, as text `http:ADDRESS:PORT` or `dns:ADDRESS:PORT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Responder {
    pub protocol: Protocol,
    pub address: SocketAddr,
}

impl FromStr for Responder {
    type Err = String;

    fn from_str(text: &str) -> Result<Responder, String> {
        let invalid = || format!("invalid responder {text}");
        let (scheme, address) = text.split_once(':').ok_or_else(invalid)?;
        let protocol = match scheme {
            "http" => Protocol::Http,
            "dns" => Protocol::Dns,
            _ => return Err(invalid()),
        };
        Ok(Responder {
            protocol,
            address: address.parse().map_err(|_| invalid())?,
        })
    }
}

/// The parts of an HTTP request that matter here.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub agent: String,
    /// First and last byte of `Range: bytes=FIRST-LAST`.
    pub range: Option<(usize, usize)>,
}

fn parse_range(value: &str) -> Option<(usize, usize)> {
    let (first, last) = value.trim().strip_prefix("bytes=")?.split_once('-')?;
    let last = last.parse().unwrap_or(BODY.len() - 1);
    Some((first.parse().ok()?, last.min(BODY.len() - 1))).filter(|(first, last)| first <= last)
}

pub fn read_request(reader: &mut impl BufRead) -> IoResult<Request> {
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut words = line.split_whitespace().map(str::to_owned);
    let mut request = Request {
        method: words.next().ok_or(ErrorKind::UnexpectedEof)?,
        path: words.next().ok_or(ErrorKind::InvalidData)?,
        ..Request::default()
    };
    for _ in 0..MAX_HEADERS {
        let mut header = String::new();
        reader.read_line(&mut header)?;
        let Some((name, value)) = header.split_once(':') else {
            break;
        };
        match name.to_ascii_lowercase().as_str() {
            "user-agent" => value.trim().clone_into(&mut request.agent),
            "range" => request.range = parse_range(value),
            _ => {}
        }
    }
    Ok(request)
}

/// The complete response. BITS needs the length, a validator, and working byte ranges.
pub fn response(request: &Request) -> Vec<u8> {
    let (status, range, body) = match request.range {
        Some((first, last)) => (
            "206 Partial Content",
            format!("Content-Range: bytes {first}-{last}/{}\r\n", BODY.len()),
            &BODY[first..=last],
        ),
        None => ("200 OK", String::new(), BODY),
    };
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\
         {range}Accept-Ranges: bytes\r\nETag: \"warden-lab\"\r\n\
         Last-Modified: Thu, 01 Jan 2026 00:00:00 GMT\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    if request.method != "HEAD" {
        response.extend_from_slice(body);
    }
    response
}

fn answer_http(log: &Logger, service: &str, mut stream: &TcpStream) -> IoResult<()> {
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    let peer = stream.peer_addr()?;
    let request = read_request(&mut BufReader::new(stream))?;
    log.event(
        "answer",
        "ok",
        json!({
            "service": service, "protocol": "http", "peer_port": peer.port(),
            "method": request.method, "name": request.path, "agent": request.agent,
        }),
    );
    std::thread::sleep(HTTP_DELAY);
    stream.write_all(&response(&request))
}

const DNS_HEADER: usize = 12;
const DNS_TYPE_A: [u8; 2] = [0, 1];
/// A pointer to the name in the question, type A, class IN, lifetime 0, and the address 127.0.0.1.
const DNS_ANSWER: &[u8] = &[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1];

/// The name in a query, and the reply: an address for type A, no data for every other type.
/// `None` when the query is not one plain question (RFC 1035).
pub fn dns_reply(query: &[u8]) -> Option<(String, Vec<u8>)> {
    let mut labels = Vec::new();
    let mut position = DNS_HEADER;
    loop {
        let length = usize::from(*query.get(position)?);
        position += 1;
        if length == 0 {
            break;
        }
        let label = query.get(position..position + length)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        position += length;
    }
    let is_address = query.get(position..position + 2)? == DNS_TYPE_A;
    let question = query.get(DNS_HEADER..position + 4)?;
    let mut reply = query[..2].to_vec();
    // Response, recursion available, no error; one question; one answer or none.
    reply.extend_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(is_address), 0, 0, 0, 0]);
    reply.extend_from_slice(question);
    if is_address {
        reply.extend_from_slice(DNS_ANSWER);
    }
    Some((labels.join("."), reply))
}

fn answer_dns(log: &Logger, service: &str, socket: &UdpSocket, query: &[u8], client: SocketAddr) {
    let Some((name, reply)) = dns_reply(query) else {
        return;
    };
    log.event(
        "answer",
        "ok",
        json!({ "service": service, "protocol": "dns", "peer_port": client.port(), "name": name }),
    );
    std::thread::sleep(DNS_DELAY);
    // The client reports a missing reply.
    let _ = socket.send_to(&reply, client);
}

fn serve_http(log: Arc<Logger>, service: String, address: SocketAddr) -> IoResult<SocketAddr> {
    let listener = TcpListener::bind(address)?;
    let bound = listener.local_addr();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                std::thread::sleep(ERROR_PAUSE);
                continue;
            };
            let (log, service) = (Arc::clone(&log), service.clone());
            // An error ends this connection only; the client reports it.
            std::thread::spawn(move || answer_http(&log, &service, &stream));
        }
    });
    bound
}

fn serve_dns(log: Arc<Logger>, service: String, address: SocketAddr) -> IoResult<SocketAddr> {
    let socket = Arc::new(UdpSocket::bind(address)?);
    let bound = socket.local_addr();
    std::thread::spawn(move || {
        let mut buffer = [0; MAX_DATAGRAM];
        loop {
            // Windows reports an unreachable earlier client as an error of the next receive call.
            let Ok((length, client)) = socket.recv_from(&mut buffer) else {
                std::thread::sleep(ERROR_PAUSE);
                continue;
            };
            let query = buffer[..length].to_vec();
            let (log, service, socket) = (Arc::clone(&log), service.clone(), Arc::clone(&socket));
            std::thread::spawn(move || answer_dns(&log, &service, &socket, &query, client));
        }
    });
    bound
}

/// Starts a server in the background and returns its address.
pub fn start(log: &Arc<Logger>, service: &str, responder: Responder) -> IoResult<SocketAddr> {
    let serve = match responder.protocol {
        Protocol::Http => serve_http,
        Protocol::Dns => serve_dns,
    };
    serve(Arc::clone(log), service.to_owned(), responder.address)
}
