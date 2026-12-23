// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use poc_log::Logger;

use super::exchange::Prober;
use super::responder::{dns_reply, read_request, response, Protocol, Request, Responder};
use super::server::serve;
use super::target::{parse_list, Agent, Probe, Stage, Target, Transport};
use super::{socket, Opener, ServiceState};

const SHORT_WAIT: Duration = Duration::from_millis(20);
const LONG_WAIT: Duration = Duration::from_secs(10);

#[test]
fn every_opener_connects() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback listener");
    let target = listener.local_addr().expect("bound address");
    for opener in Opener::ALL {
        let stream = opener
            .connect(target, LONG_WAIT)
            .expect("loopback connection");
        assert_eq!(stream.peer_addr().expect("connected"), target);
    }
}

#[test]
fn openers_report_a_refused_connection() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback listener");
    let target = listener.local_addr().expect("bound address");
    drop(listener);
    for opener in Opener::ALL {
        assert!(opener.connect(target, SHORT_WAIT).is_err());
    }
}

#[test]
fn wait_times_out_without_stop() {
    let state = ServiceState::new(String::from("WardenLabA"));
    assert!(!state.wait_stop(SHORT_WAIT));
}

#[test]
fn stop_request_is_seen_immediately() {
    let state = ServiceState::new(String::from("WardenLabA"));
    state.request_stop();
    assert!(state.wait_stop(Duration::ZERO));
}

#[test]
fn stop_request_wakes_a_waiting_thread() {
    let state = Arc::new(ServiceState::new(String::from("WardenLabA")));
    let waiter = Arc::clone(&state);
    let worker = std::thread::spawn(move || waiter.wait_stop(LONG_WAIT));
    state.request_stop();
    assert!(worker.join().expect("waiter thread"));
}

#[test]
fn targets_name_transport_and_lifetime() {
    let targets = parse_list("tcp:127.0.0.1:1 udp-open:[::1]:2").expect("both targets are valid");
    let [Probe::Exchange(first), Probe::Exchange(second)] = targets.as_slice() else {
        panic!("two exchanges expected");
    };
    assert_eq!((first.transport, first.keep_open), (Transport::Tcp, false));
    assert_eq!((second.transport, second.keep_open), (Transport::Udp, true));
    assert!(second.address.is_ipv6());
    assert_eq!(second.text, "udp-open:[::1]:2");
    assert_eq!(parse_list::<Probe>(""), Ok(Vec::new()));
}

#[test]
fn targets_name_the_impersonated_part() {
    for (text, socket, usage) in [
        ("tcp@socket:127.0.0.1:1", true, false),
        ("udp@use:127.0.0.1:1", false, true),
        ("tcp-open@both:127.0.0.1:1", true, true),
    ] {
        let target: Target = text.parse().expect("valid target");
        assert_eq!(target.impersonate, Some(Stage { socket, usage }), "{text}");
        assert_eq!(target.text, text);
    }
}

#[test]
fn targets_name_the_agent_of_delegated_work() {
    let probes = parse_list("dns:warden.test child:http://127.0.0.1:1 bits:http://127.0.0.1:1")
        .expect("valid targets");
    let agents: Vec<_> = probes
        .iter()
        .map(|probe| match probe {
            Probe::Delegated(delegated) => (delegated.agent, delegated.object.as_str()),
            Probe::Exchange(target) => panic!("{} is not delegated", target.text),
        })
        .collect();
    let url = "http://127.0.0.1:1";
    assert_eq!(
        agents,
        [
            (Agent::DnsClient, "warden.test"),
            (Agent::ChildProgram, url),
            (Agent::Bits, url)
        ]
    );
}

#[test]
fn invalid_targets_are_rejected() {
    for text in [
        "127.0.0.1:1",
        "icmp:127.0.0.1:1",
        "tcp:localhost:1",
        "tcp:::1:1",
        "tcp@never:127.0.0.1:1",
        "tcp@both:[::1]:1",
        "dns:",
    ] {
        assert!(parse_list::<Probe>(text).is_err(), "{text}");
    }
}

/// The served address as a loopback probe target.
fn loopback_target(scheme: &str, port: u16, ipv6: bool) -> Target {
    let host = if ipv6 { "[::1]" } else { "127.0.0.1" };
    format!("{scheme}:{host}:{port}")
        .parse()
        .expect("valid target")
}

#[test]
fn every_kind_of_probe_gets_its_reply() {
    let log = Logger::open(None, "test");
    // Port 0 gives each server a port of its own.
    let loopback = [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
    let served = serve(&log, "test", loopback, 0);
    assert_eq!(served.len(), 4, "TCP and UDP on IPv4 and IPv6");
    for (protocol, address) in served {
        for scheme in [String::from(protocol), format!("{protocol}-open")] {
            let target = loopback_target(&scheme, address.port(), address.is_ipv6());
            let keep_open = target.keep_open;
            let mut prober = Prober::new(target);
            for attempt in 1..=3 {
                let step = prober.probe(attempt).err().map(|failure| failure.step);
                assert_eq!(step, None, "{scheme} {address} attempt {attempt}");
                assert_eq!(prober.has_open_flow(), keep_open);
            }
        }
    }
}

#[test]
fn a_probe_without_a_server_fails() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback listener");
    let port = listener.local_addr().expect("bound address").port();
    drop(listener);
    for scheme in ["tcp", "udp"] {
        let mut prober = Prober::new(loopback_target(scheme, port, false));
        assert!(prober.probe(1).is_err(), "{scheme}");
    }
}

#[test]
fn a_socket_connects_in_a_separate_step() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback listener");
    let SocketAddr::V4(address) = listener.local_addr().expect("bound address") else {
        panic!("IPv4 address expected");
    };
    let stream = socket::create().expect("new socket");
    assert!(stream.peer_addr().is_err(), "not connected yet");
    socket::connect(&stream, address).expect("loopback connection");
    assert_eq!(stream.peer_addr().expect("connected"), address.into());
    let (mut accepted, _) = listener.accept().expect("the same connection");
    drop(stream);
    assert_eq!(accepted.read(&mut [0]).expect("closed by the client"), 0);
}

#[test]
fn responders_are_parsed() {
    let responders: Vec<Responder> =
        parse_list("http:127.0.0.1:80 dns:127.0.0.1:53").expect("valid responders");
    let kinds: Vec<_> = responders
        .iter()
        .map(|responder| (responder.protocol, responder.address.port()))
        .collect();
    assert_eq!(kinds, [(Protocol::Http, 80), (Protocol::Dns, 53)]);
    assert!(parse_list::<Responder>("ftp:127.0.0.1:21").is_err());
}

fn request(text: &str) -> Request {
    read_request(&mut text.as_bytes()).expect("valid request")
}

#[test]
fn a_download_can_ask_for_the_size_or_a_part() {
    let head = request("HEAD /a HTTP/1.1\r\nUser-Agent: Microsoft BITS/7.8\r\n\r\n");
    assert_eq!(head.agent, "Microsoft BITS/7.8");
    let size = String::from_utf8(response(&head)).expect("text");
    assert!(size.starts_with("HTTP/1.1 200 OK\r\n") && size.ends_with("\r\n\r\n"));

    let part = request("GET /a HTTP/1.1\r\nRange: bytes=0-3\r\n\r\n");
    let content = String::from_utf8(response(&part)).expect("text");
    assert!(content.starts_with("HTTP/1.1 206 ") && content.ends_with("\r\n\r\nTest"));
    assert!(content.contains("Content-Length: 4\r\n"));

    let reversed = request("GET /a HTTP/1.1\r\nRange: bytes=9-3\r\n\r\n");
    assert_eq!(reversed.range, None);
}

const TYPE_A: u8 = 1;
const TYPE_AAAA: u8 = 28;

/// A DNS query with ID 7 for `a.test` and the given type.
fn query(record_type: u8) -> Vec<u8> {
    let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(b"\x01a\x04test\x00");
    query.extend_from_slice(&[0, record_type, 0, 1]);
    query
}

#[test]
fn lookups_get_an_ipv4_address_only() {
    let (name, reply) = dns_reply(&query(TYPE_A)).expect("type A");
    assert_eq!(name, "a.test");
    assert_eq!(reply[..8], [0, 7, 0x81, 0x80, 0, 1, 0, 1]);
    assert!(reply.ends_with(&[127, 0, 0, 1]));
    let (_, empty) = dns_reply(&query(TYPE_AAAA)).expect("type AAAA");
    assert_eq!(empty[6..8], [0, 0], "no answer");
    let mut cut_off = query(TYPE_A);
    cut_off.pop();
    assert_eq!(dns_reply(&cut_off), None);
}
