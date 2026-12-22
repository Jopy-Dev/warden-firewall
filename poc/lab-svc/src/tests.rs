// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use poc_log::Logger;

use super::exchange::Prober;
use super::server::serve;
use super::target::{parse_targets, Target, Transport};
use super::{Opener, ServiceState};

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
    let targets =
        parse_targets("tcp:127.0.0.1:1 udp-open:[::1]:2").expect("both targets are valid");
    let [first, second] = targets.as_slice() else {
        panic!("two targets expected");
    };
    assert_eq!((first.transport, first.keep_open), (Transport::Tcp, false));
    assert_eq!((second.transport, second.keep_open), (Transport::Udp, true));
    assert!(second.address.is_ipv6());
    assert_eq!(second.text, "udp-open:[::1]:2");
    assert_eq!(parse_targets(""), Ok(Vec::new()));
}

#[test]
fn invalid_targets_are_rejected() {
    for text in [
        "127.0.0.1:1",
        "icmp:127.0.0.1:1",
        "tcp:localhost:1",
        "tcp:::1:1",
    ] {
        assert!(parse_targets(text).is_err(), "{text}");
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
