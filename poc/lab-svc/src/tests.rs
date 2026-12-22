// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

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
