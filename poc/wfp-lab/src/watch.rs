// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Probes many connections at a high rate and reports in which order their outcomes occurred.
//!
//! Each cell has a thread that makes one attempt after the other, so the outcomes of a cell have a
//! strict order. A line on standard input starts a new window with that name; the report lists per
//! window and cell the runs of equal outcomes. An attempt belongs to the window in which it began.
//! The program is its own server, so apart from cells of the kind `outside` nothing leaves loopback.

use std::io::{BufRead, Error, ErrorKind, Read, Result as IoResult, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};
use windows_sys::Win32::Networking::WinSock::{setsockopt, LINGER, SOCKET, SOL_SOCKET, SO_LINGER};

use crate::engine::Failure;
use crate::load::{failure, outcome_name};

const TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A new connection per attempt.
    New,
    /// One connection that stays open; an attempt sends a byte and waits for it to come back.
    Open,
    /// A new connection to an address that this program does not serve.
    Outside,
}

#[derive(Clone, Debug)]
pub struct Cell {
    pub name: String,
    pub target: SocketAddr,
    pub kind: Kind,
}

impl Cell {
    fn parse(value: &Value) -> Option<Cell> {
        Some(Cell {
            name: value["name"].as_str()?.to_owned(),
            target: value["target"].as_str()?.parse().ok()?,
            kind: match value["kind"].as_str()? {
                "new" => Kind::New,
                "open" => Kind::Open,
                "outside" => Kind::Outside,
                _ => return None,
            },
        })
    }
}

/// `[{"name": "a", "target": "127.0.0.2:7101", "kind": "new"}]`
pub fn parse_cells(text: &str) -> Result<Vec<Cell>, String> {
    let value: Value = serde_json::from_str(text).map_err(|error| error.to_string())?;
    value
        .as_array()
        .ok_or("the cells are no list")?
        .iter()
        .map(|cell| Cell::parse(cell).ok_or_else(|| format!("invalid cell {cell}")))
        .collect()
}

pub struct WatchOptions {
    pub cells: Vec<Cell>,
    pub interval: Duration,
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_micros()).unwrap_or(u64::MAX)
        })
}

/// Attempts of one cell in a row with the same outcome in the same window.
struct Run {
    window: usize,
    outcome: String,
    count: u64,
    from_us: u64,
    to_us: u64,
    /// Longest time without an attempt under way, the time since the run before included.
    gap_us: u64,
}

/// The history of one cell.
#[derive(Default)]
pub struct Track {
    runs: Vec<Run>,
}

impl Track {
    /// Adds one attempt that began at `from_us` and ended at `to_us`.
    pub fn add(&mut self, window: usize, outcome: String, from_us: u64, to_us: u64) {
        let gap_us = self
            .runs
            .last()
            .map_or(0, |run| from_us.saturating_sub(run.to_us));
        match self.runs.last_mut() {
            Some(run) if run.window == window && run.outcome == outcome => {
                run.count += 1;
                run.to_us = to_us;
                run.gap_us = run.gap_us.max(gap_us);
            }
            _ => self.runs.push(Run {
                window,
                outcome,
                count: 1,
                from_us,
                to_us,
                gap_us,
            }),
        }
    }

    pub fn describe(&self, window: usize) -> Value {
        let runs = self.runs.iter().filter(|run| run.window == window);
        runs.map(|run| {
            json!({
                "outcome": run.outcome,
                "count": run.count,
                "from_us": run.from_us,
                "to_us": run.to_us,
                "gap_us": run.gap_us,
            })
        })
        .collect()
    }
}

/// Makes Windows drop the connection at once when it is closed. Otherwise every attempt would keep
/// its local port for minutes, and the ports would run out.
fn close_at_once(stream: &TcpStream) -> IoResult<()> {
    let option = LINGER {
        l_onoff: 1,
        l_linger: 0,
    };
    let socket = SOCKET::try_from(stream.as_raw_socket()).map_err(Error::other)?;
    let length = i32::try_from(size_of::<LINGER>()).unwrap_or(i32::MAX);
    // SAFETY: the stream keeps the socket open; the option is a LINGER of the stated length.
    let code = unsafe {
        setsockopt(
            socket,
            SOL_SOCKET,
            SO_LINGER,
            (&raw const option).cast(),
            length,
        )
    };
    if code == 0 {
        Ok(())
    } else {
        Err(Error::last_os_error())
    }
}

fn open(target: &SocketAddr) -> IoResult<TcpStream> {
    let stream = TcpStream::connect_timeout(target, TIMEOUT)?;
    close_at_once(&stream)?;
    Ok(stream)
}

/// One byte there and back over the open connection. A broken connection is replaced by the next
/// attempt, so that the report shows how often it broke.
fn exchange(flow: &mut Option<TcpStream>, target: &SocketAddr) -> IoResult<()> {
    if flow.is_none() {
        let stream = open(target)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_nodelay(true)?;
        *flow = Some(stream);
    }
    let result = flow.as_mut().map_or(Ok(()), |stream| {
        stream.write_all(b"x")?;
        stream.read_exact(&mut [0])
    });
    if result.is_err() {
        *flow = None;
    }
    result
}

fn echo(mut stream: TcpStream) {
    let mut byte = [0];
    while stream
        .read_exact(&mut byte)
        .and_then(|()| stream.write_all(&byte))
        .is_ok()
    {}
}

/// Accepts the connections of a cell until the process ends.
fn serve(cell: &Cell) -> Result<(), Failure> {
    let listener = TcpListener::bind(cell.target).map_err(|error| failure("bind", &error))?;
    let kind = cell.kind;
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if kind == Kind::Open {
                std::thread::spawn(move || echo(stream));
            }
        }
    });
    Ok(())
}

struct Shared {
    window: AtomicUsize,
    stop: AtomicBool,
}

fn probe(cell: &Cell, interval: Duration, shared: &Shared) -> Track {
    let mut track = Track::default();
    let mut flow = None;
    while !shared.stop.load(Ordering::Acquire) {
        let due = Instant::now() + interval;
        let window = shared.window.load(Ordering::Acquire);
        let from_us = now_us();
        let result = match cell.kind {
            Kind::New | Kind::Outside => open(&cell.target).map(drop),
            Kind::Open => exchange(&mut flow, &cell.target),
        };
        let outcome = match &result {
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => String::from("closed"),
            result => outcome_name(result),
        };
        track.add(window, outcome, from_us, now_us());
        if let Some(wait) = due.checked_duration_since(Instant::now()) {
            std::thread::sleep(wait);
        }
    }
    track
}

/// Reads window names until the input ends; the first window is called `start`.
fn read_windows(shared: &Shared) -> Vec<String> {
    let mut names = vec![String::from("start")];
    println!("{}", json!({ "event": "ready" }));
    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        names.push(line.trim_start_matches('\u{feff}').trim().to_owned());
        shared.window.store(names.len() - 1, Ordering::Release);
    }
    shared.stop.store(true, Ordering::Release);
    names
}

/// Probes until standard input ends and reports what happened in each window.
pub fn run(options: &WatchOptions) -> Result<Value, Failure> {
    let served = options
        .cells
        .iter()
        .filter(|cell| cell.kind != Kind::Outside);
    served.into_iter().try_for_each(serve)?;
    let shared = Shared {
        window: AtomicUsize::new(0),
        stop: AtomicBool::new(false),
    };
    let (names, tracks) = std::thread::scope(|scope| {
        let workers: Vec<_> = options
            .cells
            .iter()
            .map(|cell| scope.spawn(|| probe(cell, options.interval, &shared)))
            .collect();
        let names = read_windows(&shared);
        let tracks: Vec<Track> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap_or_default())
            .collect();
        (names, tracks)
    });
    let windows: Vec<Value> = names
        .iter()
        .enumerate()
        .map(|(index, name)| {
            let cells: Map<String, Value> = options
                .cells
                .iter()
                .zip(&tracks)
                .map(|(cell, track)| (cell.name.clone(), track.describe(index)))
                .collect();
            json!({ "name": name, "cells": cells })
        })
        .collect();
    Ok(json!({ "event": "report", "windows": windows }))
}
