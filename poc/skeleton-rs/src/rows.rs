// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

//! Made-up list content, the same in `skeleton-cpp`: 300 applications and 1,000 connections.
//!
//! Every value is computed from the row number, so both programs show and store the same text.

use std::net::Ipv4Addr;

pub const APP_ROWS: u32 = 300;
pub const CONNECTION_ROWS: u32 = 1000;
pub const APP_COLUMNS: [&str; 5] = ["Name", "Policy", "Type", "Publisher", "Path"];
pub const CONNECTION_COLUMNS: [&str; 6] = [
    "Application",
    "Protocol",
    "Local address",
    "Remote address",
    "State",
    "Process ID",
];

const PUBLISHERS: u32 = 40;
const FIRST_LOCAL_PORT: u32 = 49_152;
const LOCAL_PORTS: u32 = 16_000;
const REMOTE_NETWORK: u32 = 0xC633_6400; // 198.51.100.0/24, reserved for documentation
const LOCAL_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const HOSTS: u32 = 250;
const HTTPS: u16 = 443;
const PROCESS_ID_STEP: u32 = 4;

pub struct App {
    name: String,
    path: String,
    publisher: String,
    service: bool,
    allowed: bool,
}

#[derive(Clone, Copy)]
pub struct Connection {
    app: u32,
    udp: bool,
    local_port: u16,
    remote: Ipv4Addr,
    remote_port: u16,
    established: bool,
    process_id: u32,
}

/// The content of the open view. Nothing is kept while no window is open.
#[derive(Default)]
pub enum Rows {
    #[default]
    None,
    Apps(Vec<App>),
    Connections(Vec<Connection>),
}

fn app(row: u32) -> App {
    let publisher = format!("Publisher {:02} Software GmbH", row % PUBLISHERS);
    App {
        name: format!("application-{row:03}.exe"),
        path: format!(
            r"C:\Program Files\{publisher}\Application {row:03}\bin\application-{row:03}.exe"
        ),
        publisher,
        service: row.is_multiple_of(3),
        allowed: !row.is_multiple_of(4),
    }
}

fn connection(row: u32, tick: u32) -> Connection {
    let shifted = row + tick;
    Connection {
        app: row % APP_ROWS,
        udp: row.is_multiple_of(5),
        local_port: u16::try_from(FIRST_LOCAL_PORT + shifted % LOCAL_PORTS).unwrap_or(0),
        remote: Ipv4Addr::from(REMOTE_NETWORK + 1 + shifted % HOSTS),
        remote_port: HTTPS,
        established: !shifted.is_multiple_of(7),
        process_id: (row + 1) * PROCESS_ID_STEP,
    }
}

fn choose(condition: bool, yes: &str, no: &str) -> String {
    String::from(if condition { yes } else { no })
}

impl App {
    fn text(&self, column: usize) -> String {
        match column {
            0 => self.name.clone(),
            1 => choose(self.allowed, "Allow", "Block"),
            2 => choose(self.service, "Service", "Application"),
            3 => self.publisher.clone(),
            _ => self.path.clone(),
        }
    }
}

impl Connection {
    fn text(&self, column: usize) -> String {
        match column {
            0 => format!("application-{:03}.exe", self.app),
            1 => choose(self.udp, "UDP", "TCP"),
            2 => format!("{LOCAL_ADDRESS}:{}", self.local_port),
            3 => format!("{}:{}", self.remote, self.remote_port),
            4 => choose(self.established, "Established", "Closing"),
            _ => self.process_id.to_string(),
        }
    }
}

impl Rows {
    pub fn apps() -> Rows {
        Rows::Apps((0..APP_ROWS).map(app).collect())
    }

    /// The connections at refresh number `tick`; each refresh changes ports, addresses, and states.
    pub fn connections(tick: u32) -> Rows {
        Rows::Connections(
            (0..CONNECTION_ROWS)
                .map(|row| connection(row, tick))
                .collect(),
        )
    }

    pub fn len(&self) -> usize {
        match self {
            Rows::None => 0,
            Rows::Apps(apps) => apps.len(),
            Rows::Connections(connections) => connections.len(),
        }
    }

    pub fn text(&self, row: usize, column: usize) -> String {
        let text = match self {
            Rows::None => None,
            Rows::Apps(apps) => apps.get(row).map(|app| app.text(column)),
            Rows::Connections(connections) => connections.get(row).map(|c| c.text(column)),
        };
        text.unwrap_or_default()
    }
}
