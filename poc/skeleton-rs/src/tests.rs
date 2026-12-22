// Licensed under the GNU General Public License v3.0. © 2026 Mark Jommer.
// SPDX-License-Identifier: GPL-3.0-only

use crate::history::{History, Record, HISTORY_LIMIT};
use crate::queue::BoundedQueue;
use crate::rows::{Rows, APP_ROWS, CONNECTION_ROWS};
use crate::ui::View;

fn app_id(path: &str) -> Vec<u8> {
    path.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

#[test]
fn full_queue_drops_and_counts() {
    let queue = BoundedQueue::new(2);
    for value in 0..5 {
        queue.push(value);
    }
    queue.close();
    assert_eq!(queue.dropped(), 3);
    assert_eq!(
        (queue.pop(), queue.pop(), queue.pop()),
        (Some(0), Some(1), None)
    );
}

#[test]
fn closed_queue_wakes_a_waiting_reader() {
    let queue = std::sync::Arc::new(BoundedQueue::<u32>::new(1));
    let reader_queue = std::sync::Arc::clone(&queue);
    let reader = std::thread::spawn(move || reader_queue.pop());
    queue.close();
    assert_eq!(reader.join().unwrap(), None);
}

#[test]
fn history_keeps_the_limit_and_stores_each_path_once() {
    let mut history = History::default();
    for index in 0..HISTORY_LIMIT + 5 {
        let path = if index % 2 == 0 {
            r"\device\a.exe"
        } else {
            r"\device\b.exe"
        };
        history.add(Record::default(), app_id(path));
    }
    assert_eq!(history.kept(), HISTORY_LIMIT);
    assert_eq!(history.total(), HISTORY_LIMIT as u64 + 5);
    assert_eq!(history.apps(), [r"\device\a.exe", r"\device\b.exe"]);
}

#[test]
fn rows_have_the_expected_text() {
    let apps = Rows::apps();
    assert_eq!(apps.len(), APP_ROWS as usize);
    assert_eq!(apps.text(7, 0), "application-007.exe");
    assert_eq!(apps.text(8, 1), "Block");
    let connections = Rows::connections(3);
    assert_eq!(connections.len(), CONNECTION_ROWS as usize);
    assert_eq!(connections.text(1, 2), "192.0.2.10:49156");
    assert_eq!(connections.text(1, 3), "198.51.100.5:443");
    assert_eq!(connections.text(CONNECTION_ROWS as usize, 0), "");
}

#[test]
fn view_names_are_checked() {
    assert_eq!(View::from_name("closed"), Some(View::Closed));
    assert_eq!(View::from_name("window"), None);
}
