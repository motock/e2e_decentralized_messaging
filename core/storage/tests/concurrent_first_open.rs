//! Opening the first encrypted stores of a process from several threads at once.
//!
//! SQLite reports itself initialised before SQLCipher has finished its own start-up, so a thread
//! that opened its first store while another thread was still inside that start-up used to fail
//! with "An error occurred with PRAGMA key or rekey". This file holds exactly one test on purpose:
//! it must be the first code in its process to touch the database library.
//!
//! The gap is a few instructions wide, so before the fix this test failed only about once in five
//! thousand runs under CPU load. It guards the behaviour; it is not a reliable detector.

use std::sync::{Arc, Barrier};

use storage::{Store, StoreKey};

const THREADS: usize = 8;
const STEP_US: u64 = 20;

#[test]
fn stores_opened_from_many_threads_at_process_start_all_open() {
    let dir = tempfile::tempdir().expect("temp dir");
    let start = Arc::new(Barrier::new(THREADS));

    let workers: Vec<_> = (0..THREADS)
        .map(|index| {
            let path = dir.path().join(format!("store-{index}.db"));
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                start.wait();
                // Stagger the opens so some threads arrive while another is still starting up.
                let begin = std::time::Instant::now();
                while begin.elapsed() < std::time::Duration::from_micros(index as u64 * STEP_US) {
                    std::hint::spin_loop();
                }
                Store::open(&path, &StoreKey::new([7u8; 32])).map(|_| ())
            })
        })
        .collect();
    let failures: Vec<String> = workers
        .into_iter()
        .filter_map(|worker| worker.join().expect("worker must not panic").err())
        .map(|error| error.to_string())
        .collect();

    assert_eq!(failures, Vec::<String>::new());
}
