// SPDX-FileCopyrightText: © 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Whole sessions with a pool: what it can send, and what the client makes of it.

// Strings that can be too long exist only without `alloc`.
#![cfg_attr(feature = "alloc", allow(clippy::unnecessary_fallible_conversions))]

mod pool;

use pool::*;
use stratum_v1::{Client, Error, Message};

const DIFFICULTY_512: &str = r#"{"id":null,"method":"mining.set_difficulty","params":[512]}"#;

/// A `mining.notify` that asks to drop the earlier jobs was received.
const CLEAN_WORK: Message = Message::Work { clean_jobs: true };

// ----- lines and reads -----

/// The error is told once and the next message is read.
#[test]
fn a_bad_message_does_not_block_the_next_ones() {
    for bad in [
        "not json",
        "{",
        "[]",
        r#"{"id":4,"result":true"#,
        r#"{"id":77,"result":true,"error":null}"#,
        r#"{"id":null,"method":"mining.notify","params":[]}"#,
        r#"{"id":null,"method":"mining.notify"}"#,
        r#"{"id":null,"method":"mining.set_version_mask","params":["xyz"]}"#,
        r#"{"id":null,"method":"mining.set_difficulty","params":[]}"#,
    ] {
        let (mut miner, pool) = mining();
        pool.sends(bad);
        pool.sends(DIFFICULTY_512);
        assert!(next(&mut miner).is_err(), "{bad}");
        assert_eq!(
            next(&mut miner),
            Ok(Some(Message::Difficulty(512.0))),
            "{bad}"
        );
    }
}

#[test]
fn a_line_that_just_fits_the_buffer_is_read() {
    let line = format!("{DIFFICULTY_512:<127}");
    let pool = Pool::default();
    let mut miner = Client::<_, 128, 512>::new(pool.clone());
    pool.sends(&line);
    assert_eq!(next(&mut miner), Ok(Some(Message::Difficulty(512.0))));
}

/// Whatever the connection does, one poll reads at most once and comes back, so
/// it can neither loop nor collect data without end.
#[test]
fn a_poll_reads_at_most_once() {
    // Nothing comes.
    let (mut miner, pool) = mining();
    pool.reads();
    for _ in 0..100 {
        assert_eq!(now(miner.poll_message()), Ok(None));
        assert_eq!(pool.reads(), 0);
    }

    // Data without an end of line, much more than the buffer takes. It is told
    // once, and the client finds the next message behind it.
    let garbage = 100;
    pool.sends_raw(&vec![b'x'; garbage * 2048]);
    let mut errors = 0;
    for _ in 0..garbage {
        match now(miner.poll_message()) {
            Ok(None) => {}
            Err(Error::LineTooLong) => errors += 1,
            other => panic!("{other:?}"),
        }
        assert!(pool.reads() <= 1);
    }
    assert_eq!(errors, 1);
    pool.sends("");
    pool.sends(DIFFICULTY_512);
    assert_eq!(next(&mut miner), Ok(Some(Message::Difficulty(512.0))));

    // Closed: an error each time, for a caller that asks again.
    pool.closes();
    pool.reads();
    for _ in 0..100 {
        assert_eq!(now(miner.poll_message()), Err(Error::Network));
        assert_eq!(pool.reads(), 1);
    }
}

/// The pool waits for `mining.subscribe`, so nothing more comes until the caller
/// has the answer to `mining.configure`.
#[test]
fn a_message_does_not_wait_for_the_next_one() {
    let (mut miner, pool) = configuring();
    pool.ready_for_nothing();
    pool.sends(CONFIGURED);
    assert_eq!(poll_once(miner.poll_message()), Some(Ok(None)));
    assert_eq!(
        poll_once(miner.poll_message()),
        Some(Ok(Some(Message::Configured)))
    );
}

// ----- jobs -----

/// The job of a real block gives the header, and so the hash, of that block.
#[test]
fn block_100000_is_rebuilt() {
    use bitcoin_hashes::sha256d;
    let (mut miner, pool) = subscribing();
    miner.enable_software_rolling(false, true, false);
    pool.sends(r#"{"id":2,"result":[[["mining.notify","1"]],"02",2],"error":null}"#);
    pool.sends(&block_100000("a", true));
    assert_eq!(next(&mut miner), Ok(Some(Message::Connected)));
    assert_eq!(next(&mut miner), Ok(Some(CLEAN_WORK)));

    let job = (0..=u16::MAX)
        .map(|_| now(miner.roll_job()).unwrap())
        .find(|job| job.extranonce2[..] == [0x06, 0x02])
        .unwrap();
    let mut header = Vec::new();
    header.extend(job.header.version.to_le_bytes());
    header.extend(job.header.prev_blockhash.iter().rev());
    header.extend(job.header.merkle_root);
    header.extend(job.header.ntime.to_le_bytes());
    header.extend(job.header.nbits.to_le_bytes());
    header.extend(0x1057_2b0f_u32.to_le_bytes());
    let mut hash = sha256d::Hash::hash(&header).to_byte_array();
    hash.reverse();
    assert_eq!(hash[..8], [0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xba, 0x27]);
}
