// SPDX-FileCopyrightText: © 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the client writes to the log.

#![cfg(feature = "log")]

mod pool;

use pool::*;
use std::sync::Mutex;

struct Lines(Mutex<Vec<String>>);

static LINES: Lines = Lines(Mutex::new(Vec::new()));

impl log::Log for Lines {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        self.0.lock().unwrap().push(record.args().to_string());
    }

    fn flush(&self) {}
}

/// Pools echo the user in their answers, also in those that cannot be matched to a
/// request.
#[test]
fn the_user_is_never_logged() {
    log::set_logger(&LINES).unwrap();
    log::set_max_level(log::LevelFilter::Trace);

    let refused = |id: &str| {
        format!(r#"{{"id":{id},"result":null,"error":[24,"Unauthorized worker me.1",null]}}"#)
    };
    let (mut miner, pool) = authorizing(); // the login has id 3
    pool.sends(&refused("3"));
    // The same answer once more, an id that never was, and no usable id.
    for id in ["3", "77", "null", r#""x""#] {
        pool.sends(&refused(id));
    }
    // Cut short.
    pool.sends(refused("3").trim_end_matches('}'));
    pool.sends(r#"{"id":null,"method":"mining.set_difficulty","params":[512]}"#);
    while next(&mut miner) != Ok(Some(stratum_v1::Message::Difficulty(512.0))) {}

    let (mut miner, pool) = mining();
    now(miner.send_submit(share(1))).unwrap(); // id 4
    pool.sends(&refused("4"));
    pool.sends(&refused("4"));
    assert!(next(&mut miner).is_ok());
    assert!(next(&mut miner).is_err());

    let lines = LINES.0.lock().unwrap();
    for logged in ["mining.configure", "mining.subscribe", "[512]"] {
        assert!(lines.iter().any(|l| l.contains(logged)), "{logged}");
    }
    for secret in ["me.1", "secret"] {
        let told: Vec<_> = lines.iter().filter(|l| l.contains(secret)).collect();
        assert!(told.is_empty(), "{told:#?}");
    }
}
