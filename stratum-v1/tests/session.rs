// SPDX-FileCopyrightText: © 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Whole sessions with a pool: what it can send, and what the client makes of it.

// Strings that can be too long exist only without `alloc`.
#![cfg_attr(feature = "alloc", allow(clippy::unnecessary_fallible_conversions))]

mod pool;

use pool::*;
use stratum_v1::{
    limits::PENDING_REQUESTS_MAX, Client, Error, Extensions, Message, RejectReason, Share,
    VersionRolling,
};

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
fn empty_lines_are_skipped() {
    let (mut miner, pool) = mining();
    for empty in ["", "\r", " \t\r"] {
        pool.sends(empty);
        assert_eq!(next(&mut miner), Ok(None), "{empty:?}");
    }
    pool.sends(&format!("\r\n\n{DIFFICULTY_512}\r\n"));
    assert_eq!(next(&mut miner), Ok(Some(Message::Difficulty(512.0))));
    assert_eq!(next(&mut miner), Ok(None));
}

#[test]
fn a_line_that_just_fits_the_buffer_is_read() {
    let line = format!("{DIFFICULTY_512:<127}");
    let pool = Pool::default();
    let mut miner = Client::<_, 128, 512>::new(pool.clone());
    pool.sends(&line);
    assert_eq!(next(&mut miner), Ok(Some(Message::Difficulty(512.0))));
}

/// Whatever the pool sends, the client neither panics nor stops to read: after each
/// damaged line it still gets the good one behind it.
#[test]
fn damaged_messages() {
    let job = block_100000("a", true);
    let lines = [
        CONFIGURED,
        SUBSCRIBED,
        AUTHORIZED,
        &job,
        r#"{"id":4,"result":null,"error":[23,"Low A share",{"a":[1]}],"reject-reason":"x"}"#,
        r#"{"id":4,"result":null,"error":{"code":23,"message":"Low"}}"#,
        r#"{"id":null,"method":"mining.set_difficulty","params":[1.5e3]}"#,
        r#"{"id":null,"method":"mining.set_version_mask","params":["1fffe000"]}"#,
        r#"{"id":null,"method":"mining.set_extranonce","params":["08000002",4]}"#,
        r#"{"id":null,"method":"client.reconnect","params":["a.b",3333,1]}"#,
        r#"{"id":null,"method":"client.show_message","params":["a\nb"]}"#,
    ];
    let mut seed = 1_u64;
    let mut random = |below: usize| {
        // xorshift64
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % below as u64) as usize
    };
    for round in 0..20_000 {
        let (mut miner, pool) = match round % 4 {
            0 => configuring(),
            1 => subscribing(),
            2 => authorizing(),
            _ => mining(),
        };
        miner.enable_software_rolling(true, true, true);
        if round % 4 == 3 {
            now(miner.send_submit(share(1))).unwrap();
        }
        let mut line = lines[random(lines.len())].as_bytes().to_vec();
        for _ in 0..=random(3) {
            let at = random(line.len());
            match random(4) {
                0 => line[at] = br#"[]{}",:\0-e"#[random(11)],
                1 => line.truncate(at + 1),
                2 => {
                    line.remove(at);
                }
                _ => line.insert(at, random(256) as u8),
            }
            if line.is_empty() {
                line.push(b' ');
            }
        }
        line.retain(|c| *c != b'\n');
        pool.sends_raw(&line);
        pool.sends("");
        pool.sends(r#"{"id":null,"method":"mining.set_difficulty","params":[77]}"#);
        let mut polls = 0;
        while next(&mut miner) != Ok(Some(Message::Difficulty(77.0))) {
            let _ = now(miner.roll_job());
            polls += 1;
            assert!(polls < 5, "{}", String::from_utf8_lossy(&line));
        }
    }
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

// ----- ids -----

#[test]
fn a_pool_may_send_the_id_back_as_a_string() {
    let (mut miner, pool) = configuring();
    pool.sends(&CONFIGURED.replace(r#""id":1"#, r#""id":"1""#));
    assert_eq!(next(&mut miner), Ok(Some(Message::Configured)));
}

/// What makes a notification is its method, whatever its id.
#[test]
fn a_notification_may_have_an_id() {
    for id in ["null", "0", "4", r#""4""#, r#""abc""#] {
        let (mut miner, pool) = mining();
        now(miner.send_submit(share(1))).unwrap(); // id 4
        pool.sends(&DIFFICULTY_512.replace("null", id));
        pool.sends(r#"{"id":4,"result":true,"error":null}"#);
        assert_eq!(
            next(&mut miner),
            Ok(Some(Message::Difficulty(512.0))),
            "{id}"
        );
        assert_eq!(
            next(&mut miner),
            Ok(Some(Message::Share {
                accepted: 1,
                rejected: 0
            })),
            "{id}"
        );
    }
}

#[test]
fn unknown_methods_are_skipped() {
    let (mut miner, pool) = mining();
    pool.sends(r#"{"id":null,"method":"mining.something_new","params":{"a":1}}"#);
    pool.sends(r#"{"id":9,"method":"client.get_version","params":[]}"#);
    pool.sends(DIFFICULTY_512);
    assert_eq!(next(&mut miner), Ok(Some(Message::Difficulty(512.0))));
}

/// The pool could not read a request, so it cannot say which one.
#[test]
fn an_error_without_an_id_is_reported() {
    let (mut miner, pool) = mining();
    now(miner.send_submit(share(1))).unwrap();
    pool.sends(r#"{"id":null,"result":null,"error":[-32700,"Parse error",null]}"#);
    assert_eq!(
        next(&mut miner),
        Err(Error::Pool {
            code: -32700,
            message: "Parse error".try_into().unwrap(),
            detail: None
        })
    );
}

// ----- login -----

/// BIP 310: each extension is `true`, `false`, or a text that says what is wrong.
#[test]
fn configure_answers_in_all_shapes() {
    for answer in [
        r#"{}"#,
        r#"{"version-rolling":false}"#,
        r#"{"version-rolling":"not supported"}"#,
        r#"{"version-rolling":true,"version-rolling.mask":"1fffe000","minimum-difficulty":true}"#,
        r#"{"version-rolling":true,"version-rolling.mask":"ffffffff","minimum-difficulty":false}"#,
        r#"{"version-rolling":true,"version-rolling.mask":"00000000","minimum-difficulty":"no"}"#,
        r#"{"version-rolling":null,"something":{"new":[1]}}"#,
    ] {
        let (mut miner, pool) = configuring();
        pool.sends(&format!(r#"{{"id":1,"result":{answer},"error":null}}"#));
        assert_eq!(next(&mut miner), Ok(Some(Message::Configured)), "{answer}");
    }
}

#[test]
fn what_the_pool_granted() {
    let (mut miner, pool) = configuring();
    assert_eq!(miner.configuration(), None);
    pool.sends(
        r#"{"id":1,"result":{"version-rolling":true,"version-rolling.mask":"00ffe000","minimum-difficulty":"no"},"error":null}"#,
    );
    assert_eq!(next(&mut miner), Ok(Some(Message::Configured)));
    let granted = miner.configuration().unwrap();
    assert_eq!(
        granted.version_rolling.as_ref().and_then(|v| v.mask),
        Some(0x00ff_e000)
    );
    assert_eq!(granted.minimum_difficulty, None);

    let (mut miner, pool) = configuring();
    pool.sends(r#"{"id":1,"result":{"minimum-difficulty":true},"error":null}"#);
    assert_eq!(next(&mut miner), Ok(Some(Message::Configured)));
    // The one that was asked for.
    let granted = miner.configuration().unwrap();
    assert_eq!(granted.minimum_difficulty, Some(256));
    assert_eq!(granted.version_rolling, None);
}

/// The reason is passed on, and a pool that does not know `mining.configure` can
/// still be used without extensions.
#[test]
fn a_pool_without_mining_configure() {
    for (answer, code, message) in [
        (
            r#""result":null,"error":[-3,"Method not found",null]"#,
            -3,
            "Method not found",
        ),
        (r#""result":false,"error":null"#, -1, ""),
        (r#""result":null,"error":null"#, -1, ""),
    ] {
        let (mut miner, pool) = configuring();
        pool.sends(&format!(r#"{{"id":1,{answer}}}"#));
        assert_eq!(
            next(&mut miner),
            Err(Error::Pool {
                code,
                message: message.try_into().unwrap(),
                detail: None
            }),
            "{answer}"
        );
        now(miner.send_connect(None)).unwrap();
        pool.sends(SUBSCRIBED);
        assert_eq!(next(&mut miner), Ok(Some(Message::Connected)), "{answer}");
    }
}

#[test]
fn subscribe_answers_in_all_shapes() {
    for (answer, connected) in [
        (r#"[[["mining.notify","a"]],"08000002",4]"#, true),
        // p2pool: one flat pair, no extranonce1.
        (r#"[["mining.notify","ae6812eb4cd7735a"],"",8]"#, true),
        (r#"[[],"0800",0]"#, true),
        (r#"[null,"08",1]"#, true),
        (
            r#"[[["mining.set_difficulty","1"],["mining.notify","1"],["mining.set_version_mask","1"]],"08",8]"#,
            true,
        ),
        // Long subscription ids.
        (
            r#"[[["mining.notify","0123456789012345678901234567890123456789012345678901234567890123"]],"08",8]"#,
            true,
        ),
        (r#"[]"#, false),
        (r#"[[],"08"]"#, false),
        (r#"[[],"080",4]"#, false),
        (r#"[[],"zz",4]"#, false),
        (r#"[[],"08",-1]"#, false),
        (r#"[[],"08",18446744073709551615]"#, false),
        (r#"[[],"08",1000000]"#, false),
        ("null", false),
        ("true", false),
    ] {
        let (mut miner, pool) = subscribing();
        pool.sends(&format!(r#"{{"id":2,"result":{answer},"error":null}}"#));
        let got = next(&mut miner);
        if connected {
            assert_eq!(got, Ok(Some(Message::Connected)), "{answer}");
        } else {
            assert!(got.is_err(), "{answer}: {got:?}");
        }
    }
}

/// "No" is an answer: it must not look like one that never comes.
#[test]
fn a_refused_login_is_an_error() {
    for answer in [
        r#""result":false,"error":null"#,
        r#""result":null,"error":null"#,
        r#""result":false"#,
        r#""result":null,"error":[24,"Unauthorized worker",null]"#,
        r#""result":false,"error":"Unauthorized worker""#,
        r#""result":false,"error":{"code":24,"message":"Unauthorized worker"}"#,
    ] {
        let (mut miner, pool) = authorizing();
        pool.sends(&format!(r#"{{"id":3,{answer}}}"#));
        assert!(next(&mut miner).is_err(), "{answer}");
        assert_eq!(
            now(miner.send_submit(share(1))),
            Err(Error::Unauthorized),
            "{answer}"
        );
    }
}

#[test]
fn a_login_refused_without_a_reason_can_be_tried_again() {
    let (mut miner, pool) = authorizing();
    pool.sends(r#"{"id":3,"result":false,"error":null}"#);
    assert_eq!(next(&mut miner), Err(Error::AuthorizationRefused));
    now(miner.send_authorize("other".try_into().unwrap(), "x".try_into().unwrap())).unwrap();
    pool.sends(r#"{"id":4,"result":true,"error":null}"#);
    assert_eq!(next(&mut miner), Ok(Some(Message::Authorized)));
}

// ----- shares -----

#[test]
fn every_refused_share_counts_as_rejected() {
    for answer in [
        r#""result":false,"error":null"#,
        r#""result":false"#,
        r#""result":null,"error":null"#,
        r#""result":false,"error":null,"reject-reason":"Stale""#,
        r#""result":null,"error":[21,"Job not found",null]"#,
        r#""result":true,"error":[21,"Job not found",null]"#,
        r#""result":null,"error":[21,"Job not found"]"#,
        r#""result":null,"error":[21,"Job not found",{"trace":[]}]"#,
        r#""result":null,"error":[null,"Job not found",null]"#,
        r#""result":null,"error":{"code":21,"message":"Job not found","data":null}"#,
        r#""result":null,"error":{"code":21,"message":"Job not found"}"#,
        r#""result":null,"error":"Job not found""#,
        r#""result":null,"error":[23,"Low difficulty share of 0.0012345678 (the difficulty of this worker is 65536)",null]"#,
    ] {
        let (mut miner, pool) = mining();
        now(miner.send_submit(share(1))).unwrap();
        pool.sends(&format!(r#"{{"id":4,{answer}}}"#));
        assert_eq!(
            next(&mut miner),
            Ok(Some(Message::Share {
                accepted: 0,
                rejected: 1
            })),
            "{answer}"
        );
    }
}

#[test]
fn an_accepted_share_counts_as_accepted() {
    for answer in [
        r#""result":true,"error":null"#,
        r#""result":true"#,
        r#""result":true,"error":[]"#,
        r#""result":true,"error":null,"reject-reason":null"#,
    ] {
        let (mut miner, pool) = mining();
        now(miner.send_submit(share(1))).unwrap();
        pool.sends(&format!(r#"{{"id":4,{answer}}}"#));
        assert_eq!(
            next(&mut miner),
            Ok(Some(Message::Share {
                accepted: 1,
                rejected: 0
            })),
            "{answer}"
        );
    }
}

#[test]
fn why_a_share_was_rejected() {
    let (mut miner, pool) = mining();
    let mut id = 3;
    let mut rejection = |answer: &str| {
        now(miner.send_submit(share(1))).unwrap();
        id += 1;
        pool.sends(&format!(r#"{{"id":{id},{answer}}}"#));
        assert!(matches!(next(&mut miner), Ok(Some(Message::Share { .. }))));
        miner
            .last_rejection()
            .map(|r| (r.reason, r.code, r.message.as_str().to_string()))
    };
    let because = |reason, code, message: &str| Some((reason, code, message.to_string()));

    assert_eq!(rejection(r#""result":true,"error":null"#), None);
    assert_eq!(
        rejection(r#""result":null,"error":[23,"Low difficulty share",null]"#),
        because(RejectReason::LowDifficulty, 23, "Low difficulty share")
    );
    assert_eq!(
        rejection(r#""result":false,"error":null,"reject-reason":"Stale""#),
        because(RejectReason::Stale, -1, "Stale")
    );
    assert_eq!(
        rejection(r#""result":false,"error":{"code":22,"message":"Duplicate share"}"#),
        because(RejectReason::Duplicate, 22, "Duplicate share")
    );
    assert_eq!(
        rejection(r#""result":null,"error":"job not found""#),
        because(RejectReason::JobNotFound, -1, "job not found")
    );
    assert_eq!(
        rejection(r#""result":false,"error":null"#),
        because(RejectReason::Other, -1, "")
    );
    // It is about the last share only.
    assert_eq!(rejection(r#""result":true,"error":null"#), None);
}

/// Answers may come in another order than the shares.
#[test]
fn answers_out_of_order() {
    let (mut miner, pool) = mining();
    now(miner.send_submit(share(1))).unwrap();
    now(miner.send_submit(share(2))).unwrap();
    pool.sends(r#"{"id":5,"result":false,"error":null}"#);
    pool.sends(r#"{"id":4,"result":true,"error":null}"#);
    pool.sends(r#"{"id":4,"result":true,"error":null}"#);
    let result = |accepted, rejected| Ok(Some(Message::Share { accepted, rejected }));
    assert_eq!(next(&mut miner), result(0, 1));
    assert_eq!(next(&mut miner), result(1, 1));
    assert_eq!(next(&mut miner), Err(Error::IdNotFound(4)));
}

/// Some pools never answer a share. That must neither keep the next ones from being
/// sent, nor take more and more memory.
#[test]
fn shares_that_are_never_answered() {
    let (mut miner, pool) = mining();
    let sent = PENDING_REQUESTS_MAX as u32 + 5;
    for nonce in 0..sent {
        assert_eq!(now(miner.send_submit(share(nonce))), Ok(()), "{nonce}");
    }
    assert_eq!(pool.received().len(), sent as usize);
    // Ids 4 to 8 made room for the others.
    for id in [4, 8] {
        pool.sends(&format!(r#"{{"id":{id},"result":true,"error":null}}"#));
        assert_eq!(next(&mut miner), Err(Error::IdNotFound(id)));
    }
    for (accepted, id) in [(1, 9), (2, 3 + sent)] {
        pool.sends(&format!(r#"{{"id":{id},"result":true,"error":null}}"#));
        assert_eq!(
            next(&mut miner),
            Ok(Some(Message::Share {
                accepted,
                rejected: 0
            }))
        );
    }
}

// ----- difficulty -----

#[test]
fn difficulties() {
    for (sent, difficulty) in [
        ("0.000001", 1e-6),
        ("1e-9", 1e-9),
        ("2.5", 2.5),
        ("1000000000000000", 1e15),
        ("1.5E+20", 1.5e20),
        // The first one counts.
        ("512,1", 512.0),
    ] {
        let (mut miner, pool) = mining();
        pool.sends(&DIFFICULTY_512.replace("512", sent));
        assert_eq!(
            next(&mut miner),
            Ok(Some(Message::Difficulty(difficulty))),
            "{sent}"
        );
    }
}

/// None of these can be turned into a target.
#[test]
fn a_difficulty_that_is_none_is_an_error() {
    for sent in ["null", "1e999", "0", "-1", "1e-999", "\"\"", "true", "[1]"] {
        let (mut miner, pool) = mining();
        pool.sends(&DIFFICULTY_512.replace("512", sent));
        let got = next(&mut miner);
        assert!(got.is_err(), "{sent}: {got:?}");
    }
}

// ----- what the pool has to say -----

#[test]
fn messages_for_the_user() {
    let (mut miner, pool) = mining();
    pool.sends(
        r#"{"id":null,"method":"client.show_message","params":["Maintenance\u0007 at 14:00"]}"#,
    );
    assert_eq!(
        next(&mut miner),
        Ok(Some(Message::ShowMessage(
            "Maintenance at 14:00".try_into().unwrap()
        )))
    );
    for nothing in ["[]", "null", r#"[""]"#, "[null]"] {
        pool.sends(&format!(
            r#"{{"id":null,"method":"client.show_message","params":{nothing}}}"#
        ));
        assert_eq!(next(&mut miner), Ok(None), "{nothing}");
    }

    pool.sends(&format!(
        r#"{{"id":null,"method":"client.show_message","params":["{}"]}}"#,
        "x".repeat(1000)
    ));
    let Ok(Some(Message::ShowMessage(text))) = next(&mut miner) else {
        panic!("no message");
    };
    let len = if cfg!(feature = "alloc") { 1000 } else { 128 };
    assert_eq!(text.len(), len);
}

#[test]
fn requests_to_connect_again() {
    let (mut miner, pool) = mining();
    let mut reconnect = |params: &str| {
        pool.sends(&format!(
            r#"{{"id":null,"method":"client.reconnect"{params}}}"#
        ));
        next(&mut miner)
    };
    let expected = |host: Option<&str>, port, wait| {
        Ok(Some(Message::Reconnect {
            host: host.map(|h| h.try_into().unwrap()),
            port,
            wait,
        }))
    };
    for same in [
        "",
        r#","params":null"#,
        r#","params":[]"#,
        r#","params":["",null]"#,
    ] {
        assert_eq!(reconnect(same), expected(None, None, 0), "{same}");
    }
    for params in [
        r#"["eu.example.com",3333,10]"#,
        r#"["eu.example.com","3333","10"]"#,
        r#"["eu.example.com","3333",10,null]"#,
    ] {
        assert_eq!(
            reconnect(&format!(r#","params":{params}"#)),
            expected(Some("eu.example.com"), Some(3333), 10),
            "{params}"
        );
    }
    // A port that is none.
    for port in ["99999", "-1", r#""x""#] {
        let params = format!(r#","params":["eu.example.com",{port}]"#);
        assert!(reconnect(&params).is_err(), "{port}");
    }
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

    let mut job = (0..=u16::MAX)
        .map(|_| now(miner.roll_job()).unwrap())
        .find(|job| job.extranonce2[..] == [0x06, 0x02])
        .unwrap();
    job.header.nonce = 0x1057_2b0f;
    let mut hash = sha256d::Hash::hash(&job.header.to_bytes()).to_byte_array();
    hash.reverse();
    assert_eq!(hash[..8], [0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xba, 0x27]);
}

/// A job that the pool sends again goes on where it was. From the start, the miner
/// would find its shares once more, and the pool refuses duplicates.
#[test]
fn the_same_job_again_does_not_start_over() {
    let (mut miner, pool) = mining();
    miner.enable_software_rolling(true, true, true);
    let mut seen = std::collections::BTreeSet::new();
    let mut roll = |miner: &mut Miner| {
        let job = now(miner.roll_job()).unwrap();
        (
            seen.insert(job.header.to_bytes()),
            job.extranonce2[..].to_vec(),
        )
    };
    for clean_jobs in [true, true, false, true] {
        pool.sends(&block_100000("a", clean_jobs));
        assert_eq!(next(&mut miner), Ok(Some(Message::Work { clean_jobs })));
        assert_eq!(miner.work().unwrap().clean_jobs, clean_jobs);
        for _ in 0..3 {
            assert!(roll(&mut miner).0);
        }
    }
    // Another job does, and so does the same one with another extranonce1.
    pool.sends(&block_100000("b", false));
    assert_eq!(
        next(&mut miner),
        Ok(Some(Message::Work { clean_jobs: false }))
    );
    assert_eq!(roll(&mut miner).1, [0, 0, 0, 1]);
    pool.sends(r#"{"id":null,"method":"mining.set_extranonce","params":["02",2]}"#);
    pool.sends(&block_100000("b", false));
    assert_eq!(
        next(&mut miner),
        Ok(Some(Message::Work { clean_jobs: false }))
    );
    assert_eq!(roll(&mut miner).1, [0, 1]);
}

/// PHP pools write `/` as `\/`. The pool must get back the id it meant.
#[test]
fn an_escaped_job_id_goes_back_as_it_was_meant() {
    let (mut miner, pool) = mining();
    pool.sends(&block_100000(r"a\/b\u002b", true));
    assert_eq!(next(&mut miner), Ok(Some(CLEAN_WORK)));
    let job = now(miner.roll_job()).unwrap();
    assert_eq!(job.job_id.as_str(), "a/b+");
}

/// Work cut short or too long would be hashed in vain.
#[test]
fn a_job_with_a_wrong_length_is_an_error() {
    let good = block_100000("a", true);
    for (from, to) in [
        // Previous hash
        ("1901125004612a17", ""),
        ("1901125004612a17", "ff1901125004612a17"),
        // Merkle branch
        ("c40297f730dd7b5a", "ffc40297f730dd7b5a"),
        ("c40297f730dd7b5a", ""),
        (r#"["c4"#, r#"["é"#),
        // Version, nbits, ntime
        (r#""00000001""#, r#""0000000100""#),
        (r#""00000001""#, r#""000001""#),
        (r#""1b04864c""#, r#""1b04864cff""#),
        (r#""1b04864c""#, r#""1b0486""#),
        (r#""4d1b2237""#, r#""4d1b223700""#),
        (r#""4d1b2237""#, r#""""#),
        // Coinbase
        ("ffffffff08044c86041b", "ffffffff08044c86041"),
    ] {
        let (mut miner, pool) = mining();
        let bad = good.replacen(from, to, 1);
        assert_ne!(bad, good);
        pool.sends(&bad);
        let got = next(&mut miner);
        assert!(got.is_err(), "{from} -> {to}: {got:?}");
        assert_eq!(now(miner.roll_job()), Err(Error::NoWork));
    }
}

/// `1fffe0` is not `1fffe000`.
#[test]
fn a_version_mask_with_a_wrong_length_is_an_error() {
    let (mut miner, pool) = mining();
    pool.sends(r#"{"id":null,"method":"mining.set_version_mask","params":["1fffe0"]}"#);
    assert!(next(&mut miner).is_err());

    let (mut miner, pool) = configuring();
    pool.sends(&CONFIGURED.replace("1fffe000", "1fffe0"));
    assert!(next(&mut miner).is_err());
    assert_eq!(miner.configuration(), None);
}

/// The bits granted in the `mining.configure` answer are the ones that are rolled.
#[test]
fn software_version_rolling_uses_the_granted_bits() {
    let (mut miner, pool) = mining(); // 1fffe000
    miner.enable_software_rolling(true, false, false);
    pool.sends(&block_100000("a", true));
    assert_eq!(next(&mut miner), Ok(Some(CLEAN_WORK)));
    let versions: Vec<i32> = (0..3)
        .map(|_| now(miner.roll_job()).unwrap().header.version)
        .collect();
    assert_eq!(versions, [0x2001, 0x4001, 0x6001]);
}

/// A client that asked for the version bits in `asked`, got those in `granted`, and
/// has work with version 20000000.
fn rolling_versions(asked: Option<u32>, granted: &str) -> Miner {
    let pool = Pool::default();
    let mut miner = Miner::new(pool.clone());
    now(miner.send_configure(Extensions {
        version_rolling: Some(VersionRolling {
            mask: asked,
            min_bit_count: None,
        }),
        ..no_extensions()
    }))
    .unwrap();
    miner.enable_software_rolling(true, false, false);
    pool.sends(&CONFIGURED.replace("1fffe000", granted));
    pool.sends(&block_100000("a", true).replace(r#""00000001""#, r#""20000000""#));
    assert_eq!(next(&mut miner), Ok(Some(Message::Configured)));
    assert_eq!(next(&mut miner), Ok(Some(CLEAN_WORK)));
    miner
}

/// Every version is a new one, also when the bits are not in one row.
#[test]
fn software_version_rolling_with_odd_masks() {
    for (mask, count) in [
        ("00000000", 1),
        ("0000a000", 4),
        ("80000000", 2),
        ("ffffffff", 100_000),
    ] {
        let mut miner = rolling_versions(Some(0xffff_ffff), mask);
        let versions: std::collections::BTreeSet<i32> = (0..count)
            .map(|_| now(miner.roll_job()).unwrap().header.version)
            .collect();
        assert_eq!(versions.len(), count, "{mask}");
    }
}

/// A pool can allow more bits than it was asked for. Rolling them made versions such
/// as 1, and the network refuses a block with that.
#[test]
fn software_version_rolling_leaves_the_other_bits_alone() {
    for (asked, granted, versions) in [
        (Some(0x1fff_e000), "ffffffff", [0x2000_2000, 0x2000_4000]),
        (None, "ffffffff", [0x2000_2000, 0x2000_4000]),
        (Some(0x1fff_e000), "00c00000", [0x2040_0000, 0x2080_0000]),
        (Some(0x0000_00ff), "ffffffff", [0x2000_0001, 0x2000_0002]),
        // None of the bits that were asked for.
        (Some(0x1fff_e000), "e0001fff", [0x2000_0000, 0x2000_0000]),
    ] {
        let mut miner = rolling_versions(asked, granted);
        let rolled = [(); 2].map(|()| now(miner.roll_job()).unwrap().header.version);
        assert_eq!(rolled, versions, "{asked:x?} {granted}");
    }
    // The same for a mask that comes later.
    let (mut miner, pool) = mining(); // asked for 1fffe000
    miner.enable_software_rolling(true, false, false);
    pool.sends(r#"{"id":null,"method":"mining.set_version_mask","params":["ffffffff"]}"#);
    pool.sends(&block_100000("a", true));
    assert_eq!(
        next(&mut miner),
        Ok(Some(Message::VersionMask(0xffff_ffff)))
    );
    assert_eq!(next(&mut miner), Ok(Some(CLEAN_WORK)));
    assert_eq!(now(miner.roll_job()).unwrap().header.version, 0x2001);
}

/// Without the new extranonce1 the pool would refuse every share from here on.
#[test]
fn a_new_extranonce_counts_from_the_next_job() {
    let (mut miner, pool) = mining();
    pool.sends(&block_100000("a", true));
    assert_eq!(next(&mut miner), Ok(Some(CLEAN_WORK)));
    let before = now(miner.roll_job()).unwrap();

    pool.sends(r#"{"id":null,"method":"mining.set_extranonce","params":["02",2]}"#);
    assert_eq!(next(&mut miner), Ok(None));
    assert_eq!(now(miner.roll_job()).unwrap(), before);
    assert_eq!(miner.extranonce1(), [8, 0, 0, 2]);

    pool.sends(&block_100000("b", true));
    assert_eq!(next(&mut miner), Ok(Some(CLEAN_WORK)));
    let after = now(miner.roll_job()).unwrap();
    assert_eq!(after.extranonce2[..], [0, 0]);
    assert_ne!(after.header.merkle_root, before.header.merkle_root);
    assert_eq!(
        (miner.extranonce1(), miner.extranonce2_size()),
        (&[2][..], 2)
    );
}

// ----- sending -----

/// A connection with a buffer of its own holds a request back until it is flushed.
#[test]
fn a_request_reaches_the_pool() {
    let (_miner, pool) = configuring();
    assert_eq!(
        pool.received(),
        [
            r#"{"id":1,"method":"mining.configure","params":[["version-rolling","minimum-difficulty"],{"version-rolling.mask":"1fffe000","version-rolling.min-bit-count":16,"minimum-difficulty.value":256}]}"#
        ]
    );
}

/// A cancelled send leaves half a line on the wire. The next one has to finish it,
/// or the pool can read neither.
#[test]
fn a_cancelled_send_does_not_garble_the_next_one() {
    let line = |id, nonce: &str| {
        format!(
            r#"{{"id":{id},"method":"mining.submit","params":["me.1","bf","00000001","504e86ed","{nonce}","00002000"]}}"#
        )
    };
    for room in [0, 1, 20, 100] {
        let (mut miner, pool) = mining();
        pool.write_room(Some(room));
        assert_eq!(poll_once(miner.send_submit(share(1))), None);
        pool.write_room(None);
        now(miner.send_submit(share(2))).unwrap();
        assert_eq!(
            pool.received(),
            [line(4, "00000001"), line(5, "00000002")],
            "{room}"
        );
        pool.sends(r#"{"id":4,"result":true,"error":null}"#);
        assert!(matches!(next(&mut miner), Ok(Some(Message::Share { .. }))));
    }
}

/// The request is 62 bytes and needs one more for the end of the line.
#[test]
fn a_request_that_does_not_fit_the_buffer_is_an_error() {
    let connect = |identifier: &str| {
        let pool = Pool::default();
        let mut miner = Client::<_, 128, 62>::new(pool.clone());
        now(miner.send_configure(no_extensions())).unwrap();
        pool.sends(r#"{"id":1,"result":{},"error":null}"#);
        assert_eq!(next(&mut miner), Ok(Some(Message::Configured)));
        pool.received();
        let result = now(miner.send_connect(Some(identifier.try_into().unwrap())));
        (result, pool.received().len())
    };
    assert_eq!(connect("test-1234567"), (Err(Error::JsonBufferFull), 0));
    assert_eq!(connect("test-123456"), (Ok(()), 1));
}

/// Nobody answers a request that was never sent. It used to take a slot for the rest
/// of the session, and after 16 of them nothing could be sent any more.
#[test]
fn a_request_that_does_not_fit_leaves_nothing_behind() {
    let pool = Pool::default();
    let mut miner = Client::<_, 1024, 128>::new(pool.clone());
    now(miner.send_configure(no_extensions())).unwrap();
    pool.sends(r#"{"id":1,"result":{},"error":null}"#);
    assert_eq!(next(&mut miner), Ok(Some(Message::Configured)));
    now(miner.send_connect(None)).unwrap();
    pool.sends(SUBSCRIBED);
    assert_eq!(next(&mut miner), Ok(Some(Message::Connected)));
    now(miner.send_authorize("me.1".try_into().unwrap(), "x".try_into().unwrap())).unwrap();
    let long = "x".repeat(60);
    let long = || long.as_str().try_into().unwrap();
    assert_eq!(
        now(miner.send_authorize(long(), long())),
        Err(Error::JsonBufferFull)
    );
    pool.sends(AUTHORIZED);
    assert_eq!(next(&mut miner), Ok(Some(Message::Authorized)));

    for _ in 0..20 {
        let share = Share {
            job_id: long(),
            ..share(1)
        };
        assert_eq!(now(miner.send_submit(share)), Err(Error::JsonBufferFull));
    }
    pool.received();
    now(miner.send_submit(share(1))).unwrap();
    // The user is the one that is logged in, not the one of the failed request.
    assert_eq!(
        pool.received(),
        [
            r#"{"id":4,"method":"mining.submit","params":["me.1","bf","00000001","504e86ed","00000001","00002000"]}"#
        ]
    );
}
