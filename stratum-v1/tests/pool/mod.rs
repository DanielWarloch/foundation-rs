// SPDX-FileCopyrightText: © 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

//! A pool in memory that a test plays step by step: it sees what the client
//! sent, answers it, and can stall or close the connection.
//!
//! `common::MockPool` replays a fixed script instead.

#![allow(dead_code)] // each test binary uses its own part
// Strings that can be too long exist only without `alloc`.
#![cfg_attr(feature = "alloc", allow(clippy::unnecessary_fallible_conversions))]

use embedded_io_async::{ErrorKind, ErrorType, Read, ReadReady, Write};
use std::{
    cell::RefCell,
    collections::VecDeque,
    future::Future,
    pin::pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Wake},
};
use stratum_v1::{Client, Extensions, Message, Result, Share, VersionRolling};

#[derive(Default)]
struct State {
    to_client: VecDeque<u8>,
    /// What the client wrote but did not flush.
    unflushed: Vec<u8>,
    /// What reached the pool.
    from_client: Vec<u8>,
    closed: bool,
    /// Report the connection as ready although there is nothing to read, as TLS
    /// does when it received a record that carries no data.
    ready_for_nothing: bool,
    /// How many times the client has read.
    reads: usize,
    /// How many bytes the client can write before the connection stalls.
    write_room: Option<usize>,
}

/// The pool's end. A clone is another handle on the same connection.
#[derive(Clone, Default)]
pub struct Pool(Rc<RefCell<State>>);

impl Pool {
    pub fn sends(&self, line: &str) {
        self.sends_raw(line.as_bytes());
        self.sends_raw(b"\n");
    }

    pub fn sends_raw(&self, bytes: &[u8]) {
        self.0.borrow_mut().to_client.extend(bytes);
    }

    pub fn closes(&self) {
        self.0.borrow_mut().closed = true;
    }

    pub fn ready_for_nothing(&self) {
        self.0.borrow_mut().ready_for_nothing = true;
    }

    /// How many times the client has read since the last call.
    pub fn reads(&self) -> usize {
        std::mem::take(&mut self.0.borrow_mut().reads)
    }

    pub fn write_room(&self, bytes: Option<usize>) {
        self.0.borrow_mut().write_room = bytes;
    }

    /// The lines that reached the pool since the last call.
    pub fn received(&self) -> Vec<String> {
        let bytes = std::mem::take(&mut self.0.borrow_mut().from_client);
        let text = String::from_utf8(bytes).unwrap();
        text.lines().map(str::to_string).collect()
    }
}

impl ErrorType for Pool {
    type Error = ErrorKind;
}

impl Read for Pool {
    async fn read(&mut self, buf: &mut [u8]) -> core::result::Result<usize, ErrorKind> {
        self.0.borrow_mut().reads += 1;
        std::future::poll_fn(|_| {
            let mut s = self.0.borrow_mut();
            if s.to_client.is_empty() && !s.closed {
                return Poll::Pending;
            }
            let n = s.to_client.len().min(buf.len());
            for (slot, byte) in buf.iter_mut().zip(s.to_client.drain(..n)) {
                *slot = byte;
            }
            Poll::Ready(Ok(n))
        })
        .await
    }
}

impl ReadReady for Pool {
    fn read_ready(&mut self) -> core::result::Result<bool, ErrorKind> {
        let s = self.0.borrow();
        Ok(s.closed || s.ready_for_nothing || !s.to_client.is_empty())
    }
}

impl Write for Pool {
    async fn write(&mut self, buf: &[u8]) -> core::result::Result<usize, ErrorKind> {
        std::future::poll_fn(|_| {
            let mut s = self.0.borrow_mut();
            let n = buf.len().min(s.write_room.unwrap_or(usize::MAX));
            if n == 0 {
                return Poll::Pending;
            }
            s.unflushed.extend(&buf[..n]);
            if let Some(room) = s.write_room.as_mut() {
                *room -= n;
            }
            Poll::Ready(Ok(n))
        })
        .await
    }

    async fn flush(&mut self) -> core::result::Result<(), ErrorKind> {
        let mut s = self.0.borrow_mut();
        let bytes = std::mem::take(&mut s.unflushed);
        s.from_client.extend(bytes);
        Ok(())
    }
}

struct NoWake;
impl Wake for NoWake {
    fn wake(self: Arc<Self>) {}
}

/// Polls `future` once and drops it: `None` when it was cancelled half way.
pub fn poll_once<F: Future>(future: F) -> Option<F::Output> {
    let waker = Arc::new(NoWake).into();
    match pin!(future).poll(&mut Context::from_waker(&waker)) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// The output of a future that never has to wait.
pub fn now<F: Future>(future: F) -> F::Output {
    poll_once(future).expect("the future waits")
}

pub type Miner = Client<Pool, 2048, 512>;

/// Polls until there is a message, an error, or nothing left to read.
pub fn next<const RX: usize, const TX: usize>(
    miner: &mut Client<Pool, RX, TX>,
) -> Result<Option<Message>> {
    for _ in 0..8 {
        match now(miner.poll_message()) {
            Ok(None) => {}
            other => return other,
        }
    }
    Ok(None)
}

pub fn extensions() -> Extensions {
    Extensions {
        version_rolling: Some(VersionRolling {
            mask: Some(0x1fff_e000),
            min_bit_count: Some(16),
        }),
        minimum_difficulty: Some(256),
        subscribe_extranonce: None,
        info: None,
    }
}

pub fn no_extensions() -> Extensions {
    Extensions {
        version_rolling: None,
        minimum_difficulty: None,
        subscribe_extranonce: None,
        info: None,
    }
}

pub const CONFIGURED: &str =
    r#"{"id":1,"result":{"version-rolling":true,"version-rolling.mask":"1fffe000"},"error":null}"#;
pub const SUBSCRIBED: &str =
    r#"{"id":2,"result":[[["mining.notify","ae68"]],"08000002",4],"error":null}"#;
pub const AUTHORIZED: &str = r#"{"id":3,"result":true,"error":null}"#;

/// A client whose `mining.configure` (id 1) is sent.
pub fn configuring() -> (Miner, Pool) {
    let pool = Pool::default();
    let mut miner = Miner::new(pool.clone());
    now(miner.send_configure(extensions())).unwrap();
    (miner, pool)
}

/// A client whose `mining.subscribe` (id 2) is sent.
pub fn subscribing() -> (Miner, Pool) {
    let (mut miner, pool) = configuring();
    pool.sends(CONFIGURED);
    assert_eq!(next(&mut miner), Ok(Some(Message::Configured)));
    now(miner.send_connect(Some("test".try_into().unwrap()))).unwrap();
    (miner, pool)
}

/// A client whose `mining.authorize` (id 3) is sent.
pub fn authorizing() -> (Miner, Pool) {
    let (mut miner, pool) = subscribing();
    pool.sends(SUBSCRIBED);
    assert_eq!(next(&mut miner), Ok(Some(Message::Connected)));
    now(miner.send_authorize("me.1".try_into().unwrap(), "secret".try_into().unwrap())).unwrap();
    (miner, pool)
}

/// A client that is logged in. Its next request has id 4.
pub fn mining() -> (Miner, Pool) {
    let (mut miner, pool) = authorizing();
    pool.sends(AUTHORIZED);
    assert_eq!(next(&mut miner), Ok(Some(Message::Authorized)));
    pool.received();
    (miner, pool)
}

pub fn share(nonce: u32) -> Share {
    Share {
        job_id: "bf".try_into().unwrap(),
        extranonce2: [0, 0, 0, 1].into_iter().collect(),
        ntime: 0x504e_86ed,
        nonce,
        version_bits: Some(0x0000_2000),
    }
}

/// A `mining.notify` for block 100000 of the Bitcoin chain. Its coinbase is cut
/// so that extranonce1 is `02` and the block needs extranonce2 `0602`.
pub fn block_100000(job_id: &str, clean_jobs: bool) -> String {
    format!(
        concat!(
            r#"{{"id":null,"method":"mining.notify","params":["{}","#,
            r#""1901125004612a1701c3a621d930d31d36b607df1fccc2160002d01c00000000","#,
            r#""01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff08044c86041b","#,
            r#""ffffffff0100f2052a010000004341041b0e8c2567c12536aa13357b79a073dc4444acb83c4ec7a0e2f99dd7457516c5817242da796924ca4e99947d087fedf9ce467cb9f7c6287078f801df276fdf84ac00000000","#,
            r#"["c40297f730dd7b5a99567eb8d27b78758f607507c52292d02d4031895b52f2ff","49aef42d78e3e9999c9e6ec9e1dddd6cb880bf3b076a03be1318ca789089308e"],"#,
            r#""00000001","1b04864c","4d1b2237",{}]}}"#
        ),
        job_id, clean_jobs
    )
}
