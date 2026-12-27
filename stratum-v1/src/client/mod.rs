// SPDX-FileCopyrightText: © 2024 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

mod job;
mod json;
mod notification;
mod redact;
mod reject;
mod request;
mod response;

use crate::limits::{check_nesting, PENDING_REQUESTS_MAX};
use crate::{Error, Result};
use job::JobCreator;
pub use job::{Header, Job};
use notification::Notification;
pub use notification::Work;
use redact::Sensitivity;
pub use reject::{RejectReason, Rejection};
use request::ReqKind;
pub use request::{Extensions, Info, Share, VersionRolling};

#[cfg(feature = "alloc")]
use alloc::{collections::BTreeMap, string::String};
use embedded_io_async::{Read, ReadReady, Write};
#[cfg(not(feature = "alloc"))]
use heapless::{index_map::FnvIndexMap, String};

#[cfg(all(
    feature = "suggest-difficulty-notification",
    feature = "suggest-difficulty-request"
))]
compile_error!("You have to choose if mining.suggest_difficulty is sent as a notification or as a request. Can't be both!");

#[derive(Debug)]
// #[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Client<C: Read + ReadReady + Write, const RX_BUF_SIZE: usize, const TX_BUF_SIZE: usize> {
    network_conn: C,
    rx_buf: [u8; RX_BUF_SIZE],
    rx_free_pos: usize,
    tx_buf: [u8; TX_BUF_SIZE],
    /// End of the request in `tx_buf` that is not fully sent yet, 0 if there is
    /// none.
    tx_len: usize,
    /// How much of that request the transport has taken.
    tx_pos: usize,
    #[cfg(feature = "alloc")]
    reqs: BTreeMap<u64, ReqKind>,
    #[cfg(not(feature = "alloc"))]
    reqs: FnvIndexMap<u64, ReqKind, PENDING_REQUESTS_MAX>,
    job_creator: JobCreator,
    /// The `minimum_difficulty` of the last [`Client::send_configure`].
    minimum_difficulty: Option<u32>,
    configuration: Option<Extensions>,
    shares_accepted: u64,
    shares_rejected: u64,
    last_rejection: Option<Rejection>,
    req_id: u64,
    connected: bool,
    authorized: bool,
    /// Set after an over-long frame was dropped: bytes are discarded up to the
    /// next terminator so parsing resumes on a frame boundary.
    rx_resync: bool,
    #[cfg(feature = "alloc")]
    user: String,
    #[cfg(not(feature = "alloc"))]
    user: String<64>,
    /// The `mining.suggest_difficulty` request still waiting for its answer.
    ///
    /// Kept apart from `reqs` and replaced by the next suggestion, because many
    /// pools never answer it: an entry in `reqs` would hold its slot for the
    /// rest of the session.
    #[cfg(feature = "suggest-difficulty-request")]
    suggestion: Option<PendingSuggestion>,
}

#[cfg(feature = "suggest-difficulty-request")]
#[derive(Debug, Clone, Copy)]
struct PendingSuggestion {
    id: u64,
    difficulty: u32,
}

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Message {
    /// The pool answered `mining.configure`. [`Client::configuration`] tells what
    /// it granted, which can be less than what was asked for.
    Configured,
    Connected,
    Authorized,
    /// The pool answered a share. These are the totals of the session;
    /// [`Client::last_rejection`] tells why this share was rejected, if it was.
    Share {
        accepted: u64,
        rejected: u64,
    },
    /// The version bits that the pool allows to change from now on. They can be more
    /// than those that were asked for.
    VersionMask(u32),
    /// The pool set the share difficulty with `mining.set_difficulty`.
    ///
    /// This is the only message that changes the difficulty.
    Difficulty(f64),
    /// The pool answered `Client::send_suggest_difficulty`, sent as a request
    /// (feature `suggest-difficulty-request`). Never reported without it.
    ///
    /// The answer does not change the difficulty, whatever it says: pools that
    /// take the suggestion set it with `mining.set_difficulty`, reported as
    /// [`Message::Difficulty`], and some never answer at all.
    ///
    /// `result` is `Ok(true)` when the pool accepted the suggestion, `Ok(false)`
    /// when it declined without a reason, [`Error::Pool`] when it declined
    /// with one, and any other error when the answer could not be parsed.
    DifficultySuggestion {
        /// The difficulty that was suggested.
        difficulty: u32,
        result: Result<bool>,
    },
    /// A `mining.notify` was received; [`Client::work`] now returns it.
    ///
    /// With `clean_jobs` set, the pool asks for every job built from earlier
    /// work to be dropped.
    Work {
        clean_jobs: bool,
    },
    /// The pool has a text for the user (`client.show_message`).
    ///
    /// Control characters are left out. In the `heapless` build a longer text is
    /// cut.
    ShowMessage(tstring!(128)),
    /// The pool is about to close this connection and asks to come back
    /// (`client.reconnect`). The client does nothing about it.
    ///
    /// Nothing proves that this comes from the pool, unless the connection is
    /// encrypted. Whoever can send it can take over the hashrate of a miner that
    /// goes to any `host` it is told.
    Reconnect {
        /// `None`: the same as now.
        host: Option<tstring!(64)>,
        /// `None`: the same as now.
        port: Option<u16>,
        /// Seconds to wait before connecting again.
        wait: u32,
    },
}

impl<C: Read + ReadReady + Write, const RX_BUF_SIZE: usize, const TX_BUF_SIZE: usize>
    Client<C, RX_BUF_SIZE, TX_BUF_SIZE>
{
    pub fn new(network_conn: C) -> Client<C, RX_BUF_SIZE, TX_BUF_SIZE> {
        Client {
            network_conn,
            rx_buf: [0; RX_BUF_SIZE],
            rx_free_pos: 0,
            tx_buf: [0; TX_BUF_SIZE],
            tx_len: 0,
            tx_pos: 0,
            #[cfg(feature = "alloc")]
            reqs: BTreeMap::new(),
            #[cfg(not(feature = "alloc"))]
            reqs: FnvIndexMap::new(),
            job_creator: JobCreator::default(),
            minimum_difficulty: None,
            configuration: None,
            shares_accepted: 0,
            shares_rejected: 0,
            last_rejection: None,
            req_id: 0,
            connected: false,
            authorized: false,
            rx_resync: false,
            user: String::new(),
            #[cfg(feature = "suggest-difficulty-request")]
            suggestion: None,
        }
    }
}

impl<C: Read + ReadReady + Write, const RX_BUF_SIZE: usize, const TX_BUF_SIZE: usize>
    Client<C, RX_BUF_SIZE, TX_BUF_SIZE>
{
    /// Choose what [`Client::roll_job`] changes from one job to the next.
    ///
    /// `version`: the bits that the pool allows out of those asked for in
    /// [`VersionRolling::mask`], or out of the 16 bits of BIP 320 if none were named.
    pub fn enable_software_rolling(&mut self, version: bool, extranonce2: bool, ntime: bool) {
        self.job_creator.version_rolling = version;
        self.job_creator.extranonce2_rolling = extranonce2;
        self.job_creator.ntime_rolling = ntime;
        debug!(
            "Software Rolling Enabled : version: {}, extranonce2: {}, ntime: {}",
            version, extranonce2, ntime
        );
    }

    pub async fn roll_job(&mut self) -> Result<Job> {
        self.job_creator.roll()
    }

    /// What the pool granted of the extensions sent with [`Client::send_configure`].
    ///
    /// `None` until [`Message::Configured`] has been reported. An extension that
    /// the pool refused is `None` in there. `minimum_difficulty` is the one that was
    /// asked for when the pool granted it without repeating the value.
    pub fn configuration(&self) -> Option<&Extensions> {
        self.configuration.as_ref()
    }

    /// The work from the latest `mining.notify`, or `None` before the first one.
    ///
    /// This is what [`Client::roll_job`] builds jobs from. It gives access to
    /// the parts a [`Job`] does not carry, such as the coinbase halves.
    pub fn work(&self) -> Option<&Work> {
        self.job_creator.work()
    }

    /// The extranonce1 assigned by the pool in the `mining.subscribe` response.
    ///
    /// Empty until [`Message::Connected`] has been reported. When the pool sends
    /// `mining.set_extranonce`, this one and the size of extranonce2 change with
    /// the next [`Message::Work`].
    pub fn extranonce1(&self) -> &[u8] {
        self.job_creator.extranonce1()
    }

    /// The extranonce2 size, in bytes, from the `mining.subscribe` response.
    ///
    /// Zero until [`Message::Connected`] has been reported.
    pub fn extranonce2_size(&self) -> usize {
        self.job_creator.extranonce2_size()
    }

    /// Why the pool rejected the share that the last [`Message::Share`] is about.
    ///
    /// `None` if it accepted that share.
    pub fn last_rejection(&self) -> Option<&Rejection> {
        self.last_rejection.as_ref()
    }

    /// # Poll for a Message from the Pool
    ///
    /// Returns the next message out of the receive buffer. Only when there is
    /// none, the buffer is topped up from the network, for the next call.
    ///
    /// ## Failure behaviour
    ///
    /// Malformed peer input is reported as an [`Error`], never as a panic, in
    /// both the `heapless` and the `alloc` builds. The frame that caused the
    /// error is consumed before the error is returned, so the next call
    /// resumes on the following frame rather than failing on the same bytes
    /// forever.
    ///
    /// A frame longer than `RX_BUF_SIZE` can never be terminated, so it is
    /// dropped with [`Error::LineTooLong`] and the client resynchronizes on the
    /// next terminator instead of stalling on a zero-length read.
    ///
    /// Client state is only updated once a frame has been fully validated, so
    /// a rejected frame leaves the session as it was.
    ///
    /// An error of the pool that names no request is returned as [`Error::Pool`].
    /// It can be about any request still waiting for its answer.
    ///
    /// A connection closed by the pool, seen as a ready transport that reads
    /// zero bytes, is reported as [`Error::Network`] once every frame already
    /// received has been returned.
    pub async fn poll_message(&mut self) -> Result<Option<Message>> {
        if self.rx_resync {
            match self.rx_buf[..self.rx_free_pos]
                .iter()
                .position(|&c| c == b'\n')
            {
                Some(pos) => {
                    self.rx_buf.copy_within(pos + 1..self.rx_free_pos, 0);
                    self.rx_free_pos -= pos + 1;
                    self.rx_resync = false;
                }
                // Still inside the over-long frame.
                None => self.rx_free_pos = 0,
            }
        }

        let mut msg = None;
        let mut start = 0;
        // Errors are recorded rather than returned on the spot: the loop has
        // already consumed the offending frame, and the buffer still needs to
        // be compacted before we hand the error to the caller.
        let mut result = Ok(());

        macro_rules! fail {
            ($e:expr) => {{
                result = Err($e);
                break;
            }};
        }
        macro_rules! consume {
            ($e:expr) => {
                match $e {
                    Ok(v) => v,
                    Err(e) => fail!(e),
                }
            };
        }

        while let Some(mut stop) = self.rx_buf[start..self.rx_free_pos]
            .iter()
            .position(|&c| c == b'\n')
        {
            stop += start;
            let line = &self.rx_buf[start..stop];
            trace!("Start: {}, Stop: {}", start, stop);
            debug!(
                "Received Message [{}..{}], free pos: {}",
                start, stop, self.rx_free_pos
            );
            // Consume the frame before acting on it. Leaving it buffered while
            // returning its error would make every later poll re-parse the same
            // bytes and fail the same way.
            start = stop + 1;
            // Says nothing. Some send one to keep the connection alive.
            if line.trim_ascii().is_empty() {
                continue;
            }
            // Has to come before any parsing, which recurses on nested values.
            if let Err(e) = check_nesting(line) {
                warn!("Dropping a frame with too many arrays and objects");
                fail!(e);
            }
            // Replies to authorize and submit can echo the user back, so nothing is
            // logged that could be one: a second reply to the same request, or one
            // without a usable id, cannot be told from the others.
            let parsed_id = response::parse_id(line);
            let inbound = match &parsed_id {
                Ok(Some(id)) => match self.reqs.get(id) {
                    Some(ReqKind::Configure) | Some(ReqKind::Connect) => Sensitivity::Public,
                    _ => Sensitivity::Secret,
                },
                Ok(None) => match notification::parse_method(line) {
                    Ok(_) | Err(Error::UnknownNotification) => Sensitivity::Public,
                    Err(_) => Sensitivity::Secret,
                },
                Err(_) => Sensitivity::Secret,
            };
            debug!("<< {}", inbound.loggable(line));
            debug!("{} requests without an answer", self.reqs.len());
            if let Some(id) = consume!(parsed_id) {
                // it's a Response
                #[cfg(feature = "suggest-difficulty-request")]
                if let Some(suggestion) = self.suggestion.take_if(|s| s.id == id) {
                    // Parse errors are reported in the message rather than
                    // returned: the caller has to know which request failed.
                    let result = response::parse_suggest_difficulty(line);
                    match &result {
                        Ok(true) => {
                            info!("Suggested Difficulty {} Accepted", suggestion.difficulty)
                        }
                        _ => info!(
                            "Suggested Difficulty {} Not Accepted: {:?}",
                            suggestion.difficulty, result
                        ),
                    }
                    msg = Some(Message::DifficultySuggestion {
                        difficulty: suggestion.difficulty,
                        result,
                    });
                    break;
                }
                // Settled even if the reply fails to parse, so a bad one can't hold its slot.
                #[cfg(feature = "alloc")]
                let req = self.reqs.remove(&id);
                // Order is irrelevant: requests are only ever looked up by id.
                #[cfg(not(feature = "alloc"))]
                let req = self.reqs.swap_remove(&id);
                match req {
                    Some(ReqKind::Configure) => {
                        let configuration =
                            response::parse_configure(line, self.minimum_difficulty);
                        if let Err(Error::Pool { .. }) = configuration {
                            // The pool does not know `mining.configure`. It can still
                            // be used, without extensions, if the caller wants that.
                            self.configuration = Some(Extensions::default());
                        }
                        let configuration = consume!(configuration);
                        // The pool sends `mining.set_version_mask` only when the mask
                        // changes later on.
                        if let Some(mask) = configuration
                            .version_rolling
                            .as_ref()
                            .and_then(|version_rolling| version_rolling.mask)
                        {
                            self.job_creator.set_version_mask(mask);
                        }
                        self.configuration = Some(configuration);
                        info!("Stratum v1 Client Configured");
                        msg = Some(Message::Configured);
                    }
                    Some(ReqKind::Connect) => {
                        let conn = consume!(response::parse_connect(line));
                        consume!(self
                            .job_creator
                            .set_extranonces(conn.extranonce1, conn.extranonce2_size));
                        self.connected = true;
                        info!("Stratum v1 Client Connected");
                        msg = Some(Message::Connected);
                    }
                    Some(ReqKind::Authorize) => {
                        if !consume!(response::parse_authorize(line)) {
                            fail!(Error::AuthorizationRefused);
                        }
                        self.authorized = true;
                        info!("Stratum v1 Client Authorized");
                        msg = Some(Message::Authorized);
                    }
                    Some(ReqKind::Submit) => {
                        self.last_rejection = match response::parse_submit(line) {
                            Ok(true) => None,
                            Ok(false) => Some(Rejection::without_reason()),
                            Err(Error::Pool {
                                code,
                                message,
                                detail,
                            }) => Some(Rejection::new(code, message, detail)),
                            Err(e) => fail!(e),
                        };
                        match &self.last_rejection {
                            None => {
                                self.shares_accepted += 1;
                                info!(
                                    "Share #{} Accepted, count: {}/{}",
                                    id, self.shares_accepted, self.shares_rejected
                                );
                            }
                            Some(rejection) => {
                                self.shares_rejected += 1;
                                info!(
                                    "Share #{} Rejected, count: {}/{}, reason: {:?}, code: {}",
                                    id,
                                    self.shares_accepted,
                                    self.shares_rejected,
                                    rejection.reason,
                                    rejection.code
                                );
                            }
                        }
                        msg = Some(Message::Share {
                            accepted: self.shares_accepted,
                            rejected: self.shares_rejected,
                        });
                    }
                    None => fail!(Error::IdNotFound(id)),
                }
            } else {
                // it's a Notification
                match notification::parse_method(line) {
                    Ok(Notification::SetVersionMask) => {
                        let mask = consume!(notification::parse_set_version_mask(line));
                        self.job_creator.set_version_mask(mask);
                        msg = Some(Message::VersionMask(mask));
                        info!("Set Version Mask: 0x{:x}", mask);
                    }
                    Ok(Notification::SetDifficulty) => {
                        let diff = consume!(notification::parse_set_difficulty(line));
                        msg = Some(Message::Difficulty(diff));
                        info!("Set Difficulty: {}", diff);
                    }
                    Ok(Notification::SetExtranonce) => {
                        let extranonces = consume!(notification::parse_set_extranonce(line));
                        self.job_creator.set_next_extranonces(extranonces);
                        info!("New extranonces from the next work on");
                    }
                    Ok(Notification::ShowMessage) => {
                        msg = consume!(notification::parse_show_message(line));
                    }
                    Ok(Notification::Reconnect) => {
                        msg = Some(consume!(notification::parse_reconnect(line)));
                        info!("The pool asks to connect again");
                    }
                    Ok(Notification::Notify) => {
                        let work = consume!(notification::parse_notify(line));
                        let clean_jobs = work.clean_jobs;
                        // The whole work can run to kilobytes of coinbase, so it
                        // is only dumped at debug level.
                        info!(
                            "New Work: job {}, clean_jobs: {}, coinbase: {}+{} bytes, {} merkle branches",
                            work.job_id.as_str(),
                            clean_jobs,
                            work.coinb1.len(),
                            work.coinb2.len(),
                            work.merkle_branch.len()
                        );
                        debug!("{:?}", work);
                        consume!(self.job_creator.set_work(work));
                        msg = Some(Message::Work { clean_jobs });
                    }
                    // An error without an id is about something the pool could not
                    // read, so it cannot say which request that was.
                    Err(e) => match response::parse_error(line) {
                        Some(error) => fail!(error),
                        None => error!("Failed to parse notification: {:?}", e),
                    },
                }
            }
            if msg.is_some() {
                break;
            }
        }
        // trace!("start: {}, free pos: {}", start, self.rx_free_pos);
        if start > 0 && self.rx_free_pos > start {
            debug!("copy {} bytes @0", self.rx_free_pos - start);
            self.rx_buf.copy_within(start..self.rx_free_pos, 0);
            self.rx_free_pos -= start;
        } else if start == self.rx_free_pos {
            self.rx_free_pos = 0;
        }

        // Only now, with the offending frame gone from the buffer, is it safe
        // to surface the failure.
        result?;

        // Reading on could keep the message from the caller for good: a ready
        // transport can still have nothing to give, as TLS after a record without
        // data, and the pool may be waiting for the answer to this very message.
        if msg.is_some() {
            return Ok(msg);
        }

        if self.rx_free_pos == RX_BUF_SIZE {
            // The buffer is full and holds no terminator, so no terminator can
            // ever arrive for this frame. Reading again would only ask the
            // transport to fill a zero-length slice, forever.
            warn!("Dropping over-long frame of {} bytes", self.rx_free_pos);
            self.rx_free_pos = 0;
            self.rx_resync = true;
            return Err(Error::LineTooLong);
        }

        if self.network_conn.read_ready().map_err(|_| Error::Network)? {
            let n = self
                .network_conn
                .read(self.rx_buf[self.rx_free_pos..].as_mut())
                .await
                .map_err(|_| Error::Network)?;
            // A chunk can span several frames, so only its size is logged here.
            debug!("read {} bytes @{}", n, self.rx_free_pos);
            // The slice is never empty here, so reading nothing means the pool
            // closed the connection. It is reported here once the buffered frames
            // are drained.
            if n == 0 {
                return Err(Error::Network);
            }
            self.rx_free_pos += n;
        }
        Ok(None)
    }

    /// Terminate the request of `len` bytes in the transmit buffer. Returns its
    /// length on the wire.
    ///
    /// This is the last thing that can fail before a request changes any state.
    fn terminate(&mut self, len: usize) -> Result<usize> {
        // The serializer may fill the buffer completely.
        *self.tx_buf.get_mut(len).ok_or(Error::JsonBufferFull)? = b'\n';
        Ok(len + 1)
    }

    /// Take the next id for a request, and remember the request until its answer.
    ///
    /// See [`PENDING_REQUESTS_MAX`] for the answers that never come.
    fn prepare_req(&mut self, req_kind: ReqKind) -> Result<()> {
        if self.reqs.len() >= PENDING_REQUESTS_MAX {
            let shares = self
                .reqs
                .iter()
                .filter(|(_, kind)| matches!(kind, ReqKind::Submit));
            if let Some(oldest) = shares.map(|(id, _)| *id).min() {
                #[cfg(feature = "alloc")]
                self.reqs.remove(&oldest);
                #[cfg(not(feature = "alloc"))]
                self.reqs.swap_remove(&oldest);
                debug!("Share #{} was never answered", oldest);
            }
        }
        self.req_id += 1;
        #[cfg(feature = "alloc")]
        self.reqs.insert(self.req_id, req_kind);
        #[cfg(not(feature = "alloc"))]
        self.reqs
            .insert(self.req_id, req_kind)
            .map_err(|_| Error::MapFull)?;
        Ok(())
    }

    /// Send what is left of the request in the transmit buffer, if anything.
    ///
    /// Every request does this before it touches the buffer. The previous one is
    /// still there when its future was dropped halfway: the pool then has the
    /// front of a line, and could read neither this line nor the next one if the
    /// rest did not follow.
    async fn finish_send(&mut self) -> Result<()> {
        while self.tx_pos < self.tx_len {
            // Not `write_all`: dropped halfway, it does not tell how far it got.
            let n = self
                .network_conn
                .write(&self.tx_buf[self.tx_pos..self.tx_len])
                .await
                .map_err(|_| Error::Network)?;
            if n == 0 {
                return Err(Error::Network);
            }
            self.tx_pos += n;
        }
        if self.tx_len > 0 {
            // A transport with a buffer of its own, such as TLS, may hold the
            // request back until it is told.
            self.network_conn
                .flush()
                .await
                .map_err(|_| Error::Network)?;
            self.tx_len = 0;
            self.tx_pos = 0;
        }
        Ok(())
    }

    /// Send the terminated request of `len` bytes sitting in the transmit buffer.
    /// `sensitivity` is required so that every new request has to choose one.
    async fn send(&mut self, len: usize, sensitivity: Sensitivity) -> Result<()> {
        debug!(">> {}", sensitivity.loggable(&self.tx_buf[..len]));
        self.tx_len = len;
        self.finish_send().await
    }

    /// # Configure Client
    ///
    /// ## Parameters
    ///
    /// exts: a list of extensions to configure.
    ///
    /// ## Answer
    ///
    /// [`Client::poll_message`] reports [`Message::Configured`], or returns
    /// [`Error::Pool`] when the pool refuses the whole request, as one that does
    /// not know `mining.configure` does. The session can go on without extensions
    /// then.
    ///
    /// ## Cancellation
    ///
    /// This holds for every request: when the future is dropped, the pool may have
    /// got the request in part. The next request sends the rest first.
    ///
    pub async fn send_configure(&mut self, exts: Extensions) -> Result<()> {
        if self.configuration.is_some() {
            return Err(Error::AlreadyConfigured);
        }
        self.finish_send().await?;
        let minimum_difficulty = exts.minimum_difficulty;
        let version_mask = exts.version_rolling.as_ref().and_then(|v| v.mask);
        let n = request::configure(self.req_id + 1, exts, self.tx_buf.as_mut_slice())?;
        let n = self.terminate(n)?;
        self.prepare_req(ReqKind::Configure)?;
        self.minimum_difficulty = minimum_difficulty;
        self.job_creator.set_wanted_version_mask(version_mask);
        debug!("Send Configure: {} bytes, id = {}", n, self.req_id);
        self.send(n, Sensitivity::Public).await
    }

    /// # Suggest Difficulty to Server
    ///
    /// ## Parameters
    ///
    /// difficulty: the suggested difficulty.
    ///
    /// ## Answer
    ///
    /// The difficulty changes only when the pool sends `mining.set_difficulty`
    /// ([`Message::Difficulty`]).
    ///
    /// With `suggest-difficulty-request`, an answer from the pool is reported
    /// as [`Message::DifficultySuggestion`]. Many pools never answer; that
    /// costs nothing, and a new suggestion replaces the one still waiting. A
    /// late answer to a replaced suggestion is reported as
    /// [`Error::IdNotFound`].
    ///
    #[cfg(any(
        feature = "suggest-difficulty-notification",
        feature = "suggest-difficulty-request",
    ))]
    pub async fn send_suggest_difficulty(&mut self, difficulty: u32) -> Result<()> {
        if self.configuration.is_none() {
            return Err(Error::NotConfigured);
        }
        self.finish_send().await?;
        #[cfg(feature = "suggest-difficulty-request")]
        let id = Some(self.req_id + 1);
        #[cfg(feature = "suggest-difficulty-notification")]
        let id = None;
        let n = request::suggest_difficulty(id, difficulty, self.tx_buf.as_mut_slice())?;
        let n = self.terminate(n)?;
        #[cfg(feature = "suggest-difficulty-request")]
        {
            self.req_id += 1;
            self.suggestion = Some(PendingSuggestion {
                id: self.req_id,
                difficulty,
            });
        }
        debug!("Send Suggest Difficulty: {} bytes, id = {}", n, self.req_id);
        self.send(n, Sensitivity::Public).await
    }

    /// # Connect Client
    ///
    /// ## Parameters
    ///
    /// identifier: a string to identify the client to the pool.
    ///
    pub async fn send_connect(&mut self, identifier: Option<tstring!(32)>) -> Result<()> {
        if self.configuration.is_none() {
            return Err(Error::NotConfigured);
        }
        if self.connected {
            return Err(Error::AlreadyConnected);
        }
        self.finish_send().await?;
        let n = request::connect(self.req_id + 1, identifier, self.tx_buf.as_mut_slice())?;
        let n = self.terminate(n)?;
        self.prepare_req(ReqKind::Connect)?;
        debug!("Send Connect: {} bytes, id = {}", n, self.req_id);
        self.send(n, Sensitivity::Public).await
    }

    /// # Authorize Client
    ///
    /// ## Parameters
    ///
    /// user: a string with user name.
    ///       Usually composed by `"<UserName>.<WorkerName>"`.
    ///
    /// pass: a string with user password.
    ///
    /// ## Answer
    ///
    /// [`Client::poll_message`] reports [`Message::Authorized`]. When the pool
    /// refuses the user, it returns [`Error::Pool`] with the reason, or
    /// [`Error::AuthorizationRefused`] when the pool gives none.
    ///
    pub async fn send_authorize(&mut self, user: tstring!(64), pass: tstring!(64)) -> Result<()> {
        if !self.connected {
            return Err(Error::NotConnected);
        }
        if self.authorized {
            return Err(Error::AlreadyAuthorized);
        }
        self.finish_send().await?;
        let n = request::authorize(
            self.req_id + 1,
            user.clone(),
            pass,
            self.tx_buf.as_mut_slice(),
        )?;
        let n = self.terminate(n)?;
        self.prepare_req(ReqKind::Authorize)?;
        self.user = user;
        debug!("Send Authorize: {} bytes, id = {}", n, self.req_id);
        self.send(n, Sensitivity::Secret).await
    }

    /// # Submit a Share
    ///
    /// ## Parameters
    ///
    /// job_id: a string with the Job ID given in the Mining Job Notification.
    ///
    /// extranonce2: a slice of 8-bits unsigned integer with the share's Extranonce2.
    ///
    /// ntime: a 32-bits unsigned integer with the share's nTime.
    ///
    /// nonce: a 32-bits unsigned integer with the share's nOnce.
    ///
    /// version_bits: an optional 32-bits unsigned integer with the share's version_bits.
    ///
    /// ## Answer
    ///
    /// [`Client::poll_message`] reports [`Message::Share`]. Some pools never answer;
    /// see [`PENDING_REQUESTS_MAX`].
    ///
    pub async fn send_submit(&mut self, share: Share) -> Result<()> {
        if !self.authorized {
            return Err(Error::Unauthorized);
        }
        self.finish_send().await?;
        let n = request::submit(
            self.req_id + 1,
            self.user.clone(),
            share,
            self.tx_buf.as_mut_slice(),
        )?;
        let n = self.terminate(n)?;
        self.prepare_req(ReqKind::Submit)?;
        debug!("Send Submit: {} bytes, id = {}", n, self.req_id);
        self.send(n, Sensitivity::Secret).await
    }
}
