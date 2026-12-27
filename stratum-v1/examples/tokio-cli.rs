// SPDX-FileCopyrightText: © 2024 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

// #![allow(static_mut_refs)]

use stratum_v1::{Client, Extensions, Message, Share, VersionRolling};

#[cfg(not(feature = "alloc"))]
use heapless::String;
use inquire::Select;
use log::{error, info};
#[cfg(not(feature = "alloc"))]
use std::str::FromStr;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::{watch, Mutex},
};

/// The version bits to roll.
const VERSION_MASK: u32 = 0x1fff_e000;

/*
+------------------------+-------+-----------------------------------+---------------------------------------------------------------+
| Pool URL               | Port  | Web URL                           | Status                                                        |
+------------------------+-------+-----------------------------------+---------------------------------------------------------------+
| public-pool.io         | 21496 | https://web.public-pool.io        | Open Source Solo Bitcoin Mining Pool supporting open source   |
|                        |       |                                   | miners                                                        |
+------------------------+-------+-----------------------------------+---------------------------------------------------------------+
| stratum.braiins.com    | 3333  | https://pool.braiins.com          | Braiins Mining Pool                                           |
+------------------------+-------+-----------------------------------+---------------------------------------------------------------+
| pool.nerdminers.org    | 3333  | https://nerdminers.org            | The official Nerdminer pool site - Maintained by @golden-guy  |
+------------------------+-------+-----------------------------------+---------------------------------------------------------------+
| pool.pyblock.xyz       | 3333  | https://pool.pyblock.xyz/         | Maintained by curly60e                                        |
+------------------------+-------+-----------------------------------+---------------------------------------------------------------+
| pool.sethforprivacy.com| 3333  | https://pool.sethforprivacy.com/  | Maintained by @sethforprivacy - public-pool fork              |
+------------------------+-------+-----------------------------------+---------------------------------------------------------------+
*/
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    let pool = Select::new(
        "Which Pool should be used?",
        vec![
            "Public-Pool",
            "Braiins",
            "NerdMiners.org",
            "PyBlock",
            "SethForPrivacy",
        ],
    )
    .prompt()?;

    let addr = match pool {
        // public-pool.io = 38.51.144.240:21496
        "Public-Pool" => SocketAddr::new(Ipv4Addr::new(38, 51, 144, 240).into(), 21496),
        // stratum.braiins.com = 64.225.5.77:3333
        "Braiins" => SocketAddr::new(Ipv4Addr::new(64, 225, 5, 77).into(), 3333),
        // pool.nerdminers.org = 144.91.83.152:3333
        "NerdMiners.org" => SocketAddr::new(Ipv4Addr::new(144, 91, 83, 152).into(), 3333),
        // pool.pyblock.xyz = 172.81.181.23:3333
        "PyBlock" => SocketAddr::new(Ipv4Addr::new(172, 81, 181, 23).into(), 3333),
        // pool.sethforprivacy.com = 23.137.57.100:3333
        "SethForPrivacy" => SocketAddr::new(Ipv4Addr::new(23, 137, 57, 100).into(), 3333),
        _ => unreachable!(),
    };

    let stream = TcpStream::connect(addr).await?;

    let conn = adapter::FromTokio::<TcpStream>::new(stream);

    let mut client = Client::<_, 4096, 512>::new(conn);
    client.enable_software_rolling(true, false, false);

    let client_tx = Arc::new(Mutex::new(client));
    let client_rx = Arc::clone(&client_tx);

    let (authorized_tx, mut authorized_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut c = client_rx.lock().await;
            match c.poll_message().await {
                Ok(msg) => match msg {
                    Some(Message::Configured) => {
                        #[cfg(feature = "alloc")]
                        c.send_connect(Some("demo".to_string())).await.unwrap();
                        #[cfg(not(feature = "alloc"))]
                        c.send_connect(Some(String::<32>::from_str("demo").unwrap()))
                            .await
                            .unwrap();
                    }
                    Some(Message::Connected) => {
                        #[cfg(any(
                            feature = "suggest-difficulty-notification",
                            feature = "suggest-difficulty-request",
                        ))]
                        if pool != "Braiins" {
                            c.send_suggest_difficulty(256).await.unwrap();
                        }
                        #[cfg(feature = "alloc")]
                        c.send_authorize(
                            match pool {
                                "Braiins" => "moquette31.miner1".to_string(),
                                _ => "1HLQGxzAQWnLore3fWHc2W8UP1CgMv1GKQ.miner1".to_string(),
                            },
                            "x".to_string(),
                        )
                        .await
                        .unwrap();
                        #[cfg(not(feature = "alloc"))]
                        c.send_authorize(
                            match pool {
                                "Braiins" => String::<64>::from_str("moquette31.miner1").unwrap(),
                                _ => String::<64>::from_str(
                                    "1HLQGxzAQWnLore3fWHc2W8UP1CgMv1GKQ.miner1",
                                )
                                .unwrap(),
                            },
                            String::<64>::from_str("x").unwrap(),
                        )
                        .await
                        .unwrap();
                    }
                    Some(Message::Authorized) => {
                        #[cfg(any(
                            feature = "suggest-difficulty-notification",
                            feature = "suggest-difficulty-request",
                        ))]
                        if pool == "Braiins" {
                            c.send_suggest_difficulty(256).await.unwrap();
                        }
                        authorized_tx.send(true).unwrap();
                    }
                    Some(Message::Share {
                        accepted: _,
                        rejected: _,
                    }) => {
                        // A miner with a display shows them.
                    }
                    Some(Message::VersionMask(_mask)) => {
                        // For hardware that rolls the version.
                    }
                    Some(Message::Difficulty(_diff)) => {
                        // Only the hits that reach it are worth a share.
                    }
                    Some(Message::DifficultySuggestion {
                        difficulty: _,
                        result: _,
                    }) => {
                        // The difficulty only changes with Message::Difficulty.
                    }
                    Some(Message::Work { clean_jobs: _ }) => {
                        // On clean_jobs, a miner drops its jobs and starts with a new one at once.
                    }
                    Some(Message::ShowMessage(text)) => {
                        info!("The pool says: {}", text);
                    }
                    Some(Message::Reconnect { .. }) => {
                        // A miner connects again once the pool closes the connection.
                    }
                    None => {}
                },
                Err(e) => {
                    error!("Client receive_message error: {:?}", e);
                }
            }
        }
    });

    tokio::time::sleep(Duration::from_millis(1500)).await;
    {
        let mut c = client_tx.lock().await;
        let exts = Extensions {
            version_rolling: Some(VersionRolling {
                mask: Some(VERSION_MASK),
                min_bit_count: Some(10),
            }),
            minimum_difficulty: None,
            subscribe_extranonce: None,
            info: None,
        };
        c.send_configure(exts).await.unwrap();
    }
    authorized_rx.changed().await.unwrap();
    loop {
        // A miner rolls a new job at the rate its hardware needs them.
        tokio::time::sleep(Duration::from_millis(5000)).await;
        {
            let mut c = client_tx.lock().await;
            let Ok(job) = c.roll_job().await else {
                continue; // no work yet
            };
            let granted = c.configuration().and_then(|c| c.version_rolling.as_ref());
            let mask = granted.and_then(|version_rolling| version_rolling.mask);
            // Nothing is hashed here, so the pool rejects this share.
            let fake_share = Share {
                job_id: job.job_id.parse().unwrap(),
                extranonce2: job.extranonce2,
                ntime: job.header.ntime,
                nonce: 0,
                version_bits: mask.map(|mask| job.header.version as u32 & mask),
            };
            c.send_submit(fake_share).await.unwrap();
        }
    }
}

trait Readable {
    fn poll_read_ready(
        &self,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>>;
}

impl Readable for TcpStream {
    fn poll_read_ready(
        &self,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        self.poll_read_ready(cx)
    }
}

mod adapter {
    use core::future::poll_fn;
    use core::pin::Pin;
    use core::task::Poll;

    /// Adapter from `tokio::io` traits.
    #[derive(Clone)]
    pub struct FromTokio<T: ?Sized> {
        inner: T,
    }

    impl<T> FromTokio<T> {
        /// Create a new adapter.
        pub fn new(inner: T) -> Self {
            Self { inner }
        }

        // /// Consume the adapter, returning the inner object.
        // pub fn into_inner(self) -> T {
        //     self.inner
        // }
    }

    // impl<T: ?Sized> FromTokio<T> {
    //     /// Borrow the inner object.
    //     pub fn inner(&self) -> &T {
    //         &self.inner
    //     }

    //     /// Mutably borrow the inner object.
    //     pub fn inner_mut(&mut self) -> &mut T {
    //         &mut self.inner
    //     }
    // }

    impl<T: ?Sized> embedded_io::ErrorType for FromTokio<T> {
        type Error = std::io::Error;
    }

    impl<T: tokio::io::AsyncRead + Unpin + ?Sized> embedded_io_async::Read for FromTokio<T> {
        async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
            // The current tokio implementation (https://github.com/tokio-rs/tokio/blob/tokio-1.33.0/tokio/src/io/poll_evented.rs#L165)
            // does not consider the case of buf.is_empty() as a special case,
            // which can cause Poll::Pending to be returned at the end of the stream when called with an empty buffer.
            // This poll will, however, never become ready, as no more bytes will be received.
            if buf.is_empty() {
                return Ok(0);
            }

            poll_fn(|cx| {
                let mut buf = tokio::io::ReadBuf::new(buf);
                match Pin::new(&mut self.inner).poll_read(cx, &mut buf) {
                    Poll::Ready(r) => match r {
                        Ok(()) => Poll::Ready(Ok(buf.filled().len())),
                        Err(e) => Poll::Ready(Err(e)),
                    },
                    Poll::Pending => Poll::Pending,
                }
            })
            .await
        }
    }

    impl<T: super::Readable + Unpin + ?Sized> embedded_io_async::ReadReady for FromTokio<T> {
        fn read_ready(&mut self) -> Result<bool, Self::Error> {
            let h = tokio::runtime::Handle::current();

            tokio::task::block_in_place(|| {
                h.block_on(poll_fn(|cx| {
                    match Pin::new(&mut self.inner).poll_read_ready(cx) {
                        Poll::Ready(_) => Poll::Ready(Ok(true)),
                        Poll::Pending => Poll::Ready(Ok(false)),
                    }
                }))
            })
        }
    }

    impl<T: tokio::io::AsyncWrite + Unpin + ?Sized> embedded_io_async::Write for FromTokio<T> {
        async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
            match poll_fn(|cx| Pin::new(&mut self.inner).poll_write(cx, buf)).await {
                Ok(0) if !buf.is_empty() => Err(std::io::ErrorKind::WriteZero.into()),
                Ok(n) => Ok(n),
                Err(e) => Err(e),
            }
        }

        async fn flush(&mut self) -> Result<(), Self::Error> {
            poll_fn(|cx| Pin::new(&mut self.inner).poll_flush(cx)).await
        }
    }
}
