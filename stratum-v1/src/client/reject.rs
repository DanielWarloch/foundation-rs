// SPDX-FileCopyrightText: © 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

#[cfg(feature = "alloc")]
use alloc::string::String;
#[cfg(not(feature = "alloc"))]
use heapless::String;

/// Why the pool refused a share, as far as its answer tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[non_exhaustive]
pub enum RejectReason {
    /// The share is for a block the network has already moved past.
    Stale,
    /// The pool does not know the job, or not any more.
    JobNotFound,
    /// The pool already has this share.
    Duplicate,
    /// The share does not reach the difficulty the pool asked for.
    LowDifficulty,
    /// The pool does not accept the user, or the session is not logged in.
    Unauthorized,
    /// The time in the header is outside of what the pool accepts.
    InvalidTime,
    /// Version bits were changed that the pool did not allow to change.
    InvalidVersion,
    /// Something else, or the pool gave no reason.
    Other,
}

/// The pool's answer to a share it refused.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Rejection {
    pub reason: RejectReason,
    /// The pool's error code, -1 if it gave none.
    pub code: isize,
    /// The pool's own words, empty if it gave none. They can echo the user back,
    /// so log them as you would the credentials.
    pub message: tstring!(32),
    pub detail: Option<tstring!(32)>,
}

impl Rejection {
    pub(crate) fn new(code: isize, message: tstring!(32), detail: Option<tstring!(32)>) -> Self {
        Self {
            reason: RejectReason::new(code, &message, detail.as_deref().unwrap_or_default()),
            code,
            message,
            detail,
        }
    }

    /// The pool said no and nothing else.
    pub(crate) fn without_reason() -> Self {
        Self::new(-1, String::new(), None)
    }
}

impl RejectReason {
    /// The text counts more than the code: pools use 20 ("other") and even 21 for
    /// several reasons.
    fn new(code: isize, message: &str, detail: &str) -> Self {
        const WORDS: [(RejectReason, &[&str]); 7] = [
            (RejectReason::Duplicate, &["duplicate"]),
            (RejectReason::Stale, &["stale"]),
            (
                RejectReason::LowDifficulty,
                &[
                    "low diff",
                    "lowdiff",
                    "low-diff",
                    "difficulty too low",
                    "above target",
                    "high-hash",
                    "high hash",
                ],
            ),
            (
                RejectReason::JobNotFound,
                &[
                    "job not found",
                    "unknown job",
                    "invalid job",
                    "invalidjob",
                    "no such job",
                ],
            ),
            (
                RejectReason::Unauthorized,
                &["unauthorized", "not authorized", "not subscribed"],
            ),
            (
                RejectReason::InvalidTime,
                &["ntime", "invalidtime", "time-too"],
            ),
            (
                RejectReason::InvalidVersion,
                &["invalid version", "invalidversion", "version mask"],
            ),
        ];
        for text in [message, detail] {
            for (reason, words) in WORDS {
                if words.iter().any(|word| contains(text, word)) {
                    return reason;
                }
            }
        }
        match code {
            21 => RejectReason::JobNotFound,
            22 => RejectReason::Duplicate,
            23 => RejectReason::LowDifficulty,
            24 | 25 => RejectReason::Unauthorized,
            _ => RejectReason::Other,
        }
    }
}

/// Whether `text` contains `word`, in upper or lower case.
fn contains(text: &str, word: &str) -> bool {
    text.as_bytes()
        .windows(word.len())
        .any(|w| w.eq_ignore_ascii_case(word.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reasons() {
        use RejectReason::*;
        for (code, message, detail, reason) in [
            (21, "Job not found", "", JobNotFound),
            (22, "Duplicate share", "", Duplicate),
            (23, "Low difficulty share", "", LowDifficulty),
            (24, "Unauthorized worker", "", Unauthorized),
            (25, "Not subscribed", "", Unauthorized),
            (20, "Other/Unknown", "", Other),
            // Public-Pool
            (23, "Difficulty too low", "", LowDifficulty),
            // Braiins Pool
            (30, "SInvalidJobId", "", JobNotFound),
            (33, "SInvalidVersion", "", InvalidVersion),
            (34, "SInvalidTime", "", InvalidTime),
            (35, "SInvalidExnSize", "", Other),
            (38, "STooLowDiff", "", LowDifficulty),
            (39, "SStaleJobNoSub", "", Stale),
            // CK Pool
            (-1, "Stale", "", Stale),
            (-1, "Above target", "", LowDifficulty),
            (-1, "Ntime out of range", "", InvalidTime),
            // The text counts more than the code.
            (21, "Stale share", "", Stale),
            // No text.
            (22, "", "", Duplicate),
            (-1, "", "", Other),
        ] {
            assert_eq!(
                RejectReason::new(code, message, detail),
                reason,
                "{} {} {}",
                code,
                message,
                detail
            );
        }
    }
}
