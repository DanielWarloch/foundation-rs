// SPDX-FileCopyrightText: © 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Values that pools do not all write in the same way.
//!
//! `serde-json-core` has to know the type of a value before it parses it. So a
//! value that comes in several shapes is read by trying one type after the other.

#[cfg(feature = "alloc")]
use alloc::string::String;
use core::{fmt::Write, marker::PhantomData};
#[cfg(not(feature = "alloc"))]
use heapless::String;
use serde::de::{Deserialize, Deserializer, IgnoredAny, SeqAccess, Visitor};
use serde_json_core::{
    de::Error,
    str::{EscapedStr, EscapedStringFragment},
};

/// The element `N` of an array, whatever the others are. `None` if it is `null`
/// or if the array is shorter.
pub(super) struct Nth<T, const N: usize>(pub Option<T>);

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for Nth<T, N> {
    fn deserialize<D: Deserializer<'de>>(der: D) -> Result<Self, D::Error> {
        struct NthVisitor<T, const N: usize>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for NthVisitor<T, N> {
            type Value = Nth<T, N>;

            fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                formatter.write_str("an array")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                for _ in 0..N {
                    if seq.next_element::<IgnoredAny>()?.is_none() {
                        return Ok(Nth(None));
                    }
                }
                let value = seq.next_element::<Option<T>>()?.flatten();
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Nth(value))
            }
        }

        der.deserialize_seq(NthVisitor(PhantomData))
    }
}

/// The string the pool meant: `\/` is `/`.
///
/// In the `heapless` build a string over the capacity is
/// [`Error::EscapedStringIsTooLong`].
pub(super) fn unescape<const N: usize>(raw: EscapedStr<'_>) -> Result<tstring!(N), Error> {
    let mut out = String::new();
    for fragment in raw.fragments() {
        let fits = match fragment? {
            EscapedStringFragment::NotEscaped(s) => out.write_str(s),
            EscapedStringFragment::Escaped(c) => out.write_char(c),
        };
        fits.map_err(|_| Error::EscapedStringIsTooLong)?;
    }
    Ok(out)
}

/// Text for people, from a string of the pool.
///
/// Never an error: control characters are left out, and the text ends at an
/// invalid escape sequence, or at the capacity of the `heapless` build.
pub(super) fn text<const N: usize>(raw: EscapedStr<'_>) -> tstring!(N) {
    fn push(out: &mut impl Write, c: char) -> bool {
        c.is_control() || out.write_char(c).is_ok()
    }

    let mut out = String::new();
    for fragment in raw.fragments() {
        let fits = match fragment {
            Ok(EscapedStringFragment::NotEscaped(s)) => s.chars().all(|c| push(&mut out, c)),
            Ok(EscapedStringFragment::Escaped(c)) => push(&mut out, c),
            Err(_) => false,
        };
        if !fits {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nth() {
        fn second(json: &str) -> Result<Option<u32>, Error> {
            serde_json_core::from_str::<Nth<u32, 1>>(json).map(|(nth, _)| nth.0)
        }
        assert_eq!(second("[1,2]"), Ok(Some(2)));
        assert_eq!(second(r#"[{"a":[1]},2,"x",[3]]"#), Ok(Some(2)));
        assert_eq!(second("[1,null,3]"), Ok(None));
        assert_eq!(second("[1]"), Ok(None));
        assert_eq!(second("[]"), Ok(None));
        assert!(second(r#"[1,"2"]"#).is_err());
        assert!(second("[1,2").is_err());
        assert!(second("2").is_err());
    }

    #[test]
    fn test_unescape() {
        let unescape = |raw| unescape::<8>(EscapedStr(raw));
        assert_eq!(unescape("a b").unwrap().as_str(), "a b");
        assert_eq!(unescape(r"a\/b\u002b\n").unwrap().as_str(), "a/b+\n");
        assert_eq!(unescape(r"a\x"), Err(Error::InvalidEscapeSequence));
        #[cfg(not(feature = "alloc"))]
        assert_eq!(unescape("123456789"), Err(Error::EscapedStringIsTooLong));
    }

    #[test]
    fn test_text() {
        let text = |raw| text::<8>(EscapedStr(raw));
        assert_eq!(text("a b").as_str(), "a b");
        assert_eq!(text(r#"\"a\/b\""#).as_str(), "\"a/b\"");
        assert_eq!(text(r"é\u0007\n\u001b[1m").as_str(), "é[1m");
        assert_eq!(text(r"ab\ud800c").as_str(), "ab");
        assert_eq!(text(r"ab\").as_str(), "ab");
        #[cfg(not(feature = "alloc"))]
        assert_eq!(text("aaaaaaaéb").as_str(), "aaaaaaa");
    }
}
