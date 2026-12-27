// SPDX-FileCopyrightText: © 2024 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

use super::json::{text, Nth};
use crate::limits::{check_max, EXTRANONCE2_SIZE_MAX};
use crate::{Error, Extensions, Field, Info, Result, VersionRolling};
use faster_hex::{hex_decode, hex_decode_array};
#[cfg(not(feature = "alloc"))]
use heapless::Vec;
use serde::{de::IgnoredAny, Deserialize, Deserializer};
use serde_json_core::str::EscapedStr;

/// The id of a response, or `None` for a notification.
///
/// A frame with a method is a notification. Some pools give those an id too, and
/// it must not be taken for the id of a request.
///
/// Some pools send the id of a request back as a string.
pub(crate) fn parse_id(resp: &[u8]) -> Result<Option<u64>> {
    #[derive(Deserialize)]
    struct MethodOnly {
        method: Option<IgnoredAny>,
    }
    #[derive(Deserialize)]
    struct IdOnly<T> {
        id: Option<T>,
    }

    let frame: MethodOnly = serde_json_core::from_slice(resp)?.0;
    if frame.method.is_some() {
        return Ok(None);
    }
    match serde_json_core::from_slice::<IdOnly<u64>>(resp) {
        Ok((frame, _)) => Ok(frame.id),
        Err(e) => serde_json_core::from_slice::<IdOnly<&str>>(resp)
            .ok()
            .and_then(|(frame, _)| frame.id?.parse().ok())
            .map(Some)
            .ok_or(e.into()),
    }
}

///Response representation.
///
///The `id` is not part of it: [`parse_id`] reads it, in all the shapes it comes in.
///
///`jsonrpc` may be omitted during deserialization and defaults to v2.
///
///Type parameters:
///
///- `R`  - Type of payload for successful response
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Response<R> {
    ///Content of response, depending on whether it is success or failure.
    pub payload: Result<R>,
}

impl<'de, R: Deserialize<'de>> Deserialize<'de> for Response<R> {
    fn deserialize<D: Deserializer<'de>>(der: D) -> core::result::Result<Self, D::Error> {
        use core::marker::PhantomData;
        use serde::de::{self, Visitor};

        #[derive(Debug, Deserialize)]
        #[cfg_attr(feature = "defmt", derive(defmt::Format))]
        struct RespErr(isize, tstring!(32), Option<tstring!(32)>);

        impl From<RespErr> for Error {
            fn from(err: RespErr) -> Self {
                Error::Pool {
                    code: err.0,
                    message: err.1,
                    detail: err.2,
                }
            }
        }

        struct MapVisit<R>(PhantomData<R>);

        enum Key {
            Result,
            Error,
            // The `id`, and what pools add: their own fields, such as
            // `difficulty`, and the standard `jsonrpc`.
            Unknown,
        }

        struct KeyVisitor;

        impl<'a> Visitor<'a> for KeyVisitor {
            type Value = Key;

            #[inline]
            fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                formatter.write_str("Key must be a string")
            }

            #[inline]
            fn visit_str<E: serde::de::Error>(
                self,
                text: &str,
            ) -> core::result::Result<Self::Value, E> {
                if text.eq_ignore_ascii_case("result") {
                    Ok(Key::Result)
                } else if text.eq_ignore_ascii_case("error") {
                    Ok(Key::Error)
                } else {
                    Ok(Key::Unknown)
                }
            }
        }

        impl<'a> Deserialize<'a> for Key {
            #[inline]
            fn deserialize<D: Deserializer<'a>>(des: D) -> core::result::Result<Self, D::Error> {
                des.deserialize_str(KeyVisitor)
            }
        }

        impl<'de, R: Deserialize<'de>> Visitor<'de> for MapVisit<R> {
            type Value = Response<R>;

            #[inline]
            fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                formatter.write_str("Object resembling JSON-RPC response type")
            }

            fn visit_map<A: de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> core::result::Result<Self::Value, A::Error> {
                //Normally you'd use unitialized struct, but it is highly unlikely to guarantee
                //safety of field-by-field initialization
                let mut result = None;

                while let Some(key) = map.next_key::<Key>()? {
                    match key {
                        //If for some reason user wishes to convey success with NULL, we need to respect that.
                        //This cannot be the case for error as its format is well defined
                        //And while spec does say `result` field MUST be object, theoretically NULL should qualify too.
                        //This is hack because bitch cannot have specialization stabilized forever
                        Key::Result if core::mem::size_of::<R>() == 0 => {
                            // Error has priority over Result, if both exist Result is ignored
                            if result.is_none() {
                                result = Some(Ok(map.next_value::<R>()?));
                            }
                        }
                        Key::Result => {
                            match map.next_value::<Option<R>>()? {
                                Some(value) => {
                                    // Error has priority over Result, if both exist Result is ignored
                                    if result.is_none() {
                                        result = Some(Ok(value));
                                    }
                                }
                                None => continue,
                            }
                        }
                        Key::Error => match map.next_value::<Option<RespErr>>()? {
                            Some(error) => {
                                // Error has priority over Result, if both exist Result is ignored
                                result = Some(Err(error));
                            }
                            None => continue,
                        },
                        Key::Unknown => {
                            map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }

                Ok(Self::Value {
                    payload: match result {
                        Some(payload) => payload.map_err(|e| e.into()),
                        None => {
                            return Err(serde::de::Error::custom(
                                "JSON-RPC Response is missing either result or error field.",
                            ));
                        }
                    },
                })
            }
        }

        der.deserialize_map(MapVisit(PhantomData))
    }
}

/// The error of a response, also of one that [`Response`] cannot read.
///
/// Most pools send `[code, "message", detail]`, which is what [`Response`] takes.
/// Others leave the detail out or make it an object, send an object with the keys
/// of JSON-RPC, or only a text. In the `heapless` build a text can also be too
/// long; it is cut here.
pub(crate) fn parse_error(resp: &[u8]) -> Option<Error> {
    fn field<'a, T: Deserialize<'a>>(resp: &'a [u8]) -> Option<T> {
        #[derive(Deserialize)]
        struct ErrorField<T> {
            error: Option<T>,
        }
        serde_json_core::from_slice::<ErrorField<T>>(resp)
            .ok()?
            .0
            .error
    }

    #[derive(Deserialize)]
    struct ErrorObject<'a> {
        code: Option<isize>,
        #[serde(borrow)]
        message: Option<EscapedStr<'a>>,
    }

    let (code, message, detail) = if let Some(message) = field::<EscapedStr>(resp) {
        (None, Some(message).filter(|m| !m.0.is_empty()), None)
    } else if let Some(error) = field::<ErrorObject>(resp) {
        (error.code, error.message, None)
    } else {
        (
            field::<Nth<isize, 0>>(resp).and_then(|code| code.0),
            field::<Nth<EscapedStr, 1>>(resp).and_then(|message| message.0),
            field::<Nth<EscapedStr, 2>>(resp).and_then(|detail| detail.0),
        )
    };
    if code.is_none() && message.is_none() {
        return None;
    }
    Some(Error::Pool {
        code: code.unwrap_or(-1),
        message: message.map(text::<32>).unwrap_or_default(),
        detail: detail.map(text::<32>),
    })
}

/// The payload of a response, or the error of the pool in whatever shape it is.
fn parse_response<'a, R: Deserialize<'a>>(resp: &'a [u8]) -> Result<R> {
    match serde_json_core::from_slice::<Response<R>>(resp) {
        Ok((response, _)) => response.payload,
        Err(e) => Err(parse_error(resp).unwrap_or(Error::JsonError(e))),
    }
}

/// What the pool granted. `minimum_difficulty` is the one that was asked for: BIP 310
/// lets the pool grant it without repeating the value.
pub(crate) fn parse_configure(resp: &[u8], minimum_difficulty: Option<u32>) -> Result<Extensions> {
    #[derive(Deserialize)]
    struct Object {}

    match parse_response::<Object>(resp) {
        Ok(Object {}) => {}
        // `false` or `null`, without a reason.
        Err(Error::JsonError(_)) if parse_answer(resp) == Ok(false) => {
            return Err(Error::Pool {
                code: -1,
                message: Default::default(),
                detail: None,
            })
        }
        Err(e) => return Err(e),
    }

    // Every value is read on its own. Pools write them in other types than BIP 310
    // has, and one that cannot be read must not cost the others, nor the session.
    macro_rules! value {
        ($key:literal, $type:ty) => {{
            #[derive(Deserialize)]
            struct Value<T> {
                #[serde(rename = $key)]
                value: Option<T>,
            }
            parse_response::<Value<$type>>(resp).map(|value| value.value)
        }};
    }
    // An extension is granted with `true`, and refused with `false` or with a text
    // that tells what is wrong.
    macro_rules! granted {
        ($extension:literal) => {
            value!($extension, bool) == Ok(Some(true))
        };
    }
    macro_rules! info {
        ($key:literal) => {
            value!($key, EscapedStr).ok().flatten().map(text::<32>)
        };
    }

    Ok(Extensions {
        version_rolling: if granted!("version-rolling") {
            Some(VersionRolling {
                // The one value that has to be right: with other bits than the pool
                // means, it refuses every share.
                mask: match value!("version-rolling.mask", &str)? {
                    Some(mask) => Some(u32::from_be_bytes(hex_decode_array(mask.as_bytes())?)),
                    None => None,
                },
                min_bit_count: value!("version-rolling.min-bit-count", u8).unwrap_or(None),
            })
        } else {
            None
        },
        minimum_difficulty: if granted!("minimum-difficulty") {
            match value!("minimum-difficulty.value", u32) {
                Ok(value) => value.or(minimum_difficulty),
                Err(_) => None,
            }
        } else {
            None
        },
        subscribe_extranonce: granted!("subscribe-extranonce").then_some(()),
        info: granted!("info").then(|| Info {
            connection_url: info!("info.connection-url"),
            hw_version: info!("info.hw-version"),
            sw_version: info!("info.sw-version"),
            hw_id: info!("info.hw-id"),
        }),
    })
}

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ConnectResp {
    pub extranonce1: tvec!(u8, 8),
    pub extranonce2_size: usize,
}

/// Check and decode the two values that make the extranonces: extranonce1 in hex,
/// and the size of extranonce2 in bytes.
pub(super) fn decode_extranonces(
    extranonce1_hex: &str,
    extranonce2_size: usize,
) -> Result<ConnectResp> {
    // The pool picks this count and it later sizes the extranonce2 buffer.
    check_max(
        Field::Extranonce2Size,
        extranonce2_size,
        EXTRANONCE2_SIZE_MAX,
    )?;

    Ok(ConnectResp {
        extranonce1: {
            #[cfg(feature = "alloc")]
            let mut v = vec![0; extranonce1_hex.len() / 2];
            #[cfg(not(feature = "alloc"))]
            let mut v = Vec::new();
            #[cfg(not(feature = "alloc"))]
            v.resize(extranonce1_hex.len() / 2, 0)
                .map_err(|_| Error::VecFull)?;
            hex_decode(extranonce1_hex.as_bytes(), v.as_mut_slice())?;
            v
        },
        extranonce2_size,
    })
}

pub(crate) fn parse_connect(resp: &[u8]) -> Result<ConnectResp> {
    #[derive(Debug, Deserialize)]
    struct ConnectRespRaw(
        // Subscriptions details - 2-tuple with name of subscribed notification and subscription ID. Theoretically it may be used for unsubscribing, but obviously miners won't use it.
        // Pools write them in several shapes, and there can be any number of them.
        IgnoredAny,
        // Extranonce1 - Hex-encoded, per-connection unique string which will be used for coinbase serialization later. Keep it safe!
        tstring!(16),
        // Extranonce2_size - Represents expected length of extranonce2 which will be generated by the miner.
        usize,
    );

    let raw: ConnectRespRaw = parse_response(resp)?;
    decode_extranonces(&raw.1, raw.2)
}

/// The answer to a request that is either granted or not. Only `true` grants it:
/// `null` without an error is a refusal like `false`.
fn parse_answer(resp: &[u8]) -> Result<bool> {
    #[derive(Deserialize)]
    struct Answer {
        // Not a plain `Option`, which would take a missing key for `null`.
        #[serde(deserialize_with = "Option::deserialize")]
        result: Option<bool>,
    }

    match parse_response(resp) {
        Err(Error::JsonError(e)) => serde_json_core::from_slice::<Answer>(resp)
            .map(|(answer, _)| answer.result == Some(true))
            .map_err(|_| e.into()),
        answer => answer,
    }
}

pub(crate) fn parse_authorize(resp: &[u8]) -> Result<bool> {
    parse_answer(resp)
}

#[cfg(feature = "suggest-difficulty-request")]
pub(crate) fn parse_suggest_difficulty(resp: &[u8]) -> Result<bool> {
    serde_json_core::from_slice::<Response<bool>>(resp)?
        .0
        .payload
}

pub(crate) fn parse_submit(resp: &[u8]) -> Result<bool> {
    #[derive(Deserialize)]
    struct RejectReason<'a> {
        #[serde(borrow, rename = "reject-reason")]
        text: Option<EscapedStr<'a>>,
    }

    if parse_answer(resp)? {
        return Ok(true);
    }
    // ckpool has the reason in a key of its own, and `null` as the error.
    match serde_json_core::from_slice::<RejectReason>(resp) {
        Ok((RejectReason { text: Some(reason) }, _)) => Err(Error::Pool {
            code: -1,
            message: text::<32>(reason),
            detail: None,
        }),
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(feature = "alloc"))]
    use core::str::FromStr;
    #[cfg(not(feature = "alloc"))]
    use heapless::Vec;

    use super::*;

    extern crate std;

    #[test]
    fn test_parse_id() {
        let resp = br#"{"id": 1, "result": [ [ ["mining.set_difficulty", "b4b6693b72a50c7116db18d6497cac52"], ["mining.notify", "ae6812eb4cd7735a302a8a9dd95cf71f"]], "08000002", 4], "error": null}"#;
        assert_eq!(parse_id(resp), Ok(Some(1)));

        let resp =
            br#"{"error":null,"id":2,"result":[[["mining.notify","e26e1928"]],"e26e1928",4]}"#;
        assert_eq!(parse_id(resp), Ok(Some(2)));

        let resp = br#"{ "id": null, "method": "mining.set_difficulty", "params": [2]}"#;
        assert_eq!(parse_id(resp), Ok(None));

        let resp = br#"{"id":"7","result":true,"error":null}"#;
        assert_eq!(parse_id(resp), Ok(Some(7)));

        // Without a method it is a response, which has to say what it answers.
        for id in [r#""ab""#, r#""""#, "-1", "[1]"] {
            let resp = std::format!(r#"{{"id":{id},"result":true,"error":null}}"#);
            assert_eq!(
                parse_id(resp.as_bytes()).map_err(|e| matches!(e, Error::JsonError(_))),
                Err(true),
                "{id}"
            );
        }

        // With a method it is a notification, whatever the id is.
        for id in ["1", r#""1""#, r#""ab""#, "[1]"] {
            let resp =
                std::format!(r#"{{"id":{id},"method":"mining.set_difficulty","params":[2]}}"#);
            assert_eq!(parse_id(resp.as_bytes()), Ok(None), "{id}");
        }
    }

    #[test]
    fn test_parse_configure() {
        let resp = br#"{"error": null,"id": 1,"result": {"version-rolling": true,"version-rolling.mask": "18000000","minimum-difficulty": true}}"#;
        assert_eq!(
            parse_configure(resp, Some(256)),
            Ok(Extensions {
                version_rolling: Some(VersionRolling {
                    mask: Some(0x1800_0000),
                    min_bit_count: None
                }),
                minimum_difficulty: Some(256),
                subscribe_extranonce: None,
                info: None,
            })
        );
    }

    /// BIP 310: an extension is granted with `true`, and refused with `false` or
    /// with a text. The text used to make the whole response unreadable.
    #[test]
    fn test_refused_extensions() {
        for refused in ["false", r#""not supported""#, "null"] {
            let resp = std::format!(
                r#"{{"id":1,"error":null,"result":{{"version-rolling":{refused},"version-rolling.mask":"1fffe000","minimum-difficulty":true,"minimum-difficulty.value":512,"subscribe-extranonce":{refused},"info":{refused}}}}}"#
            );
            assert_eq!(
                parse_configure(resp.as_bytes(), None),
                Ok(Extensions {
                    version_rolling: None,
                    minimum_difficulty: Some(512),
                    subscribe_extranonce: None,
                    info: None,
                }),
                "{refused}"
            );
        }
        // The other way round.
        let resp = br#"{"id":1,"error":null,"result":{"minimum-difficulty":"no","version-rolling":true,"version-rolling.mask":"1fffe000","subscribe-extranonce":true}}"#;
        assert_eq!(
            parse_configure(resp, Some(256)),
            Ok(Extensions {
                version_rolling: Some(VersionRolling {
                    mask: Some(0x1fff_e000),
                    min_bit_count: None,
                }),
                minimum_difficulty: None,
                subscribe_extranonce: Some(()),
                info: None,
            })
        );
    }

    /// A value of no use to the client, or of an extension that is refused, used to
    /// make the whole response unreadable. The login ended there.
    #[test]
    fn test_configure_values_in_other_types() {
        let parse = |result: &str| {
            let resp = std::format!(r#"{{"id":1,"result":{{{result}}},"error":null}}"#);
            parse_configure(resp.as_bytes(), Some(256))
        };
        for values in [
            r#""version-rolling.min-bit-count":"00000002""#,
            r#""version-rolling.min-bit-count":300"#,
            r#""version-rolling.min-bit-count":null"#,
            r#""minimum-difficulty":true,"minimum-difficulty.value":0.5"#,
            r#""minimum-difficulty":true,"minimum-difficulty.value":"512""#,
            r#""minimum-difficulty":false,"minimum-difficulty.value":"no""#,
            r#""info":"no","info.hw-id":7"#,
        ] {
            assert_eq!(
                parse(&std::format!(
                    r#""version-rolling":true,"version-rolling.mask":"1fffe000",{values}"#
                )),
                Ok(Extensions {
                    version_rolling: Some(VersionRolling {
                        mask: Some(0x1fff_e000),
                        min_bit_count: None,
                    }),
                    ..Default::default()
                }),
                "{values}"
            );
        }

        for mask in [r#""not hex""#, r#""""#, r#""0""#, "0", "null"] {
            for refused in ["false", r#""not supported""#] {
                assert_eq!(
                    parse(&std::format!(
                        r#""version-rolling":{refused},"version-rolling.mask":{mask}"#
                    )),
                    Ok(Extensions::default()),
                    "{refused} {mask}"
                );
            }
        }
        // The mask of a granted extension has to be one.
        for mask in [r#""not hex""#, r#""""#, r#""1fffe0""#, "0"] {
            assert!(
                parse(&std::format!(
                    r#""version-rolling":true,"version-rolling.mask":{mask}"#
                ))
                .is_err(),
                "{mask}"
            );
        }

        // Longer than the `heapless` capacity: cut, like other texts of the pool.
        let url = "stratum+tcp://a.pool.with.a.long.name.example.com:3333";
        let info = parse(&std::format!(
            r#""info":true,"info.connection-url":"{url}","info.hw-version":"a\/b""#
        ))
        .unwrap()
        .info
        .unwrap();
        assert!(url.starts_with(info.connection_url.unwrap().as_str()));
        assert_eq!(info.hw_version.unwrap().as_str(), "a/b");
    }

    /// Without a reason it is still a refusal, and not an unreadable response.
    #[test]
    fn test_configure_refused_without_a_reason() {
        for answer in [
            r#""result":false,"error":null"#,
            r#""result":null,"error":null"#,
            r#""result":false"#,
        ] {
            let resp = std::format!(r#"{{"id":1,{answer}}}"#);
            assert_eq!(
                parse_configure(resp.as_bytes(), None),
                Err(Error::Pool {
                    code: -1,
                    message: hstring!(32, ""),
                    detail: None,
                }),
                "{answer}"
            );
        }
        for answer in [r#""result":true"#, r#""result":[]"#, r#""x":1"#] {
            let resp = std::format!(r#"{{"id":1,{answer}}}"#);
            assert!(
                matches!(
                    parse_configure(resp.as_bytes(), None),
                    Err(Error::JsonError(_))
                ),
                "{answer}"
            );
        }
    }

    #[test]
    fn test_parse_connect() {
        let resp = br#"{"id": 1, "result": [ [ ["mining.set_difficulty", "b4b6693b72a50c7116db18d6497cac52"], ["mining.notify", "ae6812eb4cd7735a302a8a9dd95cf71f"]], "08000002", 4], "error": null}"#;
        #[cfg(feature = "alloc")]
        let extranonce1 = vec![0x08, 0x00, 0x00, 0x02];
        #[cfg(not(feature = "alloc"))]
        let extranonce1 = {
            let mut extranonce1 = Vec::new();
            extranonce1
                .extend_from_slice(&[0x08, 0x00, 0x00, 0x02])
                .unwrap();
            extranonce1
        };
        assert_eq!(
            parse_connect(resp),
            Ok(ConnectResp {
                extranonce1,
                extranonce2_size: 4,
            })
        );

        let resp = br#"{"id":2,"result":[[["mining.set_difficulty","1"],["mining.notify","1"]],"00",6],"error":null}"#;
        assert_eq!(
            parse_connect(resp),
            Ok(ConnectResp {
                extranonce1: hvec!(u8, 8, [0x00]),
                extranonce2_size: 6,
            })
        );

        let resp =
            br#"{"id":2,"error":null,"result":[[["mining.notify","e26e1928"]],"e26e1928",4]}"#;
        assert_eq!(
            parse_connect(resp),
            Ok(ConnectResp {
                extranonce1: hvec!(u8, 8, [0xe2, 0x6e, 0x19, 0x28]),
                extranonce2_size: 4,
            })
        );

        let resp = br#"{"id": 10, "result": null, "error": [20, "Other/Unknown", null]}"#;
        assert_eq!(
            parse_connect(resp),
            Err(Error::Pool {
                code: 20,
                message: hstring!(32, "Other/Unknown"),
                detail: None
            })
        );
    }

    /// What the pool says about its subscriptions has no use for the miner, so it
    /// must not keep the response from being read.
    #[test]
    fn test_subscriptions_in_all_shapes() {
        for subscriptions in [
            "[]",
            "null",
            // p2pool: one flat pair
            r#"["mining.notify","ae6812eb4cd7735a302a8a9dd95cf71f"]"#,
            r#"[["mining.set_difficulty","1"],["mining.notify","1"],["mining.set_version_mask","1"]]"#,
            r#"[["mining.notify","0123456789012345678901234567890123456789012345678901234567890123"]]"#,
        ] {
            let resp = std::format!(r#"{{"id":2,"result":[{subscriptions},"08",8],"error":null}}"#);
            assert_eq!(
                parse_connect(resp.as_bytes()),
                Ok(ConnectResp {
                    extranonce1: hvec!(u8, 8, [0x08]),
                    extranonce2_size: 8,
                }),
                "{subscriptions}"
            );
        }
    }

    /// Not every pool sends the three elements `[code, "message", detail]`. The
    /// response used to be unreadable then, and the share it was for not counted.
    #[test]
    fn test_errors_in_all_shapes() {
        let parse = |error: &str| {
            parse_submit(std::format!(r#"{{"id":4,"result":null,"error":{error}}}"#).as_bytes())
        };
        let pool = |code, message: &str| {
            Err(Error::Pool {
                code,
                message: hstring!(32, message),
                detail: None,
            })
        };
        for error in [
            r#"[21,"Job not found"]"#,
            r#"[21,"Job not found",{"trace":[]}]"#,
            r#"[21,"Job not found",null,1]"#,
            r#"{"code":21,"message":"Job not found","data":{"a":[1]}}"#,
            r#"{"message":"Job not found","code":21}"#,
        ] {
            assert_eq!(parse(error), pool(21, "Job not found"), "{error}");
        }
        assert_eq!(parse(r#""Job not found""#), pool(-1, "Job not found"));
        assert_eq!(
            parse(r#"[null,"Job not found"]"#),
            pool(-1, "Job not found")
        );
        assert_eq!(parse("[21]"), pool(21, ""));
        // Nothing that says what is wrong.
        for error in ["[]", "{}", r#""""#, "7", "false"] {
            assert_eq!(parse(error), Ok(false), "{error}");
        }
    }

    #[test]
    fn test_parse_answer() {
        for (answer, granted) in [
            (r#""result":true"#, true),
            (r#""result":true,"error":[]"#, true),
            (r#""result":true,"error":false"#, true),
            (r#""result":false,"error":null"#, false),
            (r#""result":null,"error":null"#, false),
            (r#""result":null"#, false),
        ] {
            let resp = std::format!(r#"{{"id":4,{answer}}}"#);
            assert_eq!(parse_answer(resp.as_bytes()), Ok(granted), "{answer}");
        }
        // Not an answer to such a request.
        for answer in [r#""x":1"#, r#""error":null"#, r#""result":"true""#] {
            let resp = std::format!(r#"{{"id":4,{answer}}}"#);
            assert!(parse_answer(resp.as_bytes()).is_err(), "{answer}");
        }
    }

    /// A text over the `heapless` capacity is cut.
    #[test]
    fn test_long_error() {
        let resp = br#"{"id":4,"result":null,"error":[23,"Low difficulty share of 0.0012345678 (the difficulty of this worker is 65536)","x"]}"#;
        let Err(Error::Pool {
            code,
            message,
            detail,
        }) = parse_submit(resp)
        else {
            panic!("not read");
        };
        assert_eq!((code, detail.as_deref()), (23, Some("x")));
        assert!(message.starts_with("Low difficulty share of 0.001234"));
    }

    /// Pools add fields of their own to a response. They used to fail the whole
    /// response: Mining-Dutch sends `difficulty` with every submit reply, so no
    /// share was ever counted there.
    #[test]
    fn test_unknown_keys_are_ignored() {
        // Mining-Dutch
        let resp = br#"{"id":5,"result":true,"error":null,"difficulty":1000}"#;
        assert_eq!(parse_submit(resp), Ok(true));
        let resp =
            br#"{"id":5,"result":null,"error":[20,"ntime out of range",null],"difficulty":1000}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 20,
                message: hstring!(32, "ntime out of range"),
                detail: None
            })
        );

        let resp = br#"{"jsonrpc":"2.0","id":2,"result":true,"error":null}"#;
        assert_eq!(parse_authorize(resp), Ok(true));
        let resp = br#"{"id":1,"error":null,"jsonrpc":"2.0","result":[[["mining.notify","1"]],"e26e1928",4]}"#;
        assert_eq!(parse_connect(resp).unwrap().extranonce2_size, 4);

        // Whatever the value is, and wherever the key comes. The names of the
        // known keys have no meaning inside an ignored value.
        for value in [
            "null",
            "false",
            "-1.5e3",
            r#""a \"quoted\" } string""#,
            "[]",
            "{}",
            r#"[1,[2,{"id":9}],"]"]"#,
            r#"{"id":9,"result":false,"error":[1,"no",null]}"#,
        ] {
            for resp in [
                std::format!(r#"{{"x":{value},"id":5,"result":true,"error":null}}"#),
                std::format!(r#"{{"id":5,"x":{value},"result":true,"error":null}}"#),
                std::format!(r#"{{"id":5,"result":true,"error":null,"x":{value}}}"#),
            ] {
                assert_eq!(parse_submit(resp.as_bytes()), Ok(true), "{resp}");
            }
        }

        // An ignored key does not stand in for a missing result.
        assert!(parse_submit(br#"{"id":5,"difficulty":1000}"#).is_err());
    }

    /// Any serde error message over 64 bytes used to panic inside
    /// `serde-json-core`'s error formatting, enabled by its
    /// `custom-error-messages` feature. A result that is too short gets there:
    /// the message names the expected type.
    #[test]
    fn test_long_deserializer_error_does_not_panic() {
        let resp = br#"{"id":1,"error":null,"result":[]}"#;
        assert!(parse_connect(resp).is_err());
    }

    /// The pool picks `extranonce2_size`, and it drives a resize of the
    /// extranonce2 buffer, so anything over the buffer's capacity is refused
    /// at the parser rather than at the allocator.
    #[test]
    fn test_parse_connect_oversized_extranonce2_size() {
        let resp =
            br#"{"id":2,"error":null,"result":[[["mining.notify","e26e1928"]],"e26e1928",9]}"#;
        assert_eq!(
            parse_connect(resp),
            Err(Error::FieldTooLarge {
                field: Field::Extranonce2Size,
                max: EXTRANONCE2_SIZE_MAX,
                actual: 9,
            })
        );

        let resp = br#"{"id":2,"error":null,"result":[[["mining.notify","e26e1928"]],"e26e1928",18446744073709551615]}"#;
        assert_eq!(
            parse_connect(resp),
            Err(Error::FieldTooLarge {
                field: Field::Extranonce2Size,
                max: EXTRANONCE2_SIZE_MAX,
                actual: usize::MAX,
            })
        );
    }

    #[test]
    fn test_parse_authorize() {
        let resp = br#"{"id": 2, "result": true, "error": null}"#;
        assert_eq!(parse_authorize(resp), Ok(true));

        let resp = br#"{"id":3,"result":true,"error":null}"#;
        assert_eq!(parse_authorize(resp), Ok(true));

        let resp = br#"{"id": 10, "result": null, "error": [25, "Not subscribed", null]}"#;
        assert_eq!(
            parse_authorize(resp),
            Err(Error::Pool {
                code: 25,
                message: hstring!(32, "Not subscribed"),
                detail: None
            })
        );

        // Public-Pool
        let resp =
            br#"{"id":3,"result":null,"error":[20,"Authorization validation error",", slush"]}"#;
        assert_eq!(
            parse_authorize(resp),
            Err(Error::Pool {
                code: 20,
                message: hstring!(32, "Authorization validation error"),
                detail: Some(hstring!(32, ", slush")),
            })
        );

        // Braiins Pool
        let resp = br#"{"id":3,"result":false,"error":null}"#;
        assert_eq!(parse_authorize(resp), Ok(false));
    }

    #[test]
    fn test_parse_submit() {
        let resp = br#"{"id": 2, "result": true, "error": null}"#;
        assert_eq!(parse_submit(resp), Ok(true));

        // Public-Pool
        let resp = br#"{"id":5,"result":null,"error":[23,"Difficulty too low",""]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 23,
                message: hstring!(32, "Difficulty too low"),
                detail: Some(hstring!(32, ""))
            })
        );
        let resp = br#"{"id":84,"result":null,"error":[21,"Job not found",""]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 21,
                message: hstring!(32, "Job not found"),
                detail: Some(hstring!(32, ""))
            })
        );
        // Philon Proxy
        let resp = br#"{"error":[23,"Low difficulty share",null],"id":26,"result":false}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 23,
                message: hstring!(32, "Low difficulty share"),
                detail: None
            })
        );
        let resp = br#"{"error":[-32601,"Method not found",null],"id":1708966505,"result":false}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: -32601,
                message: hstring!(32, "Method not found"),
                detail: None
            })
        );
        // Braiins Pool
        let resp = br#"{"id":87,"result":null,"error":[30,"SInvalidJobId",null]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 30,
                message: hstring!(32, "SInvalidJobId"),
                detail: None
            })
        );
        let resp = br#"{"id":87,"result":null,"error":[33,"SInvalidVersion",null]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 33,
                message: hstring!(32, "SInvalidVersion"),
                detail: None
            })
        );
        let resp = br#"{"id":5,"result":null,"error":[34,"SInvalidTime",null]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 34,
                message: hstring!(32, "SInvalidTime"),
                detail: None
            })
        );
        let resp = br#"{"id":5,"result":null,"error":[35,"SInvalidExnSize",null]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 35,
                message: hstring!(32, "SInvalidExnSize"),
                detail: None
            })
        );
        let resp = br#"{"id":5,"result":null,"error":[38,"STooLowDiff",null]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 38,
                message: hstring!(32, "STooLowDiff"),
                detail: None
            })
        );
        // CK Pool
        for resp in [
            &br#"{"reject-reason":"Stale","result":false,"error":null,"id":25}"#[..],
            br#"{"id":25,"result":false,"error":null,"reject-reason":"Stale"}"#,
        ] {
            assert_eq!(
                parse_submit(resp),
                Err(Error::Pool {
                    code: -1,
                    message: hstring!(32, "Stale"),
                    detail: None
                })
            );
        }
        let resp = br#"{"id":25,"result":true,"error":null,"reject-reason":null}"#;
        assert_eq!(parse_submit(resp), Ok(true));
        let resp = br#"{"id":5,"result":null,"error":[39,"SStaleJobNoSub",null]}"#;
        assert_eq!(
            parse_submit(resp),
            Err(Error::Pool {
                code: 39,
                message: hstring!(32, "SStaleJobNoSub"),
                detail: None
            })
        );
    }
}
