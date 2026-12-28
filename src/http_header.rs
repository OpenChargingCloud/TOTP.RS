/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/Vanaheimr/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! The standalone `TOTP` HTTP request header (`totp-http-authentication.md`,
//! section 6):
//!
//! ```text
//! TOTP: <0|1> <token>
//! ```

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use core::fmt;

use zeroize::Zeroize;

use crate::error::TotpHeaderError;

const OWS: [char; 2] = [' ', '\t'];

/// The type digit of a standalone `TOTP` HTTP request header (section 6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TotpHeaderType {
    /// `0` — a raw token (token format spec section 4).
    Raw = 0,
    /// `1` — a token bound to the TLS v1.3 session (token format spec section 6).
    TlsChannelBinding = 1,
}

impl TotpHeaderType {
    /// The wire digit: `'0'` or `'1'`.
    #[must_use]
    pub const fn as_char(self) -> char {
        match self {
            Self::Raw => '0',
            Self::TlsChannelBinding => '1',
        }
    }
}

/// A parsed standalone `TOTP` HTTP request header value.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpHeader {
    /// Whether the token is raw (`0`) or TLS channel-bound (`1`).
    pub header_type: TotpHeaderType,
    /// The token value (`1*VCHAR`, visible ASCII `0x21..=0x7E`).
    pub value: String,
}

/// Without the token: it is a credential while it lasts.
impl fmt::Debug for TotpHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpHeader")
            .field("header_type", &self.header_type)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// Wipe the token from memory on demand (or via `zeroize::Zeroizing`).
impl Zeroize for TotpHeader {
    fn zeroize(&mut self) {
        self.value.zeroize();
    }
}

fn is_vchar_string(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

/// Formats a standalone `TOTP` HTTP request header value (`0 <token>` or
/// `1 <token>`, section 6.1).
///
/// # Errors
///
/// When `value` is empty or contains any byte outside visible ASCII (`0x21..=0x7E`).
pub fn format_totp_header(
    header_type: TotpHeaderType,
    value: &str,
) -> Result<String, TotpHeaderError> {
    if !is_vchar_string(value) {
        return Err(TotpHeaderError::InvalidValue);
    }

    Ok(format!("{} {value}", header_type.as_char()))
}

/// Parses a standalone `TOTP` HTTP request header value (section 6.1).
///
/// Trims surrounding HTTP OWS (`SP` and `HTAB`) only, requires leading `'0'`
/// or `'1'`, a single ASCII space (`0x20`), and a non-empty `1*VCHAR` token.
///
/// # Errors
///
/// On anything outside the section 6.1 grammar.
pub fn parse_totp_header(header: &str) -> Result<TotpHeader, TotpHeaderError> {
    let text = header.trim_matches(OWS);

    if text.len() < 3 {
        return Err(TotpHeaderError::TooShort);
    }

    let bytes = text.as_bytes();
    let header_type = match bytes[0] {
        b'0' => TotpHeaderType::Raw,
        b'1' => TotpHeaderType::TlsChannelBinding,
        _ => return Err(TotpHeaderError::InvalidType),
    };

    if bytes[1] != b' ' {
        return Err(TotpHeaderError::MissingSpace);
    }

    let value = &text[2..];
    if !is_vchar_string(value) {
        return Err(TotpHeaderError::InvalidValue);
    }

    Ok(TotpHeader {
        header_type,
        value: value.to_owned(),
    })
}
