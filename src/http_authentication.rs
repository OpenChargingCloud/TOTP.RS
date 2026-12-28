/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/Vanaheimr/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! The `Authorization: TOTP` scheme of the TOTP HTTP authentication
//! specification (totp-http-authentication.md, section 5): RFC 9110 auth-params,
//!
//! ```text
//! TOTP login="<b64>", totp="<b64>"
//! ```
//!
//! Whether the token is bound to the TLS session is not part of the header: the
//! login's configuration says so, on both sides. `tlscb`, the binding flag of
//! earlier drafts, is ignored like any other unknown parameter.
//!
//! Where the specification leaves a detail open, this follows TOTP.ts and the
//! C# `HTTPTOTPAuthentication` in Vanaheimr Hermod, so that all parsers accept
//! and reject the same headers.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroize;

use crate::error::AuthorizationError;
use crate::whitespace::{contains_ambiguous_whitespace, trim};

/// The credentials of an `Authorization: TOTP` header.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpCredentials {
    /// The name under which the verifier looks up the TOTP configuration: a
    /// role, not necessarily a person.
    pub login: String,
    /// The time-based one-time password.
    pub totp: String,
}

/// Without the token: it is a credential while it lasts.
impl fmt::Debug for TotpCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCredentials")
            .field("login", &self.login)
            .field("totp", &"<redacted>")
            .finish()
    }
}

/// Wipe the token from memory on demand (or via `zeroize::Zeroizing`).
impl Zeroize for TotpCredentials {
    fn zeroize(&mut self) {
        self.totp.zeroize();
    }
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn to_base64(bytes: &[u8]) -> String {
    let mut base64 = String::with_capacity(bytes.len().div_ceil(3) * 4);

    for chunk in bytes.chunks(3) {
        let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let bits = byte(0) << 16 | byte(1) << 8 | byte(2);

        for i in 0..4 {
            base64.push(if i <= chunk.len() {
                char::from(BASE64_ALPHABET[(bits >> (18 - 6 * i) & 0x3F) as usize])
            } else {
                '='
            });
        }
    }

    base64
}

/// RFC 4648 section 4, padded - or unpadded, which the specification makes
/// recipients accept for values sent in token form. Empty is not Base64 here:
/// neither a login nor a token may be empty.
fn from_base64(base64: &str) -> Option<Vec<u8>> {
    let data = base64
        .strip_suffix("==")
        .or_else(|| base64.strip_suffix('='))
        .unwrap_or(base64);

    if data.is_empty()
        || data.len() % 4 == 1
        || (data.len() != base64.len() && !base64.len().is_multiple_of(4))
    {
        return None;
    }

    let mut bytes = Vec::with_capacity(data.len() * 3 / 4);
    let mut buffer = 0_u32;
    let mut bits = 0;

    for character in data.bytes() {
        let value = match character {
            b'A'..=b'Z' => character - b'A',
            b'a'..=b'z' => character - b'a' + 26,
            b'0'..=b'9' => character - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };

        buffer = buffer << 6 | u32::from(value);
        bits += 6;

        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits & 0xFF) as u8);
        }
    }

    // What is left of the last character encodes nothing and has to be zero, so
    // that a value has one encoding: RFC 4648 section 3.5 leaves the check to
    // the decoder, the specification demands it.
    if buffer & ((1 << bits) - 1) != 0 {
        return None;
    }

    Some(bytes)
}

fn from_base64_utf8(base64: &str) -> Option<String> {
    String::from_utf8(from_base64(base64)?).ok()
}

const OWS: [char; 2] = [' ', '\t'];

/// RFC 9110 section 5.6.2 token character (`tchar`).
fn is_tchar(character: char) -> bool {
    character.is_ascii_alphanumeric()
        || matches!(
            character,
            '!' | '#'
                | '$'
                | '%'
                | '&'
                | '\''
                | '*'
                | '+'
                | '-'
                | '.'
                | '^'
                | '_'
                | '`'
                | '|'
                | '~'
        )
}

fn split_token(text: &str) -> (&str, &str) {
    let end = text.find(|c| !is_tchar(c)).unwrap_or(text.len());
    text.split_at(end)
}

/// A comma-separated list of auth-params (RFC 9110 section 11.2): names are
/// case-insensitive `1*tchar` tokens, values are `1*tchar` tokens or quoted
/// strings with quoted-pair unescaping. Duplicates, empty elements and
/// trailing commas fail closed.
fn parse_auth_params(text: &str) -> Result<Vec<(String, String)>, AuthorizationError> {
    let mut parameters: Vec<(String, String)> = Vec::new();
    let mut rest = text.trim_start_matches(OWS);

    if rest.is_empty() {
        return Err(AuthorizationError::MissingParameterName);
    }

    loop {
        let (name, after_name) = split_token(rest);

        if name.is_empty() {
            return Err(AuthorizationError::MissingParameterName);
        }

        rest = after_name
            .trim_start_matches(OWS)
            .strip_prefix('=')
            .ok_or(AuthorizationError::MissingParameterValue)?
            .trim_start_matches(OWS);

        let value = if let Some(quoted) = rest.strip_prefix('"') {
            let (value, after_value) =
                unquote(quoted).ok_or(AuthorizationError::UnterminatedParameterValue)?;
            rest = after_value;
            value
        } else {
            let (value, after_value) = split_token(rest);

            if value.is_empty() {
                return Err(AuthorizationError::MissingParameterValue);
            }

            rest = after_value;
            value.to_owned()
        };

        if parameters
            .iter()
            .any(|(known, _)| known.eq_ignore_ascii_case(name))
        {
            return Err(AuthorizationError::DuplicateParameter);
        }

        parameters.push((name.to_owned(), value));
        rest = rest.trim_start_matches(OWS);

        if rest.is_empty() {
            break;
        }

        rest = rest
            .strip_prefix(',')
            .ok_or(AuthorizationError::MissingComma)?
            .trim_start_matches(OWS);

        if rest.is_empty() {
            return Err(AuthorizationError::MissingParameterName);
        }
    }

    Ok(parameters)
}

/// The value of a quoted string whose opening quote is already gone, and what
/// follows its closing quote - or `None` when it has none.
fn unquote(text: &str) -> Option<(String, &str)> {
    let mut value = String::new();
    let mut characters = text.chars();

    while let Some(character) = characters.next() {
        match character {
            '"' => return Some((value, characters.as_str())),
            '\\' => value.push(characters.next()?),
            _ => value.push(character),
        }
    }

    None
}

/// Builds the canonical value of an `Authorization: TOTP` header: login and
/// token as quoted Base64 strings of their UTF-8 encoding. A bound token
/// travels exactly like a raw one. Whitespace around the login is trimmed.
///
/// ```
/// use open_charging_cloud_totp::format_totp_authorization;
///
/// assert_eq!(
///     format_totp_authorization("chargingstation-0001", "CN63y502maVh")?,
///     r#"TOTP login="Y2hhcmdpbmdzdGF0aW9uLTAwMDE=", totp="Q042M3k1MDJtYVZo""#
/// );
/// # Ok::<(), open_charging_cloud_totp::AuthorizationError>(())
/// ```
///
/// # Errors
///
/// When the login or the token is empty, or the login contains U+0085 or U+FEFF
/// (a byte order mark), which only some languages take for whitespace.
pub fn format_totp_authorization(login: &str, totp: &str) -> Result<String, AuthorizationError> {
    let login = trim(login);

    if login.is_empty() {
        return Err(AuthorizationError::EmptyLogin);
    }

    if contains_ambiguous_whitespace(login) {
        return Err(AuthorizationError::AmbiguousWhitespaceInLogin);
    }

    if totp.is_empty() {
        return Err(AuthorizationError::EmptyTotp);
    }

    Ok(format!(
        r#"TOTP login="{}", totp="{}""#,
        to_base64(login.as_bytes()),
        to_base64(totp.as_bytes())
    ))
}

/// Parses the value of an `Authorization: TOTP` header. Scheme and parameter
/// names are case-insensitive, parameters are unordered, and unknown
/// parameters - `tlscb` of earlier drafts among them - are ignored.
///
/// It verifies nothing: that is up to whoever knows the login's configuration.
///
/// # Errors
///
/// On everything the specification calls malformed: another scheme, a missing
/// or empty login or totp, a login that contains U+0085 or U+FEFF, invalid
/// Base64 or UTF-8, and duplicate parameters.
pub fn parse_totp_authorization(header: &str) -> Result<TotpCredentials, AuthorizationError> {
    let (scheme, auth_params) = header
        .trim_matches(OWS)
        .split_once(OWS)
        .ok_or(AuthorizationError::NotTotp)?;

    if !scheme.eq_ignore_ascii_case("totp") {
        return Err(AuthorizationError::NotTotp);
    }

    let parameters = parse_auth_params(auth_params)?;
    let value_of = |name: &str| {
        parameters
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    };

    let login = value_of("login").ok_or(AuthorizationError::MissingLogin)?;
    let totp = value_of("totp").ok_or(AuthorizationError::MissingTotp)?;

    let login = from_base64_utf8(login)
        .map(|login| trim(&login).to_owned())
        .filter(|login| !login.is_empty())
        .ok_or(AuthorizationError::InvalidLogin)?;

    if contains_ambiguous_whitespace(&login) {
        return Err(AuthorizationError::AmbiguousWhitespaceInLogin);
    }

    let totp = from_base64_utf8(totp).ok_or(AuthorizationError::InvalidTotp)?;

    Ok(TotpCredentials { login, totp })
}
