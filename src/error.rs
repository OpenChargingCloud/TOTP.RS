/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/Vanaheimr/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

use alloc::string::String;
use core::fmt;

/// Why no tokens were generated. The messages are those of section 5 of the
/// token format specification, shared by all implementations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TotpError {
    /// The shared secret is empty, or nothing but whitespace.
    EmptySharedSecret,
    /// The shared secret contains whitespace, U+0085 or U+FEFF.
    WhitespaceInSharedSecret,
    /// The shared secret has fewer than 16 characters (UTF-16 code units).
    SharedSecretTooShort,
    /// The validity time is zero, or not a whole number of seconds.
    InvalidValidityTime,
    /// The token length is not within 4 and 255 characters.
    InvalidTotpLength,
    /// The timestamp lies before the Unix epoch.
    InvalidTimestamp,
    /// The hash algorithm is not one of sha256, sha384, sha512, sha3-256, sha3-384 and sha3-512.
    UnknownHashAlgorithm,
    /// The alphabet is empty, or nothing but whitespace.
    EmptyAlphabet,
    /// The alphabet has fewer than 4 characters.
    AlphabetTooShort,
    /// The alphabet contains characters outside the Basic Multilingual Plane.
    AlphabetOutsideBmp,
    /// The alphabet contains a character more than once.
    DuplicateCharactersInAlphabet,
    /// The alphabet contains whitespace, U+0085 or U+FEFF.
    WhitespaceInAlphabet,
}

impl fmt::Display for TotpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptySharedSecret => "The given shared secret must not be null or empty!",
            Self::WhitespaceInSharedSecret => {
                "The given shared secret must not contain any whitespace characters!"
            }
            Self::SharedSecretTooShort => {
                "The length of the given shared secret must be at least 16 characters!"
            }
            Self::InvalidValidityTime => {
                "The validity time must be a positive integer number of seconds!"
            }
            Self::InvalidTotpLength => {
                "The expected length of the TOTP must be between 4 and 255 characters!"
            }
            Self::InvalidTimestamp => {
                "The timestamp must be a non-negative Unix timestamp in milliseconds!"
            }
            Self::UnknownHashAlgorithm => {
                "The hash algorithm must be one of: sha256, sha384, sha512, sha3-256, sha3-384, sha3-512!"
            }
            Self::EmptyAlphabet => "The given alphabet must not be null or empty!",
            Self::AlphabetTooShort => "The given alphabet must contain at least 4 characters!",
            Self::AlphabetOutsideBmp => {
                "The given alphabet must not contain any characters outside the Basic Multilingual Plane!"
            }
            Self::DuplicateCharactersInAlphabet => {
                "The given alphabet must not contain duplicate characters!"
            }
            Self::WhitespaceInAlphabet => {
                "The given alphabet must not contain any whitespace characters!"
            }
        })
    }
}

impl core::error::Error for TotpError {}

/// Why an `Authorization: TOTP` header could not be built or is malformed.
///
/// No variant carries untrusted header input, a login or a token, so that an
/// error may be logged safely.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthorizationError {
    /// The login to be sent is empty, or nothing but whitespace.
    EmptyLogin,
    /// The login, sent or received, contains U+0085 or U+FEFF, which only some
    /// languages take for whitespace.
    AmbiguousWhitespaceInLogin,
    /// The token to be sent is empty.
    EmptyTotp,
    /// The header is one of another scheme, or has no credentials at all.
    NotTotp,
    /// An auth-param has no name.
    MissingParameterName,
    /// An auth-param has no value.
    MissingParameterValue,
    /// The quoted value of an auth-param has no closing quote.
    UnterminatedParameterValue,
    /// An auth-param occurs more than once. Which one would count is ambiguous,
    /// so neither does.
    DuplicateParameter,
    /// Two auth-params are not separated by a comma.
    MissingComma,
    /// The header has no login.
    MissingLogin,
    /// The header has no totp.
    MissingTotp,
    /// The login is not the Base64 of a non-empty UTF-8 text.
    InvalidLogin,
    /// The totp is not the Base64 of a non-empty UTF-8 text.
    InvalidTotp,
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyLogin => "The given login must not be null or empty!",
            Self::AmbiguousWhitespaceInLogin => {
                "The login must not contain U+0085 or U+FEFF!"
            }
            Self::EmptyTotp => "The given TOTP must not be null or empty!",
            Self::NotTotp => "The given header is not a TOTP authorization header!",
            Self::MissingParameterName => {
                "The TOTP authorization header contains an auth-param without a name!"
            }
            Self::MissingParameterValue => {
                "An auth-param of the TOTP authorization header has no value!"
            }
            Self::UnterminatedParameterValue => {
                "A quoted auth-param value of the TOTP authorization header is not terminated!"
            }
            Self::DuplicateParameter => {
                "The TOTP authorization header contains a duplicate auth-param!"
            }
            Self::MissingComma => {
                "The auth-params of the TOTP authorization header must be separated by commas!"
            }
            Self::MissingLogin => "The TOTP authorization header has no login!",
            Self::MissingTotp => "The TOTP authorization header has no totp!",
            Self::InvalidLogin => {
                "The login of the TOTP authorization header is not the Base64 of a non-empty UTF-8 text!"
            }
            Self::InvalidTotp => {
                "The totp of the TOTP authorization header is not the Base64 of a non-empty UTF-8 text!"
            }
        })
    }
}

impl core::error::Error for AuthorizationError {}

/// Why a standalone `TOTP` HTTP request header (`0 <token>` / `1 <token>`,
/// section 6.1) could not be built or is malformed.
///
/// No variant carries untrusted header input or a token, so that an error may
/// be logged safely.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TotpHeaderError {
    /// The header value is empty or shorter than 3 bytes.
    TooShort,
    /// The leading type digit is neither `0` nor `1`.
    InvalidType,
    /// The type digit is not followed by a single ASCII space (`0x20`).
    MissingSpace,
    /// The token value is empty or contains characters outside visible ASCII
    /// (`VCHAR`, `0x21..=0x7E`).
    InvalidValue,
}

impl fmt::Display for TotpHeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooShort => "The TOTP HTTP header value is empty or too short!",
            Self::InvalidType => "The TOTP HTTP header type must be 0 or 1!",
            Self::MissingSpace => {
                "The TOTP HTTP header must separate type and value with a single space!"
            }
            Self::InvalidValue => {
                "The TOTP HTTP header value must be a non-empty visible ASCII (VCHAR) string!"
            }
        })
    }
}

impl core::error::Error for TotpHeaderError {}

/// Why a TLS connection gave no keying material to bind tokens to.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlsExporterError {
    /// The connection is not TLS v1.3, or its handshake has not got that far.
    /// A verifier that cannot bind must reject a bound token, never verify it
    /// as a raw one.
    NotTls13,
    /// The TLS library refused, for the reason it gives.
    Export(String),
}

impl fmt::Display for TlsExporterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTls13 => f.write_str("TLS channel binding requires TLS v1.3!"),
            Self::Export(reason) => {
                write!(
                    f,
                    "The TLS exporter material could not be derived: {reason}"
                )
            }
        }
    }
}

impl core::error::Error for TlsExporterError {}
