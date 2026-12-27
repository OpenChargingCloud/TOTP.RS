/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/OpenChargingCloud/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Whitespace as section 3 of the token format specification lists it.
//!
//! Not `str::trim()` and `char::is_whitespace()`: like C#, those take U+0085
//! for whitespace and U+FEFF for a character like any other, while JavaScript
//! has it the other way round. One shared secret yielded different tokens.

/// Trimmed from both ends of a shared secret, of an alphabet and of a login.
const WHITESPACE: [char; 24] = [
    '\u{0009}', '\u{000A}', '\u{000B}', '\u{000C}', '\u{000D}', '\u{0020}', '\u{00A0}', '\u{1680}',
    '\u{2000}', '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}', '\u{2005}', '\u{2006}', '\u{2007}',
    '\u{2008}', '\u{2009}', '\u{200A}', '\u{2028}', '\u{2029}', '\u{202F}', '\u{205F}', '\u{3000}',
];

/// Whitespace to some languages and an ordinary character to others: the next
/// line character and the byte order mark. Never trimmed, but rejected
/// wherever they stand.
const AMBIGUOUS_WHITESPACE: [char; 2] = ['\u{0085}', '\u{FEFF}'];

pub(crate) fn trim(text: &str) -> &str {
    text.trim_matches(WHITESPACE)
}

pub(crate) fn contains_whitespace(text: &str) -> bool {
    text.contains(WHITESPACE) || contains_ambiguous_whitespace(text)
}

pub(crate) fn contains_ambiguous_whitespace(text: &str) -> bool {
    text.contains(AMBIGUOUS_WHITESPACE)
}
