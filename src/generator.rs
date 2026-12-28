/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/Vanaheimr/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Deref;
use core::str::FromStr;
use core::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Sha3_512};
use zeroize::Zeroize;

use crate::error::TotpError;
use crate::whitespace::{contains_whitespace, trim};

/// The default validity time of a token: 30 seconds.
pub const DEFAULT_VALIDITY_TIME: Duration = Duration::from_secs(30);

/// The default length of a token, in characters.
pub const DEFAULT_TOTP_LENGTH: u32 = 12;

/// The default alphabet: digits, lowercase letters, uppercase letters.
pub const DEFAULT_ALPHABET: &str = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// The hash algorithm of the HMAC. SHA-1 and MD5 are not part of the format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    /// HMAC-SHA256, the default and the one OCPP 2.1 uses.
    #[default]
    Sha256,
    /// HMAC-SHA384
    Sha384,
    /// HMAC-SHA512
    Sha512,
    /// HMAC-SHA3-256
    Sha3_256,
    /// HMAC-SHA3-384
    Sha3_384,
    /// HMAC-SHA3-512
    Sha3_512,
}

/// A stack-allocated HMAC digest (32, 48 or 64 bytes), wiped on drop so
/// intermediate digests do not linger on the heap or stack.
struct Digest {
    bytes: [u8; 64],
    len: usize,
}

impl Deref for Digest {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Drop for Digest {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl HashAlgorithm {
    /// The canonical name: `sha256`, `sha384`, `sha512`, `sha3-256`, `sha3-384` or `sha3-512`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
            Self::Sha3_256 => "sha3-256",
            Self::Sha3_384 => "sha3-384",
            Self::Sha3_512 => "sha3-512",
        }
    }

    fn hmac(self, key: &[u8], message: &[u8]) -> Digest {
        fn mac<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Digest {
            let mut mac =
                <M as KeyInit>::new_from_slice(key).expect("HMAC takes a key of any length");
            mac.update(message);
            let output = mac.finalize().into_bytes();
            let mut bytes = [0_u8; 64];
            bytes[..output.len()].copy_from_slice(&output);
            Digest {
                bytes,
                len: output.len(),
            }
        }

        match self {
            Self::Sha256 => mac::<Hmac<Sha256>>(key, message),
            Self::Sha384 => mac::<Hmac<Sha384>>(key, message),
            Self::Sha512 => mac::<Hmac<Sha512>>(key, message),
            Self::Sha3_256 => mac::<Hmac<Sha3_256>>(key, message),
            Self::Sha3_384 => mac::<Hmac<Sha3_384>>(key, message),
            Self::Sha3_512 => mac::<Hmac<Sha3_512>>(key, message),
        }
    }
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Takes the canonical names only.
impl FromStr for HashAlgorithm {
    type Err = TotpError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "sha256" => Ok(Self::Sha256),
            "sha384" => Ok(Self::Sha384),
            "sha512" => Ok(Self::Sha512),
            "sha3-256" => Ok(Self::Sha3_256),
            "sha3-384" => Ok(Self::Sha3_384),
            "sha3-512" => Ok(Self::Sha3_512),
            _ => Err(TotpError::UnknownHashAlgorithm),
        }
    }
}

/// A shared secret, and how tokens are made of it. Both ends have to agree on
/// every one of these: nothing of it is part of a token.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TotpOptions<'a> {
    shared_secret: &'a str,
    validity_time: Duration,
    totp_length: u32,
    alphabet: &'a str,
    hash_algorithm: HashAlgorithm,
    pub(crate) tls_exporter_material: &'a [u8],
    pub(crate) tls_channel_binding: bool,
}

impl<'a> TotpOptions<'a> {
    /// The given shared secret, and the default for everything else. At least
    /// 16 characters without whitespace; surrounding whitespace is trimmed.
    #[must_use]
    pub const fn new(shared_secret: &'a str) -> Self {
        Self {
            shared_secret,
            validity_time: DEFAULT_VALIDITY_TIME,
            totp_length: DEFAULT_TOTP_LENGTH,
            alphabet: DEFAULT_ALPHABET,
            hash_algorithm: HashAlgorithm::Sha256,
            tls_exporter_material: &[],
            tls_channel_binding: false,
        }
    }

    /// How long a token is the current one: a whole number of seconds.
    #[must_use]
    pub const fn validity_time(mut self, validity_time: Duration) -> Self {
        self.validity_time = validity_time;
        self
    }

    /// The length of a token, 4 to 255 characters. Beyond the length of the
    /// hash (32, 48 or 64) the characters repeat and add no security.
    #[must_use]
    pub const fn totp_length(mut self, totp_length: u32) -> Self {
        self.totp_length = totp_length;
        self
    }

    /// The characters a token is made of: at least 4, no duplicates, no
    /// whitespace, nothing outside the Basic Multilingual Plane.
    #[must_use]
    pub const fn alphabet(mut self, alphabet: &'a str) -> Self {
        self.alphabet = alphabet;
        self
    }

    /// The hash algorithm of the HMAC.
    #[must_use]
    pub const fn hash_algorithm(mut self, hash_algorithm: HashAlgorithm) -> Self {
        self.hash_algorithm = hash_algorithm;
        self
    }

    /// Binds the tokens to the TLS session this keying material was exported
    /// from: they are worthless on any other connection. Empty material means
    /// no binding.
    #[must_use]
    pub const fn tls_exporter_material(mut self, tls_exporter_material: &'a [u8]) -> Self {
        self.tls_exporter_material = tls_exporter_material;
        self
    }

    /// Whether the login takes tokens bound to the TLS session only. If so, a
    /// verifier accepts no token without
    /// [`tls_exporter_material`](Self::tls_exporter_material), instead of
    /// taking a raw one. Generating tokens does not look at it.
    #[must_use]
    pub const fn tls_channel_binding(mut self, tls_channel_binding: bool) -> Self {
        self.tls_channel_binding = tls_channel_binding;
        self
    }
}

/// Without the shared secret and the exporter material: options end up in logs.
impl fmt::Debug for TotpOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpOptions")
            .field("shared_secret", &"<redacted>")
            .field("validity_time", &self.validity_time)
            .field("totp_length", &self.totp_length)
            .field("alphabet", &self.alphabet)
            .field("hash_algorithm", &self.hash_algorithm)
            .field(
                "tls_exporter_material",
                &if self.tls_exporter_material.is_empty() {
                    "none"
                } else {
                    "<redacted>"
                },
            )
            .field("tls_channel_binding", &self.tls_channel_binding)
            .finish()
    }
}

/// The tokens of three adjacent time slots. A client sends `current`; a
/// verifier takes any of the three, which tolerates clocks that disagree by up
/// to one validity time.
#[derive(Clone, PartialEq, Eq)]
pub struct Totps {
    /// The token of the slot before.
    pub previous: String,
    /// The token of this slot.
    pub current: String,
    /// The token of the slot after.
    pub next: String,
    /// How long `current` stays the current token, in whole seconds from the
    /// floored timestamp.
    pub remaining_time: Duration,
    /// The Unix time, in seconds, at which `next` becomes the current token.
    pub end_time: u64,
}

/// Without the tokens: they are credentials while they last.
impl fmt::Debug for Totps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Totps")
            .field("remaining_time", &self.remaining_time)
            .field("end_time", &self.end_time)
            .finish_non_exhaustive()
    }
}

/// Wipe the derived tokens from memory on demand (or via `zeroize::Zeroizing`).
impl Zeroize for Totps {
    fn zeroize(&mut self) {
        self.previous.zeroize();
        self.current.zeroize();
        self.next.zeroize();
    }
}

/// The tokens of this moment, by the system clock.
///
/// # Errors
///
/// When an option is one section 5 of the token format specification rejects,
/// or the system clock stands before the Unix epoch.
#[cfg(feature = "std")]
pub fn generate_totps(options: &TotpOptions<'_>) -> Result<Totps, TotpError> {
    let unix_timestamp_millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|since_epoch| i64::try_from(since_epoch.as_millis()).ok())
        .unwrap_or(-1);

    generate_totps_at(options, unix_timestamp_millis)
}

/// The tokens of the given moment, a Unix timestamp in **milliseconds**.
///
/// # Errors
///
/// When an option is one section 5 of the token format specification rejects,
/// or the timestamp lies before the Unix epoch.
pub fn generate_totps_at(
    options: &TotpOptions<'_>,
    unix_timestamp_millis: i64,
) -> Result<Totps, TotpError> {
    let shared_secret = trim(options.shared_secret);
    let alphabet = trim(options.alphabet);
    let validity_time = options.validity_time.as_secs();

    if shared_secret.is_empty() {
        return Err(TotpError::EmptySharedSecret);
    }

    if contains_whitespace(shared_secret) {
        return Err(TotpError::WhitespaceInSharedSecret);
    }

    // Lengths count UTF-16 code units, the strings of C# and JavaScript.
    if shared_secret.encode_utf16().count() < 16 {
        return Err(TotpError::SharedSecretTooShort);
    }

    if validity_time == 0 || options.validity_time.subsec_nanos() != 0 {
        return Err(TotpError::InvalidValidityTime);
    }

    if !(4..=255).contains(&options.totp_length) {
        return Err(TotpError::InvalidTotpLength);
    }

    let unix_time =
        u64::try_from(unix_timestamp_millis).map_err(|_| TotpError::InvalidTimestamp)? / 1000;

    if alphabet.is_empty() {
        return Err(TotpError::EmptyAlphabet);
    }

    if alphabet.encode_utf16().count() < 4 {
        return Err(TotpError::AlphabetTooShort);
    }

    // C# and JavaScript would make tokens of the halves of such a character.
    if alphabet.chars().any(|character| character > '\u{FFFF}') {
        return Err(TotpError::AlphabetOutsideBmp);
    }

    let alphabet_characters: Vec<char> = alphabet.chars().collect();
    let mut sorted = alphabet_characters.clone();
    sorted.sort_unstable();

    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(TotpError::DuplicateCharactersInAlphabet);
    }

    if contains_whitespace(alphabet) {
        return Err(TotpError::WhitespaceInAlphabet);
    }

    let slot = unix_time / validity_time;
    let remaining_time = validity_time - unix_time % validity_time;
    let totp_of = |slot: u64| totp_of_slot(slot, shared_secret, &alphabet_characters, options);

    Ok(Totps {
        // Unsigned 64 bit with wraparound is part of the format: within the
        // first slot after the Unix epoch the previous one is 2^64 - 1.
        previous: totp_of(slot.wrapping_sub(1)),
        current: totp_of(slot),
        next: totp_of(slot.wrapping_add(1)),
        remaining_time: Duration::from_secs(remaining_time),
        end_time: unix_time + remaining_time,
    })
}

fn totp_of_slot(
    slot: u64,
    shared_secret: &str,
    alphabet: &[char],
    options: &TotpOptions<'_>,
) -> String {
    let hash_algorithm = options.hash_algorithm;
    let mut hash = hash_algorithm.hmac(shared_secret.as_bytes(), &slot.to_be_bytes());

    // TLS channel binding: a second HMAC over the first digest, keyed with the
    // exporter material, with the same hash algorithm. Empty material means
    // "no binding", never an HMAC with an empty key.
    if !options.tls_exporter_material.is_empty() {
        hash = hash_algorithm.hmac(options.tls_exporter_material, &hash);
    }

    let offset = usize::from(hash[hash.len() - 1] & 0x0F);

    // Two properties of this mapping are frozen parts of the token format, and
    // deployed verifiers depend on them (see README, "Security notes"):
    //
    //  * "% alphabet.len()" has a modulo bias: with the default 62 character
    //    alphabet, 256 = 4*62 + 8, so its first eight characters are 25% more
    //    likely than the rest. Do not "fix" this with rejection sampling - an
    //    alphabet whose length divides 256 has no bias at all.
    //
    //  * "% hash.len()" reads the hash as a ring buffer: position i + length
    //    repeats position i, so tokens longer than 32/48/64 characters
    //    (sha256/sha384/sha512) gain no further entropy.
    (0..options.totp_length as usize)
        .map(|i| alphabet[usize::from(hash[(offset + i) % hash.len()]) % alphabet.len()])
        .collect()
}
