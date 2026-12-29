/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/Vanaheimr/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Owned TOTP configuration (token format specification, Appendix B) with
//! optional `serde` support.

use alloc::string::String;
use core::fmt;
use core::time::Duration;

use zeroize::Zeroize;

use crate::generator::{HashAlgorithm, TotpOptions};

/// A TOTP configuration object (token format specification, Appendix B).
///
/// With the `serde` feature enabled, serializes to and deserializes from the
/// canonical camelCase JSON representation (`sharedSecret`, `validityTime`,
/// `length`, `alphabet`, `tlsChannelBinding`, `hashAlgorithm`). Also accepts
/// the legacy `totpLength` field when `length` is absent (never both at once).
#[derive(Clone, PartialEq, Eq)]
pub struct TotpConfig {
    /// The shared secret.
    pub shared_secret: String,
    /// Optional validity time in whole seconds (defaults to 30 when `None`).
    pub validity_time: Option<u64>,
    /// Optional token length (4..=255, defaults to 12 when `None`).
    pub length: Option<u32>,
    /// Optional token alphabet (defaults to Base62 when `None`).
    pub alphabet: Option<String>,
    /// Optional TLS/SSH channel binding requirement (`false` when `None`).
    pub tls_channel_binding: Option<bool>,
    /// Optional HMAC hash algorithm (defaults to `Sha256` when `None`).
    pub hash_algorithm: Option<HashAlgorithm>,
}

impl TotpConfig {
    /// Create a configuration with the given shared secret and all optional
    /// fields left at their defaults (`None`).
    #[must_use]
    pub const fn new(shared_secret: String) -> Self {
        Self {
            shared_secret,
            validity_time: None,
            length: None,
            alphabet: None,
            tls_channel_binding: None,
            hash_algorithm: None,
        }
    }

    /// Borrow this configuration as [`TotpOptions`] for generation or verification.
    #[must_use]
    pub fn to_options(&self) -> TotpOptions<'_> {
        let mut options = TotpOptions::new(&self.shared_secret);

        if let Some(seconds) = self.validity_time {
            options = options.validity_time(Duration::from_secs(seconds));
        }
        if let Some(length) = self.length {
            options = options.totp_length(length);
        }
        if let Some(alphabet) = &self.alphabet {
            options = options.alphabet(alphabet);
        }
        if let Some(hash_algorithm) = self.hash_algorithm {
            options = options.hash_algorithm(hash_algorithm);
        }
        if let Some(binding) = self.tls_channel_binding {
            options = options.tls_channel_binding(binding);
        }

        options
    }
}

/// Without the shared secret: configurations end up in logs.
impl fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfig")
            .field("shared_secret", &"<redacted>")
            .field("validity_time", &self.validity_time)
            .field("length", &self.length)
            .field("alphabet", &self.alphabet)
            .field("tls_channel_binding", &self.tls_channel_binding)
            .field("hash_algorithm", &self.hash_algorithm)
            .finish()
    }
}

/// Wipe the shared secret from memory on demand (or via `zeroize::Zeroizing`).
impl Zeroize for TotpConfig {
    fn zeroize(&mut self) {
        self.shared_secret.zeroize();
    }
}

#[cfg(feature = "serde")]
mod serde_impl {
    use alloc::borrow::ToOwned;
    use alloc::string::String;
    use core::str::FromStr;

    use serde::de::{self, Deserializer};
    use serde::ser::Serializer;
    use serde::{Deserialize, Serialize};

    use crate::config::TotpConfig;
    use crate::generator::HashAlgorithm;
    use crate::whitespace::{contains_ambiguous_whitespace, trim};

    impl Serialize for HashAlgorithm {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(self.as_str())
        }
    }

    impl<'de> Deserialize<'de> for HashAlgorithm {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let text = String::deserialize(deserializer)?;
            Self::from_str(&text).map_err(de::Error::custom)
        }
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct WireSerialize<'a> {
        shared_secret: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        validity_time: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        length: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        alphabet: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls_channel_binding: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hash_algorithm: Option<HashAlgorithm>,
    }

    impl Serialize for TotpConfig {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            WireSerialize {
                shared_secret: &self.shared_secret,
                validity_time: self.validity_time,
                length: self.length,
                alphabet: self.alphabet.as_deref(),
                tls_channel_binding: self.tls_channel_binding,
                hash_algorithm: self.hash_algorithm,
            }
            .serialize(serializer)
        }
    }

    // JSON from legacy Hermod writers may contain 30.0 instead of 30.
    fn seconds<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Seconds {
            Integer(u64),
            Decimal(f64),
        }
        match Option::<Seconds>::deserialize(d)? {
            None => Ok(None),
            Some(Seconds::Integer(value)) => Ok(Some(value)),
            Some(Seconds::Decimal(value))
                if (1.0..=9_007_199_254_740_991.0).contains(&value) && value % 1.0 == 0.0 =>
            {
                Ok(Some(value as u64))
            }
            _ => Err(de::Error::custom("Expected positive whole seconds")),
        }
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct WireDeserialize {
        shared_secret: String,
        #[serde(default, deserialize_with = "seconds")]
        validity_time: Option<u64>,
        length: Option<u32>,
        totp_length: Option<u32>,
        alphabet: Option<String>,
        tls_channel_binding: Option<bool>,
        hash_algorithm: Option<HashAlgorithm>,
    }

    impl<'de> Deserialize<'de> for TotpConfig {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let raw = WireDeserialize::deserialize(deserializer)?;

            if contains_ambiguous_whitespace(&raw.shared_secret) {
                return Err(de::Error::custom(
                    "The given shared secret must not contain any whitespace characters!",
                ));
            }

            let shared_secret = trim(&raw.shared_secret).to_owned();
            if shared_secret.is_empty() {
                return Err(de::Error::custom(
                    "The given shared secret must not be null or empty!",
                ));
            }

            if raw.validity_time == Some(0) {
                return Err(de::Error::custom(
                    "The validity time must be a positive integer number of seconds!",
                ));
            }

            if raw.length.is_some() && raw.totp_length.is_some() {
                return Err(de::Error::custom(
                    "The given JSON object must not contain both 'length' and 'totpLength'!",
                ));
            }

            let length = raw.length.or(raw.totp_length);
            if let Some(len) = length {
                if !(4..=255).contains(&len) {
                    return Err(de::Error::custom(
                        "The expected length of the TOTP must be between 4 and 255 characters!",
                    ));
                }
            }

            Ok(Self {
                shared_secret,
                validity_time: raw.validity_time,
                length,
                alphabet: raw.alphabet,
                tls_channel_binding: raw.tls_channel_binding,
                hash_algorithm: raw.hash_algorithm,
            })
        }
    }
}
