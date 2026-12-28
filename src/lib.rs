/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/Vanaheimr/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Time-based One-Time Passwords for **machines**: tokens in the QR code on the
//! display of a charging station (OCPP 2.1, use case C25), or in place of the
//! static password of HTTP Basic Authentication.
//!
//! The Rust port of [TOTP.ts](https://github.com/Vanaheimr/TOTP.TS). The
//! token format is frozen and independently specified in
//! [OpenChargingTechnology/Whitepapers](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/TimeBasedOneTimePasswords);
//! this crate, TOTP.ts, [TOTP.py](https://github.com/Vanaheimr/TOTP.PY)
//! and the C# `TOTPGenerator` in
//! [Vanaheimr Hermod](https://github.com/Vanaheimr/Hermod) derive byte-identical
//! tokens. They are **not** those of an RFC 6238 authenticator app.
//!
//! ```
//! use open_charging_cloud_totp::{generate_totps_at, TotpOptions};
//!
//! let options = TotpOptions::new("secure!Charging!");
//! let totps   = generate_totps_at(&options, 1_716_423_785_000)?;
//!
//! assert_eq!(totps.current, "CN63y502maVh");
//! assert_eq!(totps.remaining_time.as_secs(), 25);
//! # Ok::<(), open_charging_cloud_totp::TotpError>(())
//! ```
//!
//! # Features
//!
//! * `std` (default): [`generate_totps`] and [`verify_totp`], which ask the
//!   system clock. Without it the crate is `no_std` and needs `alloc` alone.
//! * `rustls`: `tls_exporter_material_of`, the keying material of a rustls
//!   connection for channel binding.
//! * `serde`: `Serialize`/`Deserialize` for [`TotpConfig`] (Appendix B JSON)
//!   and [`HashAlgorithm`].

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]

extern crate alloc;

mod config;
mod error;
mod generator;
mod http_authentication;
mod http_header;
#[cfg(feature = "rustls")]
mod tls;
mod url_template;
mod verification;
mod whitespace;

pub use config::TotpConfig;
pub use error::{AuthorizationError, TlsExporterError, TotpError, TotpHeaderError};
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub use generator::generate_totps;
pub use generator::{
    generate_totps_at, HashAlgorithm, TotpOptions, Totps, DEFAULT_ALPHABET, DEFAULT_TOTP_LENGTH,
    DEFAULT_VALIDITY_TIME,
};
pub use http_authentication::{
    format_totp_authorization, parse_totp_authorization, TotpCredentials,
};
pub use http_header::{format_totp_header, parse_totp_header, TotpHeader, TotpHeaderType};
#[cfg(feature = "rustls")]
#[cfg_attr(docsrs, doc(cfg(feature = "rustls")))]
pub use tls::tls_exporter_material_of;
pub use url_template::{process_url_template, UrlTemplateParams};
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub use verification::verify_totp;
pub use verification::verify_totp_at;

/// The TLS exporter label for TOTP channel binding (RFC 8446 section 7.5).
pub const TLS_EXPORTER_LABEL: &str = "EXPORTER-Time-Based-One-Time-Password-v1";

/// The RECOMMENDED length of the TLS exporter material, in bytes.
pub const TLS_EXPORTER_LENGTH: usize = 32;

/// The examples of the README are tests.
#[cfg(all(doctest, feature = "rustls"))]
#[doc = include_str!("../README.md")]
struct Readme;
