/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/Vanaheimr/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

use ctutils::CtEq;
use zeroize::Zeroize;

use crate::error::TotpError;
#[cfg(feature = "std")]
use crate::generator::generate_totps;
use crate::generator::{generate_totps_at, TotpOptions, Totps};

/// Whether a token somebody presented is, by the system clock, the one of the
/// previous, the current or the next time slot. See [`verify_totp_at`].
///
/// # Errors
///
/// Those of [`generate_totps`]: when an option is invalid or the system clock
/// stands before the Unix epoch, never because of the token.
#[cfg(feature = "std")]
pub fn verify_totp(totp: &str, options: &TotpOptions<'_>) -> Result<bool, TotpError> {
    let mut totps = generate_totps(options)?;
    let accepted = is_accepted(totp, &totps, options);
    totps.zeroize();
    Ok(accepted)
}

/// Whether a token somebody presented is the one of the previous, the current
/// or the next time slot of the given moment, a Unix timestamp in
/// **milliseconds**. This is the acceptance window of the specification, which
/// must not be wider. The token is compared exactly and in constant time.
///
/// `Ok(false)` is a wrong token: test for `Ok(true)`, not for `is_ok()`.
///
/// With [`TotpOptions::tls_exporter_material`] only a token bound to that TLS
/// session is accepted, without it only a raw one. A login configured for
/// channel binding should say so with [`TotpOptions::tls_channel_binding`]:
/// then a connection without exporter material gets nobody in, instead of
/// downgrading the login to raw tokens.
///
/// An accepted token stays valid until its slot has left the window. Where
/// replay matters and the token is not bound, remember it that long; and limit
/// the rate of failed attempts. Both need a memory this function does not have.
///
/// ```
/// use open_charging_cloud_totp::{verify_totp_at, TotpOptions};
///
/// let options = TotpOptions::new("secure!Charging!");
///
/// assert!(verify_totp_at("CN63y502maVh", &options, 1_716_423_785_000)?);
/// assert!(!verify_totp_at("CN63y502maVX", &options, 1_716_423_785_000)?);
/// # Ok::<(), open_charging_cloud_totp::TotpError>(())
/// ```
///
/// # Errors
///
/// Those of [`generate_totps_at`]: when an option or the timestamp is invalid,
/// never because of the token.
pub fn verify_totp_at(
    totp: &str,
    options: &TotpOptions<'_>,
    unix_timestamp_millis: i64,
) -> Result<bool, TotpError> {
    let mut totps = generate_totps_at(options, unix_timestamp_millis)?;
    let accepted = is_accepted(totp, &totps, options);
    totps.zeroize();
    Ok(accepted)
}

/// A login that takes bound tokens only takes none where there is nothing to
/// bind them to.
fn is_accepted(totp: &str, totps: &Totps, options: &TotpOptions<'_>) -> bool {
    let cannot_bind = options.tls_channel_binding && options.tls_exporter_material.is_empty();

    !cannot_bind && is_one_of(totp, totps)
}

/// Compares with all three, always: which one it was must not show, nor how
/// much of a guess was right. Visits every byte of `expected` even when UTF-8
/// byte lengths differ (relevant for mixed-width non-ASCII alphabets).
fn ct_eq_bytes(expected: &[u8], supplied: &[u8]) -> ctutils::Choice {
    let mut diff = 0_u8;
    for (i, &e) in expected.iter().enumerate() {
        let s = supplied.get(i).copied().unwrap_or(0);
        diff |= e ^ s;
    }
    expected.len().ct_eq(&supplied.len()) & diff.ct_eq(&0)
}

fn is_one_of(totp: &str, totps: &Totps) -> bool {
    let is = |expected: &str| ct_eq_bytes(expected.as_bytes(), totp.as_bytes());

    (is(&totps.previous) | is(&totps.current) | is(&totps.next)).to_bool()
}
