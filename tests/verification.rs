/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/OpenChargingCloud/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! The verifier's side: which tokens are let in, and which are not.

use std::time::Duration;

use open_charging_cloud_totp::{generate_totps_at, verify_totp_at, TotpError, TotpOptions};

const NOW: i64 = 1_716_423_785_000;
const SLOT: i64 = 30_000;

fn options() -> TotpOptions<'static> {
    TotpOptions::new("secure!Charging!")
}

fn totp_at(options: &TotpOptions<'_>, timestamp: i64) -> String {
    generate_totps_at(options, timestamp).unwrap().current
}

fn is_accepted(totp: &str, options: &TotpOptions<'_>) -> bool {
    verify_totp_at(totp, options, NOW).unwrap()
}

#[test]
fn accepts_the_adjacent_slots_and_nothing_beyond() {
    let accepted =
        [-2, -1, 0, 1, 2].map(|n| is_accepted(&totp_at(&options(), NOW + n * SLOT), &options()));
    assert_eq!(accepted, [false, true, true, true, false]);
}

#[test]
fn counts_the_window_in_the_slots_of_the_configuration() {
    let slow = options().validity_time(Duration::from_secs(60));
    assert!(is_accepted(&totp_at(&slow, NOW - 60_000), &slow));
    assert!(!is_accepted(&totp_at(&slow, NOW - 120_000), &slow));
}

#[test]
fn a_single_different_character_is_a_wrong_token() {
    let totp = totp_at(&options(), NOW);
    for i in 0..totp.len() {
        let mut wrong = totp.clone();
        wrong.replace_range(i..=i, "-");
        assert!(!is_accepted(&wrong, &options()), "{wrong}");
    }
}

#[test]
fn compares_exactly() {
    let totp = totp_at(&options(), NOW);
    for wrong in [
        String::new(),
        totp[..totp.len() - 1].to_owned(),
        format!("{totp}A"),
        format!("{totp}\0"),
        totp.repeat(2),
        format!(" {totp}"),
        format!("{totp}\n"),
        totp.to_lowercase(),
    ] {
        assert!(!is_accepted(&wrong, &options()), "{wrong:?}");
    }
}

#[test]
fn an_alphabet_beyond_ascii_is_verified_too() {
    let options = options().alphabet("äöüß€");
    let totp = totp_at(&options, NOW);
    assert!(is_accepted(&totp, &options));

    let mut characters: Vec<char> = totp.chars().collect();
    characters[0] = if characters[0] == 'ä' { 'ö' } else { 'ä' };
    let wrong: String = characters.into_iter().collect();
    assert!(!is_accepted(&wrong, &options));
}

#[test]
fn holds_a_token_to_the_tls_session_it_is_bound_to() {
    let bound_to = |material| options().tls_exporter_material(material);
    let raw = totp_at(&options(), NOW);
    let bound = totp_at(&bound_to(&[1; 32]), NOW);

    assert!(is_accepted(&bound, &bound_to(&[1; 32])));
    assert!(!is_accepted(&bound, &bound_to(&[2; 32])));
    assert!(!is_accepted(&raw, &bound_to(&[1; 32])));
    assert!(!is_accepted(&bound, &options()));
}

#[test]
fn never_verifies_a_login_configured_for_channel_binding_as_raw() {
    let strict = options().tls_channel_binding(true);
    let raw = totp_at(&options(), NOW);
    let bound = totp_at(&options().tls_exporter_material(&[1; 32]), NOW);

    for totp in [&raw, &bound] {
        assert!(!is_accepted(totp, &strict));
        assert!(!is_accepted(totp, &strict.tls_exporter_material(&[])));
    }

    assert!(is_accepted(&bound, &strict.tls_exporter_material(&[1; 32])));
    assert!(!is_accepted(&raw, &strict.tls_exporter_material(&[1; 32])));
    assert!(is_accepted(&raw, &strict.tls_channel_binding(false)));
}

#[test]
fn channel_binding_hides_no_invalid_configuration() {
    assert_eq!(
        verify_totp_at(
            "CN63y502maVh",
            &TotpOptions::new("short").tls_channel_binding(true),
            NOW
        ),
        Err(TotpError::SharedSecretTooShort)
    );
}

#[test]
fn an_invalid_configuration_is_an_error_whatever_the_token() {
    assert_eq!(
        verify_totp_at("CN63y502maVh", &TotpOptions::new("short"), NOW),
        Err(TotpError::SharedSecretTooShort)
    );
    assert_eq!(
        verify_totp_at("CN63y502maVh", &options(), -1),
        Err(TotpError::InvalidTimestamp)
    );
}

#[cfg(feature = "std")]
#[test]
fn goes_by_the_system_clock() {
    use open_charging_cloud_totp::{generate_totps, verify_totp};

    // Should the slot change in between, it is the previous one.
    let totp = generate_totps(&options()).unwrap().current;
    assert_eq!(verify_totp(&totp, &options()), Ok(true));
    assert_eq!(
        verify_totp(&totp_at(&options(), NOW), &options()),
        Ok(false)
    );
    assert_eq!(
        verify_totp(&totp, &options().tls_channel_binding(true)),
        Ok(false)
    );
}
