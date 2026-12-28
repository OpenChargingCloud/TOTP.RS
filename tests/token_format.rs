/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/Vanaheimr/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! The structural properties of the frozen token format, which hold for all
//! inputs, and what no vector can say about this API.

use std::time::Duration;

use open_charging_cloud_totp::{
    generate_totps_at, HashAlgorithm, TotpError, TotpOptions, DEFAULT_ALPHABET,
    DEFAULT_TOTP_LENGTH, DEFAULT_VALIDITY_TIME,
};

const SECRET: &str = "secure!Charging!";
const NOW: i64 = 1_718_611_200_000;

fn options() -> TotpOptions<'static> {
    TotpOptions::new(SECRET)
}

#[test]
fn reads_the_hash_as_a_ring_buffer() {
    let sha256 = generate_totps_at(&options().totp_length(64), NOW).unwrap();
    assert_eq!(sha256.current, "akF3c7qY2uiuO4rpyU0SC0W8VFE6nvxz".repeat(2));

    let sha512 = options()
        .totp_length(64)
        .hash_algorithm(HashAlgorithm::Sha512);
    let sha512 = generate_totps_at(&sha512, NOW).unwrap().current;
    assert_ne!(sha512[..32], sha512[32..]);
}

#[test]
fn wraps_the_previous_slot_within_the_first_one_after_the_epoch() {
    let totps = generate_totps_at(&options(), 0).unwrap();
    assert_eq!(totps.previous, "SzcwtcR5qcY7");
    assert_eq!(totps.current, "u5CoKdo5HUS1");
    assert_eq!(totps.next, "tVGiyLys7Y1V");
    assert_eq!(totps.remaining_time, Duration::from_secs(30));
    assert_eq!(totps.end_time, 30);
}

#[test]
fn defaults_are_those_of_the_specification() {
    let explicit = options()
        .validity_time(DEFAULT_VALIDITY_TIME)
        .totp_length(DEFAULT_TOTP_LENGTH)
        .alphabet(DEFAULT_ALPHABET)
        .hash_algorithm(HashAlgorithm::Sha256)
        .tls_exporter_material(&[]);
    assert_eq!(
        generate_totps_at(&options(), NOW),
        generate_totps_at(&explicit, NOW)
    );
}

#[test]
fn adjacent_slots_overlap() {
    let next = generate_totps_at(&options(), NOW).unwrap().next;
    assert_eq!(
        generate_totps_at(&options(), NOW + 30_000).unwrap().current,
        next
    );
    assert_eq!(
        generate_totps_at(&options(), NOW + 60_000)
            .unwrap()
            .previous,
        next
    );
}

#[test]
fn the_extremes_of_the_types_do_not_overflow() {
    let forever = options().validity_time(Duration::from_secs(u64::MAX));
    for options in [options(), forever] {
        for timestamp in [0, i64::MAX] {
            generate_totps_at(&options, timestamp).unwrap();
        }
    }
}

#[test]
fn channel_binding_binds_every_token() {
    let material: Vec<u8> = (0..32).collect();
    let raw = generate_totps_at(&options(), NOW).unwrap();
    let bound = generate_totps_at(&options().tls_exporter_material(&material), NOW).unwrap();
    assert_ne!(bound.previous, raw.previous);
    assert_ne!(bound.current, raw.current);
    assert_ne!(bound.next, raw.next);
    assert_eq!(bound.remaining_time, raw.remaining_time);
}

#[test]
fn a_validity_time_is_a_whole_number_of_seconds() {
    for validity_time in [
        Duration::ZERO,
        Duration::from_millis(500),
        Duration::from_millis(30_001),
        Duration::new(30, 1),
    ] {
        assert_eq!(
            generate_totps_at(&options().validity_time(validity_time), NOW),
            Err(TotpError::InvalidValidityTime)
        );
    }
}

/// Every character of the Basic Multilingual Plane, beyond which there is no
/// whitespace: section 3 of the specification lists what is
/// trimmed, and what is trimmed or among the two others is rejected within.
#[test]
fn whitespace_is_the_list_of_the_specification() {
    let is_whitespace = |c: char| {
        matches!(c, '\u{9}'..='\u{D}' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'..='\u{200A}'
                  | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}')
    };
    let is_ambiguous = |c: char| matches!(c, '\u{85}' | '\u{FEFF}');
    let plain = generate_totps_at(&options(), NOW);

    for c in ('\0'..='\u{FFFF}').filter(|c| !c.is_alphanumeric()) {
        let around = format!("{c}{SECRET}{c}");
        let within = format!("secure!{c}Charging!");
        let around = generate_totps_at(&TotpOptions::new(&around), NOW);
        let within = generate_totps_at(&TotpOptions::new(&within), NOW);
        let rejected = Err(TotpError::WhitespaceInSharedSecret);

        if is_whitespace(c) {
            assert_eq!(around, plain, "around: {c:?}");
            assert_eq!(within, rejected, "within: {c:?}");
        } else if is_ambiguous(c) {
            assert_eq!(around, rejected, "around: {c:?}");
            assert_eq!(within, rejected, "within: {c:?}");
        } else {
            assert_ne!(around.unwrap(), *plain.as_ref().unwrap(), "around: {c:?}");
            assert!(within.is_ok(), "within: {c:?}");
        }
    }
}

#[test]
fn hash_algorithms_have_their_canonical_names_only() {
    for algorithm in [
        HashAlgorithm::Sha256,
        HashAlgorithm::Sha384,
        HashAlgorithm::Sha512,
        HashAlgorithm::Sha3_256,
        HashAlgorithm::Sha3_384,
        HashAlgorithm::Sha3_512,
    ] {
        assert_eq!(algorithm.to_string().parse(), Ok(algorithm));
    }
    for name in ["", "SHA256", "sha-256", " sha256", "sha1", "md5"] {
        assert_eq!(
            name.parse::<HashAlgorithm>(),
            Err(TotpError::UnknownHashAlgorithm)
        );
    }
}

#[test]
fn debug_output_shows_no_secret_and_no_token() {
    let options = options().tls_exporter_material(&[123, 231]);
    let totps = generate_totps_at(&options, NOW).unwrap();
    let debug = format!("{options:?} {totps:?}");
    for secret in [
        SECRET,
        "123, 231",
        &totps.previous,
        &totps.current,
        &totps.next,
    ] {
        assert!(!debug.contains(secret), "{debug}");
    }
}

#[cfg(feature = "std")]
#[test]
fn the_system_clock_says_which_slot_it_is() {
    use open_charging_cloud_totp::generate_totps;
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = || {
        let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        i64::try_from(since_epoch.as_millis()).unwrap()
    };

    // The slot may change in between, but not twice.
    let before = generate_totps_at(&options(), now()).unwrap().current;
    let totps = generate_totps(&options()).unwrap();
    let after = generate_totps_at(&options(), now()).unwrap().current;
    assert!(totps.current == before || totps.current == after);
}
