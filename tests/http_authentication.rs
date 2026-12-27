/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/OpenChargingCloud/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! The rules of the `Authorization: TOTP` scheme that no vector exercises:
//! what the builder refuses, and the edges of Base64 and UTF-8.

use open_charging_cloud_totp::{
    format_totp_authorization, parse_totp_authorization, AuthorizationError,
};

const TOTP: &str = r#"totp="Q042M3k1MDJtYVZo""#;

fn login_of(header: &str) -> Result<String, AuthorizationError> {
    parse_totp_authorization(header).map(|credentials| credentials.login)
}

#[test]
fn trims_the_login_and_refuses_empty_credentials() {
    assert_eq!(
        format_totp_authorization("  station-1 ", "CN63y502maVh"),
        format_totp_authorization("station-1", "CN63y502maVh")
    );
    assert_eq!(
        format_totp_authorization("   ", "CN63y502maVh"),
        Err(AuthorizationError::EmptyLogin)
    );
    assert_eq!(
        format_totp_authorization("station-1", ""),
        Err(AuthorizationError::EmptyTotp)
    );
}

#[test]
fn refuses_a_login_with_a_character_that_only_some_languages_trim() {
    for c in ['\u{85}', '\u{FEFF}'] {
        for login in [
            format!("{c}"),
            format!("{c}station-1"),
            format!("station-1{c}"),
            format!(" {c} station-1"),
            format!("station{c}-1"),
        ] {
            assert_eq!(
                format_totp_authorization(&login, "CN63y502maVh"),
                Err(AuthorizationError::AmbiguousWhitespaceInLogin),
                "{login:?}"
            );
        }
    }
}

#[test]
fn round_trips_beyond_ascii() {
    for (login, totp) in [
        ("EVSE:DE*GEF*E1234*1", "CN63y502maVh"),
        ("Ladesäule-Süd-01", "äöü€"),
        ("station-🔌", "⚡⚡⚡⚡"),
        ("a", "ab"),
        ("abc", "abcd"),
    ] {
        let header = format_totp_authorization(login, totp).unwrap();
        let credentials = parse_totp_authorization(&header).unwrap();
        assert_eq!((&*credentials.login, &*credentials.totp), (login, totp));
        assert!(!format!("{credentials:?}").contains(totp));
    }
}

#[test]
fn matches_parameter_names_case_insensitively_duplicates_included() {
    assert_eq!(
        login_of(r#"tOtP LOGIN="c3RhdGlvbi0x", ToTp="Q042M3k1MDJtYVZo""#).unwrap(),
        "station-1"
    );
    assert_eq!(
        login_of(&format!(
            r#"TOTP login="c3RhdGlvbi0x", Login="c3RhdGlvbi0x", {TOTP}"#
        )),
        Err(AuthorizationError::DuplicateParameter("Login".into()))
    );
}

#[test]
fn accepts_unpadded_base64_but_no_padding_that_does_not_add_up() {
    for login in ["QQ", r#""QQ""#, r#""QQ==""#] {
        assert_eq!(
            login_of(&format!("TOTP login={login}, {TOTP}")).unwrap(),
            "A"
        );
    }
    for login in [
        "", "QQ=", "QUJD==", "Q", "=", "==", "QQ=A", "Q Q", "QQ===", "QQ-_", "Qä",
    ] {
        assert_eq!(
            login_of(&format!(r#"TOTP login="{login}", {TOTP}"#)),
            Err(AuthorizationError::InvalidLogin),
            "{login}"
        );
    }
}

#[test]
fn rejects_what_is_not_utf8_instead_of_repairing_it() {
    // 0xFF never occurs in UTF-8.
    assert_eq!(
        login_of(&format!(r#"TOTP login="/w==", {TOTP}"#)),
        Err(AuthorizationError::InvalidLogin)
    );
    assert_eq!(
        login_of(r#"TOTP login="c3RhdGlvbi0x", totp="/w==""#),
        Err(AuthorizationError::InvalidTotp)
    );
}

#[test]
fn unescapes_quoted_pairs_and_accepts_tabs() {
    assert_eq!(
        login_of(&format!(
            r#"TOTP login="c3Rhd\Glvbi0x", {TOTP}, foo="a \"quoted\", value""#
        ))
        .unwrap(),
        "station-1"
    );
    assert_eq!(
        login_of(&format!("  TOTP\tlogin\t=\t\"c3RhdGlvbi0x\"\t,\t{TOTP}  ")).unwrap(),
        "station-1"
    );
}

#[test]
fn says_what_is_wrong_with_a_header() {
    use AuthorizationError as E;

    for (header, error) in [
        ("", E::NotTotp),
        ("TOTP", E::NotTotp),
        ("Basic QTpC", E::NotTotp),
        ("TOTPS login=QQ, totp=QQ", E::NotTotp),
        ("TOTP =QQ", E::MissingParameterName),
        ("TOTP ,login=QQ", E::MissingParameterName),
        ("TOTP login", E::MissingParameterValue("login".into())),
        ("TOTP login=", E::MissingParameterValue("login".into())),
        (
            "TOTP login=, totp=QQ",
            E::MissingParameterValue("login".into()),
        ),
        (
            "TOTP login=\"QQ",
            E::UnterminatedParameterValue("login".into()),
        ),
        (
            "TOTP login=\"QQ\\",
            E::UnterminatedParameterValue("login".into()),
        ),
        (
            "TOTP login=\"QQ\\\"",
            E::UnterminatedParameterValue("login".into()),
        ),
        ("TOTP login=QQ totp=QQ", E::MissingComma),
        ("TOTP login=\"QQ\"totp=QQ", E::MissingComma),
        ("TOTP totp=QQ", E::MissingLogin),
        ("TOTP login=QQ", E::MissingTotp),
        ("TOTP login=\"ICAg\", totp=QQ", E::InvalidLogin),
    ] {
        assert_eq!(login_of(header), Err(error), "{header}");
    }
}
