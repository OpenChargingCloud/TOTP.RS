/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/Vanaheimr/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Unit tests for the standalone `TOTP` HTTP request header (section 6) and URL templates.

use open_charging_cloud_totp::{
    format_totp_header, parse_totp_header, process_url_template, TotpHeaderError, TotpHeaderType,
    UrlTemplateParams,
};

#[test]
fn formats_and_parses_totp_request_header() {
    let raw = format_totp_header(TotpHeaderType::Raw, "CN63y502maVh").unwrap();
    assert_eq!(raw, "0 CN63y502maVh");

    let bound = format_totp_header(TotpHeaderType::TlsChannelBinding, "gAzxPfYtmRgd").unwrap();
    assert_eq!(bound, "1 gAzxPfYtmRgd");

    let parsed = parse_totp_header(" \t1 gAzxPfYtmRgd\t ").unwrap();
    assert_eq!(parsed.header_type, TotpHeaderType::TlsChannelBinding);
    assert_eq!(parsed.value, "gAzxPfYtmRgd");
    assert!(!format!("{parsed:?}").contains("gAzxPfYtmRgd"));
}

#[test]
fn rejects_malformed_totp_request_headers() {
    assert_eq!(parse_totp_header(""), Err(TotpHeaderError::TooShort));
    assert_eq!(parse_totp_header("0 "), Err(TotpHeaderError::TooShort));
    assert_eq!(
        parse_totp_header("2 CN63y502maVh"),
        Err(TotpHeaderError::InvalidType)
    );
    assert_eq!(
        parse_totp_header("0\tCN63y502maVh"),
        Err(TotpHeaderError::MissingSpace)
    );
    assert_eq!(
        parse_totp_header("0 CN63 y502"),
        Err(TotpHeaderError::InvalidValue)
    );
    assert_eq!(
        parse_totp_header("0 CN63ä"),
        Err(TotpHeaderError::InvalidValue)
    );
    assert_eq!(
        format_totp_header(TotpHeaderType::Raw, ""),
        Err(TotpHeaderError::InvalidValue)
    );
    assert_eq!(
        format_totp_header(TotpHeaderType::Raw, "a b"),
        Err(TotpHeaderError::InvalidValue)
    );
}

#[test]
fn expands_url_template_case_insensitively() {
    let params = UrlTemplateParams {
        charging_station_id: Some("CS1000"),
        evse_id: Some("1"),
        version: Some("v1"),
        max_power: Some("22"),
        currency: Some("EUR"),
        ..UrlTemplateParams::default()
    };

    let url = process_url_template(
        "https://qr.example.com/{chargingstationid}/{evse}/{totp}?v={version}&kw={maxPower}&cur={currency}&sig={signature}",
        "CN63y502maVh",
        &params,
    );
    assert_eq!(
        url,
        "https://qr.example.com/CS1000/1/CN63y502maVh?v=v1&kw=22&cur=EUR&sig="
    );
}
