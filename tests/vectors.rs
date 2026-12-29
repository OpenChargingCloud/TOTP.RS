/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/Vanaheimr/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! The canonical conformance vectors, vendored from the normative annex of the
//! specification. Never edited here: they are regenerated via
//! <https://github.com/Vanaheimr/TOTPConformanceTests>.

use std::collections::BTreeSet;
use std::time::Duration;

use vanaheimr_totp::{
    format_totp_authorization, format_totp_header, generate_totps_at, parse_totp_authorization,
    parse_totp_header, process_url_template, HashAlgorithm, TotpConfig, TotpError, TotpHeaderType,
    TotpOptions, Totps, UrlTemplateParams,
};
use serde::Deserialize;

/// The name of this implementation within the vector files.
const IMPLEMENTATION_NAME: &str = "totp.rs";

/// The optional capabilities of this implementation. A vector that requires
/// anything else is newer than this suite: fail, never skip silently.
const CAPABILITIES: [&str; 3] = ["tlsChannelBinding", "httpAuthentication", "httpTotpHeader"];

#[derive(Deserialize)]
struct VectorFile<T> {
    #[serde(default)]
    requires: Vec<String>,
    vectors: Vec<T>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Input {
    shared_secret: String,
    unix_timestamp_millis: i64,
    validity_time_seconds: Option<f64>,
    totp_length: Option<f64>,
    alphabet: Option<String>,
    hash_algorithm: Option<String>,
    tls_exporter_material_hex: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Expected {
    previous: String,
    current: String,
    next: String,
    remaining_time_seconds: u64,
    end_time_unix_seconds: u64,
}

#[derive(Deserialize)]
struct GenerationVector {
    id: String,
    input: Input,
    expected: Expected,
    #[serde(default)]
    requires: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InvalidInputVector {
    id: String,
    input: Input,
    expected_error: String,
    #[serde(default)]
    known_deviations: Vec<String>,
    #[serde(default)]
    not_applicable: Vec<String>,
}

#[derive(Deserialize)]
struct Credentials {
    login: String,
    totp: String,
}

#[derive(Deserialize)]
struct Header {
    header: String,
}

#[derive(Deserialize)]
struct RoundTripVector {
    id: String,
    input: Credentials,
    expected: Header,
}

#[derive(Deserialize)]
struct ParseVector {
    id: String,
    header: String,
    expected: Credentials,
}

#[derive(Deserialize)]
struct InvalidHeader {
    id: String,
    header: String,
}

#[derive(Deserialize)]
struct InvalidAuthInput {
    id: String,
    input: Credentials,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HttpAuthFile {
    #[serde(default)]
    requires: Vec<String>,
    vectors: Vec<RoundTripVector>,
    parse_vectors: Vec<ParseVector>,
    invalid_headers: Vec<InvalidHeader>,
    #[serde(default)]
    invalid_inputs: Vec<InvalidAuthInput>,
}

#[derive(Deserialize)]
struct HeaderPair {
    #[serde(rename = "type")]
    header_type: u8,
    value: String,
}

#[derive(Deserialize)]
struct HeaderRoundTripVector {
    id: String,
    input: HeaderPair,
    expected: Header,
}

#[derive(Deserialize)]
struct HeaderParseVector {
    id: String,
    header: String,
    expected: HeaderPair,
}

#[derive(Deserialize)]
struct HeaderInvalidInput {
    id: String,
    input: HeaderPair,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HttpHeaderFile {
    #[serde(default)]
    requires: Vec<String>,
    vectors: Vec<HeaderRoundTripVector>,
    parse_vectors: Vec<HeaderParseVector>,
    invalid_headers: Vec<InvalidHeader>,
    #[serde(default)]
    invalid_inputs: Vec<HeaderInvalidInput>,
}

fn bytes_of_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn generate(input: &Input) -> Result<Totps, TotpError> {
    let material = bytes_of_hex(input.tls_exporter_material_hex.as_deref().unwrap_or(""));
    let mut options = TotpOptions::new(&input.shared_secret).tls_exporter_material(&material);

    if let Some(seconds) = input.validity_time_seconds {
        options = options
            .validity_time(Duration::try_from_secs_f64(seconds).expect("a representable duration"));
    }
    if let Some(length) = input.totp_length {
        assert_eq!(length.fract(), 0.0, "a u32 has no fraction");
        options = options.totp_length(length as u32);
    }
    if let Some(alphabet) = &input.alphabet {
        options = options.alphabet(alphabet);
    }
    if let Some(name) = &input.hash_algorithm {
        options = options.hash_algorithm(name.parse::<HashAlgorithm>()?);
    }

    generate_totps_at(&options, input.unix_timestamp_millis)
}

fn assert_known<'a>(requires: impl IntoIterator<Item = &'a String>) {
    for capability in requires {
        assert!(
            CAPABILITIES.contains(&capability.as_str()),
            "unknown capability '{capability}'"
        );
    }
}

#[test]
fn generation_vectors() {
    let file: VectorFile<GenerationVector> =
        serde_json::from_str(include_str!("vectors/totp-test-vectors.json")).unwrap();

    assert!(file.vectors.len() >= 41);
    assert_known(&file.requires);

    for vector in &file.vectors {
        assert_known(&vector.requires);

        let expected = &vector.expected;
        let totps = generate(&vector.input).unwrap_or_else(|e| panic!("{}: {e}", vector.id));

        assert_eq!(totps.previous, expected.previous, "{}", vector.id);
        assert_eq!(totps.current, expected.current, "{}", vector.id);
        assert_eq!(totps.next, expected.next, "{}", vector.id);
        assert_eq!(
            totps.remaining_time.as_secs(),
            expected.remaining_time_seconds,
            "{}",
            vector.id
        );
        assert_eq!(
            totps.end_time, expected.end_time_unix_seconds,
            "{}",
            vector.id
        );
    }
}

#[test]
fn invalid_input_vectors() {
    let file: VectorFile<InvalidInputVector> =
        serde_json::from_str(include_str!("vectors/totp-invalid-inputs.json")).unwrap();

    assert!(file.vectors.len() >= 32);
    assert_known(&file.requires);

    let mut not_applicable = BTreeSet::new();

    for vector in &file.vectors {
        assert!(
            !vector
                .known_deviations
                .iter()
                .any(|n| n == IMPLEMENTATION_NAME),
            "{}: this implementation has no deviations",
            vector.id
        );

        if vector
            .not_applicable
            .iter()
            .any(|n| n == IMPLEMENTATION_NAME)
        {
            not_applicable.insert(vector.id.as_str());
            continue;
        }

        let error = generate(&vector.input).expect_err(&vector.id);
        assert_eq!(error.to_string(), vector.expected_error, "{}", vector.id);
    }

    // What the type system rules out before this crate could reject it.
    assert_eq!(
        not_applicable,
        BTreeSet::from(["length-fractional", "validity-negative"])
    );
}

#[test]
fn http_authentication_vectors() {
    let file: HttpAuthFile =
        serde_json::from_str(include_str!("vectors/totp-http-auth-vectors.json")).unwrap();

    assert_known(&file.requires);
    assert!(file.vectors.len() >= 5);
    assert!(file.parse_vectors.len() >= 10);
    assert!(file.invalid_headers.len() >= 16);

    for vector in &file.vectors {
        let Credentials { login, totp } = &vector.input;
        assert_eq!(
            format_totp_authorization(login, totp).as_ref(),
            Ok(&vector.expected.header),
            "{}",
            vector.id
        );
        let parsed = parse_totp_authorization(&vector.expected.header).expect(&vector.id);
        assert_eq!(
            (&parsed.login, &parsed.totp),
            (login, totp),
            "{}",
            vector.id
        );
    }

    for vector in &file.parse_vectors {
        let parsed = parse_totp_authorization(&vector.header).expect(&vector.id);
        assert_eq!(
            (&parsed.login, &parsed.totp),
            (&vector.expected.login, &vector.expected.totp),
            "{}",
            vector.id
        );
    }

    for vector in &file.invalid_headers {
        assert!(
            parse_totp_authorization(&vector.header).is_err(),
            "{} was accepted",
            vector.id
        );
    }

    for vector in &file.invalid_inputs {
        assert!(
            format_totp_authorization(&vector.input.login, &vector.input.totp).is_err(),
            "{} was accepted",
            vector.id
        );
    }
}

#[test]
fn http_header_vectors() {
    let file: HttpHeaderFile =
        serde_json::from_str(include_str!("vectors/totp-http-header-vectors.json")).unwrap();

    assert_known(&file.requires);
    assert!(file.vectors.len() >= 4);
    assert!(file.parse_vectors.len() >= 3);
    assert!(file.invalid_headers.len() >= 10);
    assert!(file.invalid_inputs.len() >= 4);

    let to_type = |t: u8| match t {
        0 => TotpHeaderType::Raw,
        1 => TotpHeaderType::TlsChannelBinding,
        other => panic!("unexpected header type {other}"),
    };

    for vector in &file.vectors {
        let header_type = to_type(vector.input.header_type);
        assert_eq!(
            format_totp_header(header_type, &vector.input.value).as_ref(),
            Ok(&vector.expected.header),
            "{}",
            vector.id
        );
        let parsed = parse_totp_header(&vector.expected.header).expect(&vector.id);
        assert_eq!(
            (parsed.header_type, &parsed.value),
            (header_type, &vector.input.value),
            "{}",
            vector.id
        );
    }

    for vector in &file.parse_vectors {
        let parsed = parse_totp_header(&vector.header).expect(&vector.id);
        assert_eq!(
            (parsed.header_type, &parsed.value),
            (to_type(vector.expected.header_type), &vector.expected.value),
            "{}",
            vector.id
        );
    }

    for vector in &file.invalid_headers {
        assert!(
            parse_totp_header(&vector.header).is_err(),
            "{} was accepted",
            vector.id
        );
    }

    for vector in &file.invalid_inputs {
        let header_type = to_type(vector.input.header_type);
        assert!(
            format_totp_header(header_type, &vector.input.value).is_err(),
            "{} was accepted",
            vector.id
        );
    }
}

#[cfg(feature = "serde")]
#[test]
fn config_vectors() {
    #[derive(Deserialize)]
    struct ConfigVector {
        id: String,
        json: String,
        expected: Option<serde_json::Value>,
    }
    #[derive(Deserialize)]
    struct ConfigFile {
        vectors: Vec<ConfigVector>,
    }

    let file: ConfigFile =
        serde_json::from_str(include_str!("vectors/totp-config-vectors.json")).unwrap();
    assert!(file.vectors.len() >= 10);

    for vector in &file.vectors {
        match &vector.expected {
            None => {
                assert!(
                    serde_json::from_str::<TotpConfig>(&vector.json).is_err(),
                    "{} was accepted",
                    vector.id
                );
            }
            Some(expected) => {
                let parsed: TotpConfig =
                    serde_json::from_str(&vector.json).expect(&vector.id);
                let serialized = serde_json::to_value(&parsed).expect(&vector.id);
                assert_eq!(&serialized, expected, "{}", vector.id);
            }
        }
    }
}

#[test]
fn url_template_and_ocpp_v1_vectors() {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ParamsJson {
        version: Option<String>,
        charging_station_id: Option<String>,
        evse_id: Option<String>,
        connector_id: Option<String>,
        #[serde(rename = "evRoamingEVSEId")]
        ev_roaming_evse_id: Option<String>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ConfigJson {
        shared_secret: String,
        validity_time: Option<u64>,
        length: Option<u32>,
        alphabet: Option<String>,
        hash_algorithm: Option<String>,
    }
    #[derive(Deserialize)]
    struct UrlVector {
        id: String,
        template: String,
        expected: String,
        params: ParamsJson,
        config: ConfigJson,
        timestamp: i64,
    }
    #[derive(Deserialize)]
    struct UrlFile {
        vectors: Vec<UrlVector>,
    }

    let url_file: UrlFile =
        serde_json::from_str(include_str!("vectors/totp-url-template-vectors.json")).unwrap();
    let ocpp_file: UrlFile =
        serde_json::from_str(include_str!("vectors/totp-ocpp-v1-vectors.json")).unwrap();
    assert!(url_file.vectors.len() >= 3);
    assert!(ocpp_file.vectors.len() >= 2);

    for vector in url_file.vectors.iter().chain(ocpp_file.vectors.iter()) {
        let mut opts = TotpOptions::new(&vector.config.shared_secret);
        if let Some(v) = vector.config.validity_time {
            opts = opts.validity_time(Duration::from_secs(v));
        }
        if let Some(l) = vector.config.length {
            opts = opts.totp_length(l);
        }
        if let Some(ref a) = vector.config.alphabet {
            opts = opts.alphabet(a);
        }
        if let Some(ref alg) = vector.config.hash_algorithm {
            opts = opts.hash_algorithm(alg.parse::<HashAlgorithm>().unwrap());
        }
        let token = generate_totps_at(&opts, vector.timestamp).expect(&vector.id).current;
        let params = UrlTemplateParams {
            version: vector.params.version.as_deref(),
            charging_station_id: vector.params.charging_station_id.as_deref(),
            evse_id: vector.params.evse_id.as_deref(),
            connector_id: vector.params.connector_id.as_deref(),
            ev_roaming_evse_id: vector.params.ev_roaming_evse_id.as_deref(),
            ..Default::default()
        };
        assert_eq!(
            process_url_template(&vector.template, &token, &params),
            vector.expected,
            "{}",
            vector.id
        );
    }
}
