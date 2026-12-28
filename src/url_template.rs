/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/Vanaheimr/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! OCPP 2.1 / Open Charging Cloud URL template expansion for dynamic QR codes.

use alloc::string::String;

/// Optional placeholder values for OCPP / Open Charging Cloud URL templates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UrlTemplateParams<'a> {
    /// `{version}`
    pub version: Option<&'a str>,
    /// `{chargingstationid}`
    pub charging_station_id: Option<&'a str>,
    /// `{evseId}` / `{evse}`
    pub evse_id: Option<&'a str>,
    /// `{connectorId}`
    pub connector_id: Option<&'a str>,
    /// `{evRoamingEVSEId}` / `{roamingevseid}`
    pub ev_roaming_evse_id: Option<&'a str>,
    /// `{maxPower}`
    pub max_power: Option<&'a str>,
    /// `{maxEnergy}`
    pub max_energy: Option<&'a str>,
    /// `{maxTime}`
    pub max_time: Option<&'a str>,
    /// `{maxSoC}`
    pub max_soc: Option<&'a str>,
    /// `{maxCost}`
    pub max_cost: Option<&'a str>,
    /// `{tariffId}`
    pub tariff_id: Option<&'a str>,
    /// `{chargingProfile}`
    pub charging_profile: Option<&'a str>,
    /// `{endTime}`
    pub end_time: Option<&'a str>,
    /// `{uiLanguage}`
    pub ui_language: Option<&'a str>,
    /// `{currency}`
    pub currency: Option<&'a str>,
    /// `{signature}`
    pub signature: Option<&'a str>,
}

fn replace_ascii_case_insensitive(text: &str, needle: &str, replacement: &str) -> String {
    let haystack_bytes = text.as_bytes();
    let needle_bytes = needle.as_bytes();

    if needle_bytes.is_empty() || haystack_bytes.len() < needle_bytes.len() {
        return String::from(text);
    }

    let mut out = String::with_capacity(text.len());
    let mut i = 0;

    while i < haystack_bytes.len() {
        if i + needle_bytes.len() <= haystack_bytes.len()
            && haystack_bytes[i..i + needle_bytes.len()].eq_ignore_ascii_case(needle_bytes)
        {
            out.push_str(replacement);
            i += needle_bytes.len();
        } else {
            let ch = text[i..].chars().next().expect("valid UTF-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    out
}

/// Expands `{TOTP}` and optional OCPP / Open Charging Cloud placeholders in a
/// URL template case-insensitively. Absent optional placeholders expand to `""`.
#[must_use]
pub fn process_url_template(
    url_template: &str,
    totp: &str,
    params: &UrlTemplateParams<'_>,
) -> String {
    let pairs = [
        ("{TOTP}", totp),
        ("{version}", params.version.unwrap_or("")),
        (
            "{chargingstationid}",
            params.charging_station_id.unwrap_or(""),
        ),
        ("{evseId}", params.evse_id.unwrap_or("")),
        ("{evse}", params.evse_id.unwrap_or("")),
        ("{connectorId}", params.connector_id.unwrap_or("")),
        ("{evRoamingEVSEId}", params.ev_roaming_evse_id.unwrap_or("")),
        ("{roamingevseid}", params.ev_roaming_evse_id.unwrap_or("")),
        ("{maxPower}", params.max_power.unwrap_or("")),
        ("{maxEnergy}", params.max_energy.unwrap_or("")),
        ("{maxTime}", params.max_time.unwrap_or("")),
        ("{maxSoC}", params.max_soc.unwrap_or("")),
        ("{maxCost}", params.max_cost.unwrap_or("")),
        ("{tariffId}", params.tariff_id.unwrap_or("")),
        ("{chargingProfile}", params.charging_profile.unwrap_or("")),
        ("{endTime}", params.end_time.unwrap_or("")),
        ("{uiLanguage}", params.ui_language.unwrap_or("")),
        ("{currency}", params.currency.unwrap_or("")),
        ("{signature}", params.signature.unwrap_or("")),
    ];

    let mut result = String::from(url_template);
    for (placeholder, value) in pairs {
        result = replace_ascii_case_insensitive(&result, placeholder, value);
    }
    result
}
