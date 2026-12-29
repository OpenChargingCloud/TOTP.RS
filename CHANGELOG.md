# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
While the version number is below 1.0.0, breaking changes are released in minor
versions and are always listed first below.

**Token values are never a change.** The token format is frozen at v1.0 and is
verified against the vendored conformance vectors on every run.


## [Unreleased]

- The serde feature reads legacy Hermod configurations. Integral JSON validityTime values such as 30.0 are accepted and serialized as 30.

### Added

- The port of [TOTP.ts](https://github.com/Vanaheimr/TOTP.TS) to Rust:
  token generation with HMAC-SHA256/384/512 and HMAC-SHA3-256/384/512,
  TLS v1.3 channel binding, strict RFC 9110 `Authorization: TOTP` (section 5),
  and the standalone `TOTP` request header (`format_totp_header` /
  `parse_totp_header`, section 6).
- `TotpConfig` (Appendix B configuration struct with optional `serde` feature
  for camelCase JSON + legacy `totpLength`) and `process_url_template` /
  `UrlTemplateParams` for OCPP dynamic QR URLs.
- `verify_totp()` and `verify_totp_at()`: whether a token is the one of the
  previous, the current or the next time slot, compared in constant time across
  all bytes of the expected token. With `TotpOptions::tls_channel_binding()` a
  login takes bound tokens only.
- `no_std` (embedded + `wasm32-unknown-unknown`) without the default feature `std`.
- `tls_exporter_material_of()` for rustls connections, behind the feature
  `rustls`, with `doc_cfg` badges for docs.rs.
- Intermediate HMAC digests live on the stack (zeroized on drop), `Zeroize` is
  implemented for `Totps`, `TotpCredentials`, `TotpHeader` and `TotpConfig`
  (with `verify_totp*` wiping derived tokens after comparison), and
  `AuthorizationError` is `Copy` without untrusted header strings.
