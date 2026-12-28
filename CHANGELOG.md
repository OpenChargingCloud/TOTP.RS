# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
While the version number is below 1.0.0, breaking changes are released in minor
versions and are always listed first below.

**Token values are never a change.** The token format is frozen at v1.0 and is
verified against the vendored conformance vectors on every run.


## [Unreleased]

### Added

- The port of [TOTP.ts](https://github.com/OpenChargingCloud/TOTP.TS) to Rust:
  token generation with HMAC-SHA256, -SHA384 and -SHA512, TLS v1.3 channel
  binding, and the `Authorization: TOTP` scheme.
- `verify_totp()` and `verify_totp_at()`: whether a token is the one of the
  previous, the current or the next time slot, compared in constant time. With
  `TotpOptions::tls_channel_binding()` a login takes bound tokens only.
- `no_std` without the default feature `std`.
- `tls_exporter_material_of()` for rustls connections, behind the feature
  `rustls`.
- Intermediate HMAC digests live on the stack (no heap allocations) and are
  zeroized on drop via `zeroize`.
