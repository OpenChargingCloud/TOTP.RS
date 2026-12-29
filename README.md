# Time-based One-Time Passwords (TOTPs) for Rust

[![CI](https://github.com/Vanaheimr/TOTP.RS/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/TOTP.RS/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/TOTP.RS/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/TOTP.RS/actions/workflows/nightly.yml)

TOTP.rs is a Rust library for creating Time-based One-Time Passwords (TOTPs),
a port of [TOTP.ts](https://github.com/Vanaheimr/TOTP.TS).

It can be used e.g. for Secure Dynamic QR-Codes in E-Mobility or a secure
alternative for legacy HTTP BASIC Authentication mechanisms using
`Authorization: TOTP login="<b64>", totp="<b64>"`.

> **The token format is frozen and independently specified.**
> [TOTP.NET](https://github.com/Vanaheimr/TOTP.NET) /
> [Vanaheimr Hermod](https://github.com/Vanaheimr/Hermod) (C#/.NET),
> [TOTP.ts](https://github.com/Vanaheimr/TOTP.TS) (TypeScript) and
> [TOTP.py](https://github.com/Vanaheimr/TOTP.PY) (Python)
> derive byte-identical tokens. The written specification and its normative
> test-vector annex live in
> [OpenChargingTechnology/Whitepapers → TimeBasedOneTimePasswords](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/TimeBasedOneTimePasswords),
> and all implementations are held to that annex by the conformance suite
> [TOTPConformanceTests](https://github.com/Vanaheimr/TOTPConformanceTests).
> The format was developed for **OCPP v2.1**, which specifies it in use case
> C25 *"Ad hoc payment via a QR code"* as *"TOTP algorithm, version 1"* —
> exactly this format with HMAC-SHA256 and the default Base62 alphabet.
>
> These are **not** the codes of an authenticator app (RFC 6238).

## Installation

The crate is not on crates.io yet:

```toml
[dependencies]
open-charging-cloud-totp = { git = "https://github.com/Vanaheimr/TOTP.RS" }
```

It needs Rust 1.89, contains no `unsafe` code, and builds on
[`hmac`](https://crates.io/crates/hmac), [`sha2`](https://crates.io/crates/sha2),
[`sha3`](https://crates.io/crates/sha3), [`zeroize`](https://crates.io/crates/zeroize)
and [`ctutils`](https://crates.io/crates/ctutils) of RustCrypto.

| Feature | Default | What it adds |
| --- | --- | --- |
| `std` | yes | `generate_totps()` and `verify_totp()`, which ask the system clock. Without it the crate is `no_std` and needs `alloc` alone, so it runs on microcontrollers and `wasm32-unknown-unknown`. |
| `rustls` | no | `tls_exporter_material_of()`: channel binding on a [rustls](https://crates.io/crates/rustls) 0.23 connection. |
| `serde` | no | `Serialize`/`Deserialize` for `TotpConfig` (Appendix B camelCase JSON, including legacy `totpLength`) and `HashAlgorithm`. |

## Usage

```rust
use open_charging_cloud_totp::{generate_totps, TotpOptions};

let totps = generate_totps(&TotpOptions::new("secure!Charging!"))?;

println!("{}", totps.current);
println!("{:?}", totps.remaining_time);
# Ok::<(), open_charging_cloud_totp::TotpError>(())
```

Everything else has a default, and a method to change it:

```rust
use std::time::Duration;
use open_charging_cloud_totp::{generate_totps_at, HashAlgorithm, TotpOptions};

let options = TotpOptions::new("secure!Charging!")
    .validity_time(Duration::from_secs(30))
    .totp_length(12)
    .alphabet("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
    .hash_algorithm(HashAlgorithm::Sha256);

// A Unix timestamp in milliseconds.
let totps = generate_totps_at(&options, 1_716_423_785_000)?;

assert_eq!(totps.current, "CN63y502maVh");
assert_eq!(totps.remaining_time, Duration::from_secs(25));
# Ok::<(), open_charging_cloud_totp::TotpError>(())
```

## API

### `TotpOptions`

| Method | Description | Default |
| --- | --- | --- |
| `new(shared_secret)` | Shared secret, at least 16 characters, without whitespace. Surrounding whitespace is trimmed, but U+0085 and U+FEFF (a byte order mark) are rejected wherever they stand. | Required |
| `validity_time` | Slot duration, a whole number of seconds. | 30 seconds |
| `totp_length` | Generated token length, 4 to 255. | `12` |
| `alphabet` | Alphabet used for token characters: at least 4, no duplicates, no whitespace, nothing outside the Basic Multilingual Plane (no emoji). | Digits, lowercase letters, and uppercase letters |
| `hash_algorithm` | HMAC hash algorithm: `Sha256`, `Sha384`, `Sha512`, `Sha3_256`, `Sha3_384`, or `Sha3_512`. Parses from `"sha256"`, `"sha384"`, `"sha512"`, `"sha3-256"`, `"sha3-384"`, and `"sha3-512"`. | `Sha256` |
| `tls_exporter_material` | TLS exporter material binding the tokens to one TLS session, see below. Empty means no binding. | none |
| `tls_channel_binding` | For a verifier: the login takes tokens bound to the TLS session only. Without `tls_exporter_material` every token is refused, never verified as a raw one. | `false` |

Lengths count UTF-16 code units, as in C# and JavaScript.

### `generate_totps(&options)` and `generate_totps_at(&options, unix_timestamp_millis)`

Generate the tokens of the previous, current, and next time slot:

```rust,ignore
pub struct Totps {
    pub previous:       String,
    pub current:        String,
    pub next:           String,
    pub remaining_time: Duration,  // until `next` is the current one
    pub end_time:       u64,       // the same as a Unix time in seconds
}
```

or a `TotpError`, whose messages are those of section 5 of the specification.
The options are checked here, not while they are put together.

The `Debug` output of the options, the tokens and the HTTP credentials leaves
out the shared secret, the exporter material and the tokens, so that they do
not end up in a log.

### `verify_totp(totp, &options)` and `verify_totp_at(totp, &options, unix_timestamp_millis)`

The other end: whether a token somebody presented is the one of the previous,
the current, or the next time slot. That is the acceptance window of the
specification; it cannot be widened, a deployment that needs more tolerance
takes a longer `validity_time`.

```rust
use open_charging_cloud_totp::{verify_totp_at, TotpOptions};

let options = TotpOptions::new("secure!Charging!");

assert!(verify_totp_at("CN63y502maVh", &options, 1_716_423_785_000)?);
# Ok::<(), open_charging_cloud_totp::TotpError>(())
```

The token is compared exactly — nothing is trimmed, case matters — and in
constant time. A wrong token is `Ok(false)`, an invalid option a `TotpError`:
**test for `Ok(true)`, not for `is_ok()`**. With exporter material only a token
bound to that TLS session is accepted, without it only a raw one; so set
`tls_channel_binding` for a login configured for channel binding, and nobody
gets in at all where the connection exports none.

Two things need a memory, and stay with the caller: **an accepted token can be
used again** until its slot has left the window, so where replay matters and
no TLS channel binding is in place, remember it that long — up to three
validity times, for a token of the next slot. And **limit the rate** of failed
attempts.

### TLS channel binding

A plain token is replayable by anyone who sees it until its slot ends. Over
TLS v1.3 a token can instead be **bound to the TLS session** it travels in
(section 6 of the [token format specification](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/TimeBasedOneTimePasswords/totp-token-format.md)):
both ends derive the same exporter material from their side of the
connection, the token is HMAC'ed once more with it, and a captured token is
useless on any other connection.

With the feature `rustls`, for a `ClientConnection` as for a
`ServerConnection`:

```rust
use open_charging_cloud_totp::{generate_totps, tls_exporter_material_of, TotpOptions, Totps};

fn bound_totps(connection: &rustls::ClientConnection) -> Result<Totps, Box<dyn std::error::Error>> {
    let material = tls_exporter_material_of(connection)?;
    Ok(generate_totps(&TotpOptions::new("secure!Charging!").tls_exporter_material(&material))?)
}
```

It **fails unless the connection is TLS v1.3** — a verifier that cannot bind
must reject a bound token, never verify it as raw. With any other TLS library,
export `TLS_EXPORTER_LENGTH` (32) bytes under the label `TLS_EXPORTER_LABEL`
(`EXPORTER-Time-Based-One-Time-Password-v1`) with an empty context, and check
the version yourself.

### HTTP authentication: `Authorization: TOTP`

The native replacement for HTTP Basic Authentication, section 5 of the
[HTTP authentication specification](https://github.com/OpenChargingTechnology/Whitepapers/blob/master/TimeBasedOneTimePasswords/totp-http-authentication.md):
login and token as RFC 9110 auth-params, each the Base64 of its
UTF-8 text — so a `:` in the login, Basic's classic ambiguity, is harmless.
Whether the token is bound to the TLS session is **not** in the header: the
login's configuration says so, on both sides, so a client cannot talk a
binding down.

```rust
use open_charging_cloud_totp::{format_totp_authorization, parse_totp_authorization};

let header = format_totp_authorization("chargingstation-0001", "CN63y502maVh")?;
assert_eq!(header, r#"TOTP login="Y2hhcmdpbmdzdGF0aW9uLTAwMDE=", totp="Q042M3k1MDJtYVZo""#);

let credentials = parse_totp_authorization(&header)?;
assert_eq!(credentials.login, "chargingstation-0001");
assert_eq!(credentials.totp, "CN63y502maVh");
# Ok::<(), open_charging_cloud_totp::AuthorizationError>(())
```

`parse_totp_authorization()` is as lenient as the specification requires —
case-insensitive scheme and names, any parameter order, unknown parameters
ignored (`tlscb`, the binding flag of earlier drafts, among them), token or
quoted-string values, unpadded Base64 — and fails on everything it calls
malformed: another scheme, a missing or empty login or token, a login that
contains U+0085 or U+FEFF (a byte order mark), invalid Base64 or UTF-8,
duplicate parameters.

On the server, look up the login's configuration and hand the token to
[`verify_totp()`](#verify_totptotp-options-and-verify_totp_attotp-options-unix_timestamp_millis):

```rust
use std::collections::HashMap;
use open_charging_cloud_totp::{
    parse_totp_authorization, tls_exporter_material_of, verify_totp, TotpOptions,
};

struct Login { shared_secret: String, tls_channel_binding: bool }

/// The login of the request, if it is one. Every `None` is the same `401`.
fn verify(
    authorization: &str,
    connection: &rustls::ServerConnection,
    logins: &HashMap<String, Login>,
) -> Option<String> {
    let credentials = parse_totp_authorization(authorization).ok()?;
    let login = logins.get(&credentials.login)?;

    // Below TLS v1.3 there is no material, and a login configured for channel
    // binding is not let in.
    let material = match login.tls_channel_binding {
        true => tls_exporter_material_of(connection).ok()?.to_vec(),
        false => Vec::new(),
    };
    let options = TotpOptions::new(&login.shared_secret)
        .tls_exporter_material(&material)
        .tls_channel_binding(login.tls_channel_binding);

    verify_totp(&credentials.totp, &options)
        .ok()?
        .then_some(credentials.login)
}
```

Answer failures with `401` and `WWW-Authenticate: TOTP`, never telling an
unknown login from a wrong token. TOTP over Basic Authentication (section 4)
needs nothing beyond `generate_totps()` and `verify_totp()`.

### Standalone `TOTP` request header (section 6)

```rust
use open_charging_cloud_totp::{format_totp_header, parse_totp_header, TotpHeaderType};

let header = format_totp_header(TotpHeaderType::Raw, "CN63y502maVh")?;
assert_eq!(header, "0 CN63y502maVh");

let parsed = parse_totp_header("1 gAzxPfYtmRgd")?;
assert_eq!(parsed.header_type, TotpHeaderType::TlsChannelBinding);
assert_eq!(parsed.value, "gAzxPfYtmRgd");
# Ok::<(), open_charging_cloud_totp::TotpHeaderError>(())
```

### Configuration (`TotpConfig`, Appendix B) & URL templates

`TotpConfig` holds an owned configuration (with `serde` support behind the
`serde` feature) and converts to `TotpOptions` via `to_options()`.
`process_url_template()` expands OCPP / Open Charging Cloud QR URL placeholders:

```rust
use open_charging_cloud_totp::{process_url_template, UrlTemplateParams};

let params = UrlTemplateParams {
    charging_station_id: Some("CS1000"),
    evse_id: Some("1"),
    ..UrlTemplateParams::default()
};
let url = process_url_template(
    "https://qr.example.com/{chargingstationid}/{evse}/{TOTP}",
    "CN63y502maVh",
    &params,
);
assert_eq!(url, "https://qr.example.com/CS1000/1/CN63y502maVh");
```

## Security notes

The format is frozen: neither of its two quirks can be "fixed" here without
breaking every deployed verifier.

- **Modulo bias.** A token character is `hash_byte % alphabet_length`. With
  the default 62 characters, `256 = 4·62 + 8`, so `0`–`7` are 25 % more likely
  than the rest: a default token carries about 68.1 bits of min-entropy
  instead of 71.5. An alphabet whose length divides 256 has no bias, such as
  the default one with `-` and `_` appended.
- **Token length vs. hash length.** The hash is read as a ring buffer, so
  character `i + hash length` repeats character `i`. Beyond 32 (`Sha256` / `Sha3_256`),
  48 (`Sha384` / `Sha3_384`) or 64 characters (`Sha512` / `Sha3_512`) a token gains
  no security. For a longer token pick a longer hash.

The numbers behind both are in the
[README of TOTP.ts](https://github.com/Vanaheimr/TOTP.TS#security-notes).

## Development

```sh
cargo test --all-features
```

The suite runs the canonical conformance vectors vendored under
`tests/vectors/` (`tests/vectors.rs`). They come from the normative annex of
the specification and are regenerated via
[TOTPConformanceTests](https://github.com/Vanaheimr/TOTPConformanceTests),
never edited here. The examples above are tests as well.

## License

Apache License 2.0 — see [LICENSE](LICENSE).


The serde feature reads legacy Hermod configurations. Integral JSON validityTime values such as 30.0 are accepted and serialized as 30.
