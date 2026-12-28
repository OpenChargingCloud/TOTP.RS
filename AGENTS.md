# TOTP.rs

The Rust implementation of the Open Charging Technology TOTP token format, a
port of [TOTP.ts](https://github.com/Vanaheimr/TOTP.TS):
`generate_totps()`, `verify_totp()`, `tls_exporter_material_of()`, and the
`Authorization: TOTP` header. The crate is `open-charging-cloud-totp`; its API
is documented in `README.md`.

These are **not** the codes of an authenticator app (RFC 6238). Do not bring
the derivation in line with that RFC.

## Rules

- **The token derivation is frozen.** Deployed verifiers and printed QR codes
  depend on every byte of it. The modulo bias, the hash read as a ring buffer
  and the wraparound of the slot before the Unix epoch look like bugs and are
  part of the format: document them, never fix them.
- **The specification decides, not this code.** It lives in
  [Whitepapers → TimeBasedOneTimePasswords](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/TimeBasedOneTimePasswords):
  `totp-token-format.md` (final) and `totp-http-authentication.md` (final). C#
  ([TOTP.NET](https://github.com/Vanaheimr/TOTP.NET) / Vanaheimr Hermod), TypeScript
  ([TOTP.ts](https://github.com/Vanaheimr/TOTP.TS)) and Python
  ([TOTP.py](https://github.com/Vanaheimr/TOTP.PY)) implement the same.
  What is accepted or rejected here must be so there: change the specification
  and its vectors first, then all four.
- **Never edit `tests/vectors/*.json`.** They are generated in Whitepapers and
  copied here byte for byte, via
  [TOTPConformanceTests](https://github.com/Vanaheimr/TOTPConformanceTests),
  which fails when this copy drifts. Its `AGENTS.md` has the commands.
- **`no_std` without the feature `std`**: `alloc` and `core` only, and nothing
  that needs a clock, a TLS library or an operating system outside a feature.
  A dependency goes in with `default-features = false`.
- **No `unsafe`** (forbidden in `Cargo.toml`), and documentation on everything
  public.
- **Never `str::trim()` or `char::is_whitespace()`** on a secret, an alphabet
  or a login: C#, JavaScript and Rust disagree about what whitespace is. Use
  `src/whitespace.rs`, which has the list of the specification.
- **Lengths count UTF-16 code units**, as in C# and JavaScript, not `char`s and
  not bytes.
- **The messages of `TotpError` are part of the vectors** (`expectedError`),
  the same in every implementation.
- **Tokens are compared in constant time**, with all three slots, always. And a
  login that takes bound tokens only is never verified with a raw one.
- **No secrets in `Debug`**: not the shared secret, not the exporter material,
  not a token. A new field of such a type needs a look at its `Debug`.
- Say **login**, not user: it is a role, not necessarily a person.

## Layout

| Path | What |
| --- | --- |
| `src/generator.rs` | options and token generation |
| `src/verification.rs` | verification |
| `src/http_authentication.rs` | formats and parses `Authorization: TOTP` |
| `src/tls.rs` | exporter material of a rustls connection (feature `rustls`) |
| `src/whitespace.rs` | whitespace as the specification lists it |
| `src/error.rs` | the errors and their messages |
| `tests/vectors.rs` | the vendored vectors |
| `tests/rustls.rs` | channel binding over real TLS connections, in memory |
| the other `tests/*.rs` | what no vector can say |

## Build and test

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo test --locked --no-default-features
```

Run both test commands: each covers code the other leaves out. The examples of
the README are tests as well, with the feature `rustls`.

CI also builds the documentation without warnings, builds for
`thumbv7em-none-eabi`, the one check that finds a dependency on `std`, and
tests with Rust 1.89, the `rust-version` of `Cargo.toml`.

## Changes

- A new token value belongs into the vectors, not into a test here. Tests here
  are for properties no vector can express.
- Every change a caller can notice goes into `CHANGELOG.md` under
  `[Unreleased]`, breaking ones first. A changed token value is never one.
- Keep the README in step with the API, and the API in step with TOTP.ts where
  Rust has no better way.
- After a change here, TOTPConformanceTests has to run its harness against it
  and move its pin.
