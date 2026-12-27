/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/OpenChargingCloud/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

use alloc::string::ToString;
use core::ops::Deref;

use rustls::{ConnectionCommon, ProtocolVersion};

use crate::error::TlsExporterError;
use crate::{TLS_EXPORTER_LABEL, TLS_EXPORTER_LENGTH};

/// The keying material of a rustls connection, for
/// [`TotpOptions::tls_exporter_material`](crate::TotpOptions::tls_exporter_material):
/// label [`TLS_EXPORTER_LABEL`], empty context,
/// [`TLS_EXPORTER_LENGTH`] bytes. Both ends of the connection
/// derive the same bytes.
///
/// Takes a [`rustls::ClientConnection`] or a [`rustls::ServerConnection`].
///
/// # Errors
///
/// Unless the connection is TLS v1.3 - earlier versions have no exporter with
/// the properties channel binding relies on, and a verifier that cannot bind
/// must reject a bound token rather than verify it as a raw one - and when the
/// handshake has not got far enough yet.
pub fn tls_exporter_material_of<C, Data>(
    connection: &C,
) -> Result<[u8; TLS_EXPORTER_LENGTH], TlsExporterError>
where
    C: Deref<Target = ConnectionCommon<Data>>,
{
    if connection.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(TlsExporterError::NotTls13);
    }

    // No context is the empty context under TLS v1.3 (RFC 8446 section 7.5).
    connection
        .export_keying_material(
            [0_u8; TLS_EXPORTER_LENGTH],
            TLS_EXPORTER_LABEL.as_bytes(),
            None,
        )
        .map_err(|error| TlsExporterError::Export(error.to_string()))
}
