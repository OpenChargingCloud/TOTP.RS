/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.RS <https://github.com/OpenChargingCloud/TOTP.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Channel binding over real TLS connections, in memory.

// ring has no post-quantum key exchange, which does not matter here, and builds
// without a C toolchain of its own.
#![allow(deprecated)]

use std::sync::Arc;

use open_charging_cloud_totp::{
    generate_totps_at, tls_exporter_material_of, TlsExporterError, TotpOptions,
};
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::crypto::ring::default_provider;
use rustls::pki_types::PrivateKeyDer;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
    SupportedProtocolVersion,
};

fn new_connection(
    version: &'static SupportedProtocolVersion,
) -> (ClientConnection, ServerConnection) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();

    let client = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(signing_key.serialize_der().into()),
        )
        .unwrap();

    (
        ClientConnection::new(Arc::new(client), "localhost".try_into().unwrap()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

fn connect(version: &'static SupportedProtocolVersion) -> (ClientConnection, ServerConnection) {
    let (mut client, mut server) = new_connection(version);

    while client.is_handshaking() || server.is_handshaking() {
        let mut bytes = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut bytes).unwrap();
        }
        let mut unread = &bytes[..];
        while !unread.is_empty() {
            server.read_tls(&mut unread).unwrap();
            server.process_new_packets().unwrap();
        }

        let mut bytes = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut bytes).unwrap();
        }
        let mut unread = &bytes[..];
        while !unread.is_empty() {
            client.read_tls(&mut unread).unwrap();
            client.process_new_packets().unwrap();
        }
    }

    (client, server)
}

#[test]
fn both_ends_of_a_connection_derive_the_same_tokens_and_no_other_connection_does() {
    let token = |material: [u8; 32]| {
        let options = TotpOptions::new("secure!Charging!").tls_exporter_material(&material);
        generate_totps_at(&options, 1_718_611_200_000)
            .unwrap()
            .current
    };

    let (client, server) = connect(&rustls::version::TLS13);
    let (other, _) = connect(&rustls::version::TLS13);
    let material = tls_exporter_material_of(&client).unwrap();

    assert_eq!(material, tls_exporter_material_of(&server).unwrap());
    assert_eq!(
        token(material),
        token(tls_exporter_material_of(&server).unwrap())
    );
    assert_ne!(
        token(material),
        token(tls_exporter_material_of(&other).unwrap())
    );
}

#[test]
fn nothing_is_bound_below_tls_1_3_or_before_the_handshake() {
    let (client, server) = connect(&rustls::version::TLS12);
    assert_eq!(
        tls_exporter_material_of(&client),
        Err(TlsExporterError::NotTls13)
    );
    assert_eq!(
        tls_exporter_material_of(&server),
        Err(TlsExporterError::NotTls13)
    );

    let (client, _) = new_connection(&rustls::version::TLS13);
    assert_eq!(
        tls_exporter_material_of(&client),
        Err(TlsExporterError::NotTls13)
    );
}
