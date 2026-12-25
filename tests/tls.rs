mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{NamedGroup, ProtocolVersion};

use common::*;

/// Connects offering only `groups`, in that order, over `version`; returns what was agreed.
async fn negotiate(
    port: u16,
    groups: &[&'static dyn SupportedKxGroup],
    version: &'static rustls::SupportedProtocolVersion,
) -> std::io::Result<(NamedGroup, ProtocolVersion)> {
    let tcp = tokio::net::TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    let connector =
        tokio_rustls::TlsConnector::from(Arc::new(tls_config_offering(groups, version)));
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await?;
    let conn = tls.get_ref().1;
    Ok((
        conn.negotiated_key_exchange_group().unwrap().name(),
        conn.protocol_version().unwrap(),
    ))
}

#[tokio::test]
async fn post_quantum_key_exchange_with_a_classical_fallback() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let port = free_port();
    let _ferry = Ferry::start(&[&format!("{port}:{up}")], port);

    let tls13 = &rustls::version::TLS13;
    let tls12 = &rustls::version::TLS12;
    let cases = [
        // Current browsers.
        (kx_group::X25519MLKEM768, tls13),
        // CNSA 2.0 clients.
        (kx_group::MLKEM1024, tls13),
        // Classical TLS 1.3 clients.
        (kx_group::SECP384R1, tls13),
        (kx_group::X25519, tls13),
        // TLS 1.2 only, like Android before 10.
        (kx_group::X25519, tls12),
        (kx_group::SECP256R1, tls12),
    ];
    for (group, version) in cases {
        let got = negotiate(port, &[group], version).await;
        // A FIPS build refuses groups that aren't approved (pure X25519).
        if cfg!(feature = "fips") && !group.fips() {
            assert!(got.is_err(), "{:?} wasn't refused", group.name());
        } else {
            let got = got.unwrap_or_else(|e| panic!("{:?}: {e}", group.name()));
            assert_eq!(got, (group.name(), version.version), "{:?}", group.name());
        }
    }
}

/// The client's order doesn't matter: listing a weaker group first doesn't
/// get it.
#[tokio::test]
async fn key_exchange_uses_the_strongest_group_the_client_supports() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let port = free_port();
    let _ferry = Ferry::start(&[&format!("{port}:{up}")], port);

    let tls13 = &rustls::version::TLS13;
    let offered: [&'static dyn SupportedKxGroup; 3] = [
        kx_group::SECP256R1,
        kx_group::SECP384R1,
        kx_group::X25519MLKEM768,
    ];
    let (group, _) = negotiate(port, &offered, tls13).await.unwrap();
    assert_eq!(group, NamedGroup::X25519MLKEM768);
    let (group, _) = negotiate(port, &offered[..2], tls13).await.unwrap();
    assert_eq!(group, NamedGroup::secp384r1);
}

/// DER of the P-384 curve OID (1.3.132.0.34), as it appears in a P-384 key.
const P384_OID: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

fn has_p384_key(der: &[u8]) -> bool {
    der.windows(P384_OID.len()).any(|w| w == P384_OID)
}

#[tokio::test]
async fn the_local_ca_uses_p384_keys() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let port = free_port();
    let ferry = Ferry::start(&[&format!("{port}:{up}")], port);
    let dir = ferry.data_dir();
    let root = CertificateDer::from_pem_file(dir.join("ca.pem")).unwrap();
    assert!(has_p384_key(&root), "root key isn't P-384");

    let tls = tls_connect(port).await;
    let leaf = &tls.get_ref().1.peer_certificates().unwrap()[0];
    assert!(has_p384_key(leaf), "server key isn't P-384");
}
