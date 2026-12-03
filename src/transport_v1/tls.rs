use super::{QUIC_ALPN, WSS_ALPN};
use hbb_common::{
    anyhow::{anyhow, ensure, Context},
    ResultType,
};
use rustls::{
    crypto::ring,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::ParsedCertificate,
    version::TLS13,
    ServerConfig,
};
use std::{path::Path, sync::Arc};

pub fn server_config(cert_pem: &Path, key_pem: &Path, alpn: &[u8]) -> ResultType<ServerConfig> {
    ensure!(
        alpn == WSS_ALPN || alpn == QUIC_ALPN,
        "Unsupported transport ALPN"
    );
    let cert_chain: Vec<_> = CertificateDer::pem_file_iter(cert_pem)
        .context("Could not open transport TLS certificate chain")?
        .collect::<Result<_, _>>()
        .map_err(|_| anyhow!("Invalid transport TLS certificate PEM"))?;
    ensure!(!cert_chain.is_empty(), "Missing transport TLS certificate");
    for cert in &cert_chain {
        ParsedCertificate::try_from(cert)
            .map_err(|_| anyhow!("Invalid transport TLS certificate"))?;
    }

    let mut keys = PrivateKeyDer::pem_file_iter(key_pem)
        .context("Could not open transport TLS private key")?;
    let key = keys
        .next()
        .context("Missing transport TLS private key")?
        .map_err(|_| anyhow!("Invalid transport TLS private key PEM"))?;
    ensure!(
        keys.next()
            .transpose()
            .map_err(|_| anyhow!("Invalid transport TLS private key PEM"))?
            .is_none(),
        "Expected one transport TLS private key"
    );

    let mut config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|_| anyhow!("Invalid transport TLS certificate and private key pair"))?;
    config.alpn_protocols = vec![alpn.to_vec()];
    config.max_early_data_size = 0;
    Ok(config)
}

pub fn load_identity(
    cert_pem: &Path,
    key_pem: &Path,
) -> ResultType<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert_chain: Vec<_> = CertificateDer::pem_file_iter(cert_pem)
        .context("Could not open transport TLS certificate chain")?
        .collect::<Result<_, _>>()
        .map_err(|_| anyhow!("Invalid transport TLS certificate PEM"))?;
    ensure!(!cert_chain.is_empty(), "Missing transport TLS certificate");
    for cert in &cert_chain {
        ParsedCertificate::try_from(cert)
            .map_err(|_| anyhow!("Invalid transport TLS certificate"))?;
    }

    let mut keys = PrivateKeyDer::pem_file_iter(key_pem)
        .context("Could not open transport TLS private key")?;
    let key = keys
        .next()
        .context("Missing transport TLS private key")?
        .map_err(|_| anyhow!("Invalid transport TLS private key PEM"))?;
    ensure!(
        keys.next()
            .transpose()
            .map_err(|_| anyhow!("Invalid transport TLS private key PEM"))?
            .is_none(),
        "Expected one transport TLS private key"
    );

    Ok((cert_chain, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn loads_a_matching_tls_identity_for_each_listener() {
        let folder = tempfile::tempdir().unwrap();
        let cert = folder.path().join("cert.pem");
        let key = folder.path().join("key.pem");
        let identity = rcgen::generate_simple_self_signed(vec!["relay.example".into()]).unwrap();
        fs::write(&cert, identity.cert.pem()).unwrap();
        fs::write(&key, identity.key_pair.serialize_pem()).unwrap();
        for alpn in [WSS_ALPN, QUIC_ALPN] {
            let config = server_config(&cert, &key, alpn).unwrap();
            assert_eq!(config.alpn_protocols, vec![alpn.to_vec()]);
            assert_eq!(config.max_early_data_size, 0);
        }

        let other = rcgen::generate_simple_self_signed(vec!["relay.example".into()]).unwrap();
        fs::write(&key, other.key_pair.serialize_pem()).unwrap();
        assert!(server_config(&cert, &key, QUIC_ALPN).is_err());
        assert!(server_config(&cert, &folder.path().join("missing.pem"), WSS_ALPN).is_err());
        fs::write(&key, "-----BEGIN PRIVATE KEY secret-sentinel\n").unwrap();
        let error = server_config(&cert, &key, QUIC_ALPN).unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "Invalid transport TLS private key PEM"
        );
        fs::write(&cert, "not a PEM certificate").unwrap();
        assert!(server_config(&cert, &key, WSS_ALPN).is_err());
    }
}
