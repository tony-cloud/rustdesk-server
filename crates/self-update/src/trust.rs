//! Public Ed25519 trust anchor for signed `rustdesk-server` updates.
//!
//! Private issuer seeds are NEVER embedded or committed; only the public key lives here.

use base64::prelude::{Engine as _, BASE64_STANDARD};
use sodiumoxide::crypto::sign;

/// Domain separation prefix matching `crates/server-sign`.
pub const UPDATE_SIGNING_DOMAIN: &[u8] = b"rustdesk-server/update/v1\n";

/// Compiled-in base64 Ed25519 public key for verifying release manifests.
pub const UPDATE_PUBLIC_KEY: &str = "M3NXzEhY0QdOOhzefaWGbSkRwKeogQlYSQT0Jevb7Yc=";

/// Verifies an Ed25519 signature using the compiled-in update public key.
pub fn verify_update(payload: &[u8], signature: &[u8]) -> Result<(), &'static str> {
    verify_with_key(UPDATE_PUBLIC_KEY, payload, signature)
}

/// Verifies an Ed25519 signature against an explicit base64 public key.
pub fn verify_with_key(
    public_key_b64: &str,
    payload: &[u8],
    signature: &[u8],
) -> Result<(), &'static str> {
    sodiumoxide::init().map_err(|_| "signature_invalid")?;
    let key_bytes = BASE64_STANDARD
        .decode(public_key_b64.trim())
        .map_err(|_| "signature_invalid")?;
    let pk = sign::PublicKey::from_slice(&key_bytes).ok_or("signature_invalid")?;

    let sig_text = std::str::from_utf8(signature)
        .map_err(|_| "signature_invalid")?
        .trim();
    let sig_bytes = BASE64_STANDARD
        .decode(sig_text)
        .map_err(|_| "signature_invalid")?;
    let sig = sign::Signature::from_bytes(&sig_bytes).map_err(|_| "signature_invalid")?;

    let mut message = Vec::with_capacity(UPDATE_SIGNING_DOMAIN.len() + payload.len());
    message.extend_from_slice(UPDATE_SIGNING_DOMAIN);
    message.extend_from_slice(payload);

    if !sign::verify_detached(&sig, &message, &pk) {
        return Err("signature_invalid");
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn sign_for_test(seed: &sign::Seed, payload: &[u8]) -> (String, Vec<u8>) {
    sodiumoxide::init().expect("sodiumoxide init");
    let (pk, sk) = sign::keypair_from_seed(seed);
    let mut message = Vec::with_capacity(UPDATE_SIGNING_DOMAIN.len() + payload.len());
    message.extend_from_slice(UPDATE_SIGNING_DOMAIN);
    message.extend_from_slice(payload);
    let sig = sign::sign_detached(&message, &sk);
    let pk_b64 = BASE64_STANDARD.encode(pk.0);
    let sig_bytes = format!("{}\n", BASE64_STANDARD.encode(sig.to_bytes())).into_bytes();
    (pk_b64, sig_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_valid_and_rejects_tampered_signature() {
        let seed = sign::Seed([7u8; sign::SEEDBYTES]);
        let payload = br#"{"version":"v1.1.16-tony.2"}"#;
        let (pk_b64, sig) = sign_for_test(&seed, payload);

        assert!(verify_with_key(&pk_b64, payload, &sig).is_ok());
        assert_eq!(
            verify_with_key(&pk_b64, br#"{"version":"v1.1.16-tony.3"}"#, &sig),
            Err("signature_invalid")
        );
        assert_eq!(
            verify_with_key(UPDATE_PUBLIC_KEY, payload, &sig),
            Err("signature_invalid")
        );
    }
}
