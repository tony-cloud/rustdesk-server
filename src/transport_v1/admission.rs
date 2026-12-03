use super::{
    valid_identity, ADMISSION_LIFETIME_SECS, CLOCK_SKEW_SECS, MAX_FRAME_BYTES, PEER_QUIC_RECOVERY,
    QUIC_LEG_MASK, VERSION,
};
use hbb_common::{
    anyhow::{anyhow, ensure, Context},
    protobuf::{rt::WireType, CodedInputStream, Message},
    rendezvous_proto::{ConnType, TransportAdmission, TransportAdmissionClaims, TransportRole},
    sodiumoxide::crypto::sign,
    ResultType,
};

const ADMISSION_DOMAIN: &[u8] = b"RustDesk relay admission v1\0";
const HOST_PROOF_DOMAIN: &[u8] = b"RustDesk transport host proof v1\0";

pub fn sign_admission(
    claims: &TransportAdmissionClaims,
    sk: &sign::SecretKey,
) -> ResultType<TransportAdmission> {
    validate_claims(claims)?;
    let claims = claims
        .write_to_bytes()
        .context("Could not encode admission claims")?;
    let signed = signature_input(ADMISSION_DOMAIN, &claims)?;
    validate_peer_selection_field(&claims)?;
    Ok(TransportAdmission {
        claims: claims.into(),
        signature: sign::sign_detached(&signed, sk).to_bytes().to_vec().into(),
        ..Default::default()
    })
}

pub fn verify_admission(
    ticket: &TransportAdmission,
    pk: &sign::PublicKey,
    issuer: &str,
    audience: &str,
    now_unix: u64,
    min_issue_exclusive: Option<u64>,
) -> ResultType<TransportAdmissionClaims> {
    verify_signature(ADMISSION_DOMAIN, &ticket.claims, &ticket.signature, pk)?;
    validate_peer_selection_field(&ticket.claims)?;
    let claims = TransportAdmissionClaims::parse_from_bytes(&ticket.claims)
        .context("Invalid admission claims")?;
    validate_claims(&claims)?;
    ensure!(claims.issuer == issuer, "Unexpected admission issuer");
    ensure!(
        claims.relay_audience == audience,
        "Unexpected admission audience"
    );
    ensure!(
        now_unix
            .checked_add(CLOCK_SKEW_SECS)
            .is_some_and(|latest_issue| claims.issued_at <= latest_issue),
        "Admission issue time is in the future"
    );
    ensure!(
        claims
            .expires
            .checked_add(CLOCK_SKEW_SECS)
            .is_some_and(|expiry| now_unix < expiry),
        "Admission expired"
    );
    if let Some(cutoff) = min_issue_exclusive {
        ensure!(
            claims.issued_at > cutoff,
            "Admission predates the issuer cutoff"
        );
    }
    Ok(claims)
}

pub fn verify_host_proof(
    claim_bytes: &[u8],
    signature: &[u8],
    pinned: &sign::PublicKey,
) -> ResultType<()> {
    verify_signature(HOST_PROOF_DOMAIN, claim_bytes, signature, pinned)
}

fn validate_claims(claims: &TransportAdmissionClaims) -> ResultType<()> {
    ensure!(claims.version == VERSION, "Unsupported admission version");
    ensure!(valid_identity(&claims.issuer), "Invalid admission issuer");
    ensure!(
        valid_identity(&claims.relay_audience),
        "Invalid admission audience"
    );
    ensure!(valid_identity(&claims.target), "Invalid admission target");
    ensure!(
        claims.pairing_id.len() == 16 && claims.attempt_id.len() == 16 && claims.nonce.len() == 16,
        "Invalid admission identifier length"
    );
    ensure!(
        matches!(
            claims.role.enum_value(),
            Ok(TransportRole::TRANSPORT_ROLE_VIEWER | TransportRole::TRANSPORT_ROLE_HOST)
        ),
        "Unsupported admission role"
    );
    ensure!(
        matches!(
            claims.purpose.enum_value(),
            Ok(ConnType::DEFAULT_CONN | ConnType::FILE_TRANSFER)
        ),
        "Unsupported admission purpose"
    );
    ensure!(
        claims.allowed_leg_mask == QUIC_LEG_MASK && claims.mixed_alias_sha256.is_none(),
        "Unsupported admission leg profile"
    );
    ensure!(
        matches!(
            claims.negotiated_peer_features,
            None | Some(PEER_QUIC_RECOVERY)
        ),
        "Unsupported admission peer profile"
    );
    ensure!(
        claims
            .expires
            .checked_sub(claims.issued_at)
            .is_some_and(|lifetime| (1..=ADMISSION_LIFETIME_SECS).contains(&lifetime)),
        "Invalid admission lifetime"
    );
    Ok(())
}

fn validate_peer_selection_field(claims: &[u8]) -> ResultType<()> {
    let mut wire = CodedInputStream::from_bytes(claims);
    let mut selected = false;
    while let Some(tag) = wire.read_raw_tag_or_eof()? {
        if tag >> 3 == 14 {
            ensure!(
                tag == 112 && !selected,
                "Invalid admission peer selection field"
            );
            selected = true;
        }
        let kind = WireType::new(tag & 7).context("Invalid admission field wire type")?;
        wire.skip_field(kind)?;
    }
    Ok(())
}

fn verify_signature(
    domain: &[u8],
    claims: &[u8],
    signature: &[u8],
    pk: &sign::PublicKey,
) -> ResultType<()> {
    let signed = signature_input(domain, claims)?;
    let signature = sign::Signature::from_bytes(signature)
        .map_err(|_| anyhow!("Invalid transport signature encoding"))?;
    ensure!(
        sign::verify_detached(&signature, &signed, pk),
        "Invalid transport signature"
    );
    Ok(())
}

fn signature_input(domain: &[u8], claims: &[u8]) -> ResultType<Vec<u8>> {
    ensure!(
        !claims.is_empty() && claims.len() <= MAX_FRAME_BYTES,
        "Invalid signed transport claims length"
    );
    Ok([domain, claims].concat())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use hbb_common::protobuf::EnumOrUnknown;

    fn claims() -> TransportAdmissionClaims {
        TransportAdmissionClaims {
            version: VERSION,
            issuer: "issuer".into(),
            relay_audience: "relay".into(),
            pairing_id: vec![1; 16].into(),
            attempt_id: vec![2; 16].into(),
            role: TransportRole::TRANSPORT_ROLE_VIEWER.into(),
            target: "100".into(),
            purpose: ConnType::FILE_TRANSFER.into(),
            allowed_leg_mask: QUIC_LEG_MASK,
            issued_at: 1000,
            expires: 1030,
            nonce: vec![3; 16].into(),
            ..Default::default()
        }
    }

    #[test]
    fn admission_enforces_signature_profile_binding_and_clock_bounds() {
        hbb_common::sodiumoxide::init().unwrap();
        let (pk, sk) = sign::keypair_from_seed(&sign::Seed([7; sign::SEEDBYTES]));
        let (other_pk, _) = sign::keypair_from_seed(&sign::Seed([8; sign::SEEDBYTES]));
        let claims = claims();
        let ticket = sign_admission(&claims, &sk).unwrap();
        assert_eq!(
            STANDARD.encode(&ticket.claims),
            "CAESBmlzc3VlchoFcmVsYXkiEAEBAQEBAQEBAQEBAQEBAQEqEAICAgICAgICAgICAgICAgIwAToDMTAwQAFIAVDoB1iGCGIQAwMDAwMDAwMDAwMDAwMDAw=="
        );
        assert_eq!(
            STANDARD.encode(&ticket.signature),
            "PkMPKYcrkEgYtTkjJGonW0reZ1l1ZW4YuyhbKCjlP5VKcxwnQDQyhV0RWEvXSq7GPgqz3AE37uhDIfwGzk2bBg=="
        );
        let verify = |ticket: &TransportAdmission, now, cutoff| {
            verify_admission(ticket, &pk, "issuer", "relay", now, cutoff)
        };
        assert_eq!(verify(&ticket, 995, Some(999)).unwrap(), claims);
        assert!(verify(&ticket, 994, None).is_err());
        assert!(verify(&ticket, 1034, None).is_ok());
        assert!(verify(&ticket, 1035, None).is_err());
        assert!(verify(&ticket, 1000, Some(1000)).is_err());
        assert!(verify(&ticket, u64::MAX, None).is_err());
        assert!(verify_admission(&ticket, &pk, "wrong", "relay", 1000, None).is_err());
        assert!(verify_admission(&ticket, &pk, "issuer", "wrong", 1000, None).is_err());
        assert!(verify_admission(&ticket, &other_pk, "issuer", "relay", 1000, None).is_err());

        let mut modified = ticket.clone();
        let mut tampered = modified.claims.to_vec();
        tampered[0] ^= 1;
        modified.claims = tampered.into();
        assert!(verify(&modified, 1000, None).is_err());

        let invalid: [fn(&mut TransportAdmissionClaims); 13] = [
            |claims| claims.version = 0,
            |claims| claims.issuer.clear(),
            |claims| claims.relay_audience = " ".into(),
            |claims| claims.target = "a".repeat(257),
            |claims| claims.pairing_id.clear(),
            |claims| claims.attempt_id = vec![2; 17].into(),
            |claims| claims.nonce.clear(),
            |claims| claims.role = TransportRole::TRANSPORT_ROLE_UNSPECIFIED.into(),
            |claims| claims.role = EnumOrUnknown::from_i32(123),
            |claims| claims.purpose = ConnType::PORT_FORWARD.into(),
            |claims| claims.allowed_leg_mask = QUIC_LEG_MASK | 2,
            |claims| claims.mixed_alias_sha256 = Some(Default::default()),
            |claims| claims.expires = claims.issued_at,
        ];
        for (index, alter) in invalid.into_iter().enumerate() {
            let mut invalid_claims = claims.clone();
            alter(&mut invalid_claims);
            assert!(
                sign_admission(&invalid_claims, &sk).is_err(),
                "case {index}"
            );
            let encoded = invalid_claims.write_to_bytes().unwrap();
            assert!(
                verify(&raw_ticket(encoded, &sk), 1000, None).is_err(),
                "case {index}"
            );
        }

        let mut excessive_lifetime = claims;
        excessive_lifetime.expires += 1;
        assert!(verify(
            &raw_ticket(excessive_lifetime.write_to_bytes().unwrap(), &sk),
            1000,
            None
        )
        .is_err());
        assert!(verify(&raw_ticket(vec![0; MAX_FRAME_BYTES + 1], &sk), 1000, None).is_err());
    }

    #[test]
    fn signed_peer_selection_accepts_one_varint_with_the_recovery_mask() {
        hbb_common::sodiumoxide::init().unwrap();
        let (pk, sk) = sign::keypair_from_seed(&sign::Seed([7; sign::SEEDBYTES]));
        let base = claims().write_to_bytes().unwrap();
        let verify = |tail: &[u8]| {
            let ticket = raw_ticket([base.as_slice(), tail].concat(), &sk);
            verify_admission(&ticket, &pk, "issuer", "relay", 1000, None)
        };
        assert_eq!(verify(&[]).unwrap().negotiated_peer_features, None);
        assert_eq!(
            verify(&[112, 0x11]).unwrap().negotiated_peer_features,
            Some(PEER_QUIC_RECOVERY)
        );
        for invalid in [
            &[112, 0][..],
            &[112, 1],
            &[112, 0x19],
            &[112, 0x11, 112, 0x11],
            &[114, 1, 0x11],
            &[112, 0x11, 114, 1, 0x11],
        ] {
            assert!(verify(invalid).is_err(), "accepted {invalid:?}");
        }
    }

    fn raw_ticket(claims: Vec<u8>, sk: &sign::SecretKey) -> TransportAdmission {
        let signature = sign::sign_detached(&[ADMISSION_DOMAIN, &claims].concat(), sk);
        TransportAdmission {
            claims: claims.into(),
            signature: signature.to_bytes().to_vec().into(),
            ..Default::default()
        }
    }

    #[test]
    fn host_proof_accepts_the_exact_registration_vector_and_its_own_domain() {
        hbb_common::sodiumoxide::init().unwrap();
        let (pk, sk) = sign::keypair_from_seed(&sign::Seed([7; sign::SEEDBYTES]));
        let original = STANDARD
            .decode("ChAEBAQEBAQEBAQEBAQEBAQEEhAFBQUFBQUFBQUFBQUFBQUFGiAGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBiCBCCoGaXNzdWVyMgMxMDA=")
            .unwrap();
        let proof = STANDARD
            .decode("9BN0umEzYne67Kj6L+egpEIdCu0VfKgEE+9V4vGdCM71CibOpTRea3gMUsCAhMSYTS5Tpx3LR83t5r7oC7lVBw==")
            .unwrap();
        verify_host_proof(&original, &proof, &pk).unwrap();
        let other_domain = raw_ticket(original.clone(), &sk);
        assert!(verify_host_proof(&original, &other_domain.signature, &pk).is_err());
        let ticket = TransportAdmission {
            claims: original.into(),
            signature: proof.into(),
            ..Default::default()
        };
        assert!(verify_admission(&ticket, &pk, "issuer", "relay", 1000, None).is_err());
        assert!(verify_host_proof(&vec![0; MAX_FRAME_BYTES + 1], &ticket.signature, &pk).is_err());
    }
}
