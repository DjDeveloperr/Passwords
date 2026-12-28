//! Byte-for-byte parity tests verifying Rust `icp-crypto` & `icp-proto` against
//! deterministic golden vectors produced by the Python `iCloud-Keychain-for-Linux` reference.

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde_json::Value;

use icp_crypto::ckks::{
    authenticated_data_v2, decrypt_item, ecies_decrypt_sf, encrypt_item, pad_iso7816, siv_unwrap,
    siv_wrap, strip_iso7816_padding, x963_kdf_sha256,
};
use icp_crypto::escrow::{
    EscrowSrpClient, HKDF_INFO_ENCRYPTION, HKDF_INFO_SIGNING, derive_ec_private_key,
    derive_symmetric_key,
};
use icp_crypto::gsa::{GsaSrpClient, decrypt_spd_cbc, derive_gsa_password};
use icp_crypto::octagon::{
    DYNAMIC_INFO_SIG_TYPE, PERMANENT_INFO_SIG_TYPE, PeerKey, PeerKeySet, STABLE_INFO_SIG_TYPE,
    UCV_FOLLOWING, derive_peer_id, prefixed_data, serialize_dynamic_info_data,
    serialize_permanent_info_data, serialize_stable_info_data,
};
use icp_crypto::passkey::{
    CborValue, b64url_decode, build_webauthn_registration, encode_cbor, sign_webauthn_assertion,
};
use icp_crypto::pcs::kdf_ctr_hmac;
use icp_crypto::secretbox;
use icp_crypto::totp;
use icp_proto::ckks::CKValue;
use icp_proto::nska;

fn load_vectors() -> Value {
    let raw = include_str!("golden_vectors.json");
    serde_json::from_str(raw).expect("valid golden_vectors.json")
}

fn dec(v: &Value, path: &[&str]) -> Vec<u8> {
    let mut cur = v;
    for k in path {
        cur = &cur[*k];
    }
    B64.decode(cur.as_str().expect("b64 string"))
        .expect("valid b64")
}

#[test]
fn golden_gsa_srp_and_spd() {
    let v = load_vectors();
    let salt = dec(&v, &["gsa", "salt"]);
    let pw = v["gsa"]["password"].as_str().unwrap();
    let iters = v["gsa"]["iterations"].as_u64().unwrap() as u32;

    assert_eq!(
        derive_gsa_password(pw, &salt, iters, "s2k").unwrap(),
        dec(&v, &["gsa", "s2k"])
    );
    assert_eq!(
        derive_gsa_password(pw, &salt, iters, "s2k_fo").unwrap(),
        dec(&v, &["gsa", "s2k_fo"])
    );

    let a_bytes = hex::decode(v["gsa"]["a"].as_str().unwrap()).unwrap();
    let mut client = GsaSrpClient::from_private_a(&a_bytes);
    assert_eq!(client.public_a(), dec(&v, &["gsa", "A"]));

    let m1 = client
        .process_challenge(
            v["gsa"]["username"].as_str().unwrap(),
            &dec(&v, &["gsa", "s2k"]),
            &salt,
            &dec(&v, &["gsa", "B"]),
        )
        .unwrap();
    assert_eq!(m1.as_slice(), dec(&v, &["gsa", "M1"]).as_slice());
    client.verify_server_m2(&dec(&v, &["gsa", "M2"])).unwrap();
    assert_eq!(client.session_key().unwrap(), dec(&v, &["gsa", "K"]).as_slice());

    let plain = decrypt_spd_cbc(client.session_key().unwrap(), &dec(&v, &["gsa", "spd_ct"])).unwrap();
    assert_eq!(plain, dec(&v, &["gsa", "spd_sample"]));
}

#[test]
fn golden_escrow_srp_and_bottle_kdf() {
    let v = load_vectors();
    let a_bytes = hex::decode(v["escrow"]["a"].as_str().unwrap()).unwrap();
    let client = EscrowSrpClient::from_private_a(&a_bytes);
    assert_eq!(client.public_a(), dec(&v, &["escrow", "A"]));

    let (m1, k) = client
        .process(
            v["escrow"]["record_id"].as_str().unwrap().as_bytes(),
            v["escrow"]["passcode"].as_str().unwrap().as_bytes(),
            &dec(&v, &["escrow", "salt"]),
            &dec(&v, &["escrow", "B"]),
        )
        .unwrap();
    assert_eq!(m1.as_slice(), dec(&v, &["escrow", "M1"]).as_slice());
    assert_eq!(k.as_slice(), dec(&v, &["escrow", "K"]).as_slice());
    let m2 = EscrowSrpClient::server_proof(&client.public_a(), &m1, &k);
    assert_eq!(m2.as_slice(), dec(&v, &["escrow", "M2"]).as_slice());

    let entropy = dec(&v, &["escrow", "bottle_entropy"]);
    let adsid = v["escrow"]["bottle_adsid"].as_str().unwrap();
    assert_eq!(
        derive_symmetric_key(&entropy, adsid).unwrap().as_slice(),
        dec(&v, &["escrow", "bottle_sym_key"]).as_slice()
    );
    let sign_sk = derive_ec_private_key(&entropy, adsid, b"Escrow Signing Key").unwrap();
    let enc_sk = derive_ec_private_key(&entropy, adsid, b"Escrow Encryption Key").unwrap();
    assert_eq!(sign_sk.to_bytes().as_slice(), dec(&v, &["escrow", "bottle_ec_sign_d"]).as_slice());
    assert_eq!(enc_sk.to_bytes().as_slice(), dec(&v, &["escrow", "bottle_ec_enc_d"]).as_slice());
    // Ensure constants compile and match
    assert_eq!(HKDF_INFO_SIGNING, b"Escrow Signing Private Key");
    assert_eq!(HKDF_INFO_ENCRYPTION, b"Escrow Encryption Private Key");
}

#[test]
fn golden_ckks_crypto_and_nska() {
    let v = load_vectors();
    assert_eq!(
        x963_kdf_sha256(&dec(&v, &["ckks", "x963_secret"]), &dec(&v, &["ckks", "x963_info"]), 48),
        dec(&v, &["ckks", "x963_out"])
    );

    let recip = PeerKey::from_x963(&dec(&v, &["ckks", "sf_recip_x963"])).unwrap();
    let expanded = nska::expand(&dec(&v, &["ckks", "sf_blob"])).unwrap();
    let dec_sf = ecies_decrypt_sf(recip.secret_key(), &expanded).unwrap();
    assert_eq!(dec_sf, dec(&v, &["ckks", "sf_plain"]));

    let siv_key = dec(&v, &["ckks", "siv_key"]);
    let siv_item_key = dec(&v, &["ckks", "siv_item_key"]);
    let siv_aad = dec(&v, &["ckks", "siv_aad"]);
    let wrapped = siv_wrap(&siv_key, &siv_item_key, &[&siv_aad]).unwrap();
    assert_eq!(wrapped, dec(&v, &["ckks", "siv_wrapped"]));
    assert_eq!(siv_unwrap(&siv_key, &wrapped, &[&siv_aad]).unwrap(), siv_item_key);

    assert_eq!(pad_iso7816(b"abc", 20, false), dec(&v, &["ckks", "pad_short"]));
    assert_eq!(pad_iso7816(&[b'a'; 20], 20, false), dec(&v, &["ckks", "pad_exact"]));
    assert_eq!(pad_iso7816(&[b'a'; 25], 20, false), dec(&v, &["ckks", "pad_long"]));
    assert_eq!(strip_iso7816_padding(&dec(&v, &["ckks", "pad_short"])).unwrap(), b"abc");

    let mut fields = BTreeMap::new();
    fields.insert("pcsservice".into(), CKValue::Int64(0));
    fields.insert("pcspublickey".into(), CKValue::Bytes(vec![0xAA, 0xBB]));
    let aad = authenticated_data_v2(
        "11111111-2222-3333-4444-555555555555",
        &fields,
        2,
        1,
        "parent-key-uuid-01",
    );
    let expected_aad: Vec<Vec<u8>> = v["ckks"]["aad_v2"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| B64.decode(s.as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(aad, expected_aad);

    let item_plain = dec(&v, &["ckks", "item_plain"]);
    let fixed_iv = dec(&v, &["ckks", "fixed_iv"]);
    let enc = encrypt_item(&siv_item_key, &item_plain, &aad, false, Some(&fixed_iv)).unwrap();
    assert_eq!(enc, dec(&v, &["ckks", "enc_item_blob"]));
    assert_eq!(decrypt_item(&siv_item_key, &enc, &aad).unwrap(), item_plain);
}

#[test]
fn golden_octagon_proto_and_signatures() {
    let v = load_vectors();
    let sign = PeerKey::from_x963(&dec(&v, &["octagon", "sign_x963"])).unwrap();
    let enc = PeerKey::from_x963(&dec(&v, &["octagon", "enc_x963"])).unwrap();
    assert_eq!(sign.public_spki(), dec(&v, &["octagon", "sign_spki"]));
    assert_eq!(enc.public_spki(), dec(&v, &["octagon", "enc_spki"]));

    let keys = PeerKeySet { signing: sign, encryption: enc };
    let perm_data = serialize_permanent_info_data(
        &keys.signing.public_spki(),
        &keys.encryption.public_spki(),
        "machine-id-01",
        "MacBookPro18,1",
        1,
        1700000000000,
    );
    assert_eq!(perm_data, dec(&v, &["octagon", "perm_bytes"]));

    let perm_sig = dec(&v, &["octagon", "perm_sig"]);
    keys.signing
        .verify_sha384(&prefixed_data(&perm_data, PERMANENT_INFO_SIG_TYPE), &perm_sig)
        .unwrap();
    let peer_id = derive_peer_id(&perm_data, &perm_sig);
    assert_eq!(peer_id, v["octagon"]["peer_id"].as_str().unwrap());

    let stable_data = serialize_stable_info_data(
        1,
        20,
        "hash-frozen",
        20,
        "hash-flex",
        "TestMac",
        "SN12345",
        "23F79",
        UCV_FOLLOWING,
        true,
    );
    assert_eq!(stable_data, dec(&v, &["octagon", "stable_bytes"]));
    keys.signing
        .verify_sha384(
            &prefixed_data(&stable_data, STABLE_INFO_SIG_TYPE),
            &dec(&v, &["octagon", "stable_sig"]),
        )
        .unwrap();

    let dyn_data = serialize_dynamic_info_data(1, &[peer_id], &[], &[]);
    assert_eq!(dyn_data, dec(&v, &["octagon", "dyn_bytes"]));
    keys.signing
        .verify_sha384(
            &prefixed_data(&dyn_data, DYNAMIC_INFO_SIG_TYPE),
            &dec(&v, &["octagon", "dyn_sig"]),
        )
        .unwrap();
}

#[test]
fn golden_pcs_passkey_totp_secretbox() {
    let v = load_vectors();

    // PCS KDF
    assert_eq!(
        kdf_ctr_hmac(&dec(&v, &["pcs", "kdf_key"]), b"label-pcs", b"ctx-pcs", 32),
        dec(&v, &["pcs", "kdf_out"])
    );

    // Passkey CBOR + Registration + Assertion
    let cbor_map = CborValue::Map(vec![
        (
            CborValue::Text("b".into()),
            CborValue::Array(vec![
                CborValue::Int(1),
                CborValue::Int(-1),
                CborValue::Int(0),
                CborValue::Int(24),
                CborValue::Int(256),
            ]),
        ),
        (CborValue::Text("a".into()), CborValue::Bytes(vec![1, 2])),
        (CborValue::Text("c".into()), CborValue::Text("hi".into())),
        (CborValue::Text("d".into()), CborValue::Bool(true)),
    ]);
    assert_eq!(encode_cbor(&cbor_map), dec(&v, &["passkey", "cbor_sample"]));

    let raw_97 = dec(&v, &["passkey", "raw_97"]);
    let cred_id = dec(&v, &["passkey", "cred_id"]);
    let reg = build_webauthn_registration("example.com", &cred_id, &raw_97).unwrap();
    assert_eq!(reg.credential_id, v["passkey"]["registration"]["credentialId"].as_str().unwrap());
    assert_eq!(reg.attestation_object, v["passkey"]["registration"]["attestationObject"].as_str().unwrap());
    assert_eq!(reg.authenticator_data, v["passkey"]["registration"]["authenticatorData"].as_str().unwrap());
    assert_eq!(reg.public_key, v["passkey"]["registration"]["publicKey"].as_str().unwrap());

    let client_data = dec(&v, &["passkey", "client_data"]);
    let assertion = sign_webauthn_assertion(
        "example.com",
        &cred_id,
        b"user-handle-01",
        &raw_97,
        &client_data,
    )
    .unwrap();
    assert_eq!(
        assertion.authenticator_data,
        v["passkey"]["assertion_auth_data"].as_str().unwrap()
    );
    assert!(!b64url_decode(&assertion.signature).unwrap().is_empty());

    // TOTP
    let totp_res = totp::generate(
        v["totp"]["uri"].as_str().unwrap(),
        Some(v["totp"]["now"].as_u64().unwrap()),
    )
    .unwrap();
    assert_eq!(totp_res.code, v["totp"]["code"].as_str().unwrap());
    assert_eq!(totp_res.expires, v["totp"]["expires"].as_u64().unwrap());
    assert_eq!(totp_res.period, v["totp"]["period"].as_u64().unwrap());

    // SecretBox (XSalsa20-Poly1305)
    let sb_key: [u8; 32] = dec(&v, &["secretbox", "key"]).try_into().unwrap();
    let sb_nonce: [u8; 24] = dec(&v, &["secretbox", "nonce"]).try_into().unwrap();
    let sb_plain = dec(&v, &["secretbox", "plain"]);
    let sb_ct = secretbox::seal_with_nonce(&sb_key, &sb_nonce, &sb_plain).unwrap();
    assert_eq!(sb_ct, dec(&v, &["secretbox", "ct"]));
    assert_eq!(secretbox::open(&sb_key, &sb_ct).unwrap(), sb_plain);
}
