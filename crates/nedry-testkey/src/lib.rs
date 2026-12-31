//! A software passkey. For tests only: it signs whatever it is told, including forged answers.

pub mod github;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use nedry_core::{APPROVE_CONTEXT, Assertion, ENROLL_CONTEXT, NewPasskey, b64, challenge, random_id, sha256};

pub struct SoftKey {
    pub id: String,
    es256: EcdsaKeyPair,
    mldsa65: PqdsaKeyPair,
}

/// What to get wrong. The default is a correct answer.
#[derive(Default)]
pub struct Forge {
    pub kind: Option<&'static str>,
    pub origin: Option<&'static str>,
    pub rp_id: Option<&'static str>,
    pub cross_origin: bool,
    pub challenge: Option<Vec<u8>>,
    pub flags: Option<u8>,
    pub context: Option<&'static [u8]>,
}

impl SoftKey {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        SoftKey {
            id: random_id().unwrap(),
            es256: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
            mldsa65: PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap(),
        }
    }
    pub fn es256_public(&self) -> Vec<u8> {
        self.es256.public_key().as_ref().to_vec()
    }
    pub fn mldsa65_public(&self) -> Vec<u8> {
        self.mldsa65.public_key().as_ref().to_vec()
    }

    /// `signed_text` is the name of the hub in a correct one.
    pub fn enroll(&self, signed_text: &[u8], origin: &str, rp_id: &str) -> NewPasskey {
        self.prove(ENROLL_CONTEXT, signed_text, origin, rp_id)
    }

    /// The public keys, and a signature with them for some use.
    pub fn prove(&self, context: &'static [u8], signed_text: &[u8], origin: &str, rp_id: &str) -> NewPasskey {
        let forge = Forge { challenge: Some(challenge(context, signed_text)), context: Some(context), ..Forge::default() };
        NewPasskey {
            es256: b64(&self.es256_public()),
            mldsa65: b64(&self.mldsa65_public()),
            assertion: self.sign(signed_text, origin, rp_id, &forge),
        }
    }

    pub fn sign(&self, request: &[u8], origin: &str, rp_id: &str, forge: &Forge) -> Assertion {
        let client_data = serde_json::json!({
            "type": forge.kind.unwrap_or("webauthn.get"),
            "challenge": b64(&forge.challenge.clone().unwrap_or_else(|| challenge(APPROVE_CONTEXT, request))),
            "origin": forge.origin.unwrap_or(origin),
            "crossOrigin": forge.cross_origin,
        })
        .to_string();
        let mut auth_data = sha256(&[forge.rp_id.unwrap_or(rp_id).as_bytes()]);
        auth_data.push(forge.flags.unwrap_or(0x05));
        auth_data.extend_from_slice(&[0; 4]);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&sha256(&[client_data.as_bytes()]));
        let es256 = self.es256.sign(&SystemRandom::new(), &signed).unwrap();
        let mut mldsa = vec![0; ML_DSA_65_SIGNING.signature_len()];
        self.mldsa65.sign_with_context(request, forge.context.unwrap_or(APPROVE_CONTEXT), &mut mldsa).unwrap();
        Assertion {
            credential_id: self.id.clone(),
            client_data: b64(client_data.as_bytes()),
            authenticator_data: b64(&auth_data),
            es256: b64(es256.as_ref()),
            mldsa65: b64(&mldsa),
        }
    }
}
