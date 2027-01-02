//! The key with which this host signs what it sends to the keeper, and what the owner tells the keeper about this host.

use std::path::Path;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use nedry_core::{
    ACCESS_HOST_CONTEXT, Assertion, HostSeal, HostTrust, Order, OrderKind, PULL_HOST_CONTEXT, PUSH_HOST_CONTEXT, Question,
    SEE_HOST_CONTEXT, SealedQuestion, TrustedKey, b64, challenge, host_key_id, unb64,
};

use crate::config;

pub const USAGE: &str = "\
nedry keeper trust    print what the keeper has to know to believe this host: its public keys, and who approves here
Give it to the keeper in its own terminal, never through the hub. For example:
  sudo nedry keeper trust | ssh hub docker exec -i nedry-keeper nedry-keeper trust
Do it again after you add or remove a passkey.
Options: --config DIR (default /etc/nedry)";

pub fn main(args: &[String]) -> i32 {
    let dir = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["trust"] => "/etc/nedry".to_owned(),
        ["trust", "--config", dir] => (*dir).to_owned(),
        _ => {
            eprintln!("{USAGE}");
            return 2;
        }
    };
    let said = if rustix::process::geteuid().is_root() {
        trust(Path::new(&dir))
            .and_then(|t| Ok((HostKey::load(Path::new(&dir))?.id(), serde_json::to_string(&t).map_err(|e| e.to_string())?)))
    } else {
        Err("only root can do this (sudo)".into())
    };
    match said {
        Ok((id, text)) => {
            // Not with the rest, which goes to the keeper: this is to compare with what it says.
            eprintln!("The keys of this host: {}", id.get(..16).unwrap_or(&id));
            println!("{text}");
            0
        }
        Err(e) => {
            eprintln!("nedry: {e}");
            1
        }
    }
}

fn trust(dir: &Path) -> Result<HostTrust, String> {
    let config = config::load(dir)?;
    config.github()?;
    let approvers = config::approvers(dir)?;
    if approvers.is_empty() {
        return Err("nobody approves here yet: sudo nedry approver add NAME".into());
    }
    let (es256, mldsa65) = HostKey::load(dir)?.public();
    let approvers = approvers.into_iter().map(|k| TrustedKey {
        approver: k.approver,
        credential_id: k.credential_id,
        es256: b64(&k.es256),
        mldsa65: b64(&k.mldsa65),
        policy: k.policy,
    });
    Ok(HostTrust {
        v: 1,
        host: config.host,
        es256,
        mldsa65,
        origin: config.origin,
        rp_id: config.hub_name,
        approvers: approvers.collect(),
    })
}

/// Made the first time.
pub struct HostKey {
    es256: EcdsaKeyPair,
    mldsa65: PqdsaKeyPair,
}

impl HostKey {
    pub fn load(dir: &Path) -> Result<HostKey, String> {
        let bad = |_| "keeper-key is not valid: delete it, and add this host to the keeper again".to_owned();
        let text = config::secret(dir, "keeper-key", || {
            let no = |_| "a key could not be made".to_owned();
            let es256 = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).map_err(no)?;
            let mldsa65 = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(no)?;
            let (one, two) = (es256.to_pkcs8v1().map_err(no)?, mldsa65.to_pkcs8v1().map_err(no)?);
            Ok(format!("{}\n{}\n", b64(one.as_ref()), b64(two.as_ref())))
        })?;
        let mut parts = text.lines().map(|l| unb64(l).unwrap_or_default());
        let (one, two) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
        Ok(HostKey {
            es256: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &one).map_err(bad)?,
            mldsa65: PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &two).map_err(bad)?,
        })
    }

    fn public(&self) -> (String, String) {
        (b64(self.es256.public_key().as_ref()), b64(self.mldsa65.public_key().as_ref()))
    }

    fn id(&self) -> String {
        let (es256, mldsa65) = self.public();
        host_key_id(&es256, &mldsa65)
    }

    fn seal(&self, bytes: &[u8], context: &[u8]) -> Result<HostSeal, String> {
        let no = |_| "it could not be signed".to_owned();
        let es256 = self.es256.sign(&SystemRandom::new(), &challenge(context, bytes)).map_err(no)?;
        let mut mldsa65 = vec![0; ML_DSA_65_SIGNING.signature_len()];
        self.mldsa65.sign_with_context(bytes, context, &mut mldsa65).map_err(no)?;
        Ok(HostSeal { es256: b64(es256.as_ref()), mldsa65: b64(&mldsa65) })
    }

    /// For the keeper: what was approved here, with the signature of this host next to the one of the approver.
    pub fn order(&self, kind: OrderKind, bytes: &[u8], answer: &Assertion) -> Result<Order, String> {
        let context = match kind {
            OrderKind::Push => PUSH_HOST_CONTEXT,
            OrderKind::Access => ACCESS_HOST_CONTEXT,
            OrderKind::Pull => PULL_HOST_CONTEXT,
        };
        Ok(Order { kind, bytes: b64(bytes), host: self.seal(bytes, context)?, answer: answer.clone() })
    }

    /// For the keeper: a question that the policy of this host allows.
    pub fn question(&self, question: &Question) -> Result<SealedQuestion, String> {
        let bytes = serde_json::to_vec(question).map_err(|e| e.to_string())?;
        Ok(SealedQuestion { bytes: b64(&bytes), host: self.seal(&bytes, SEE_HOST_CONTEXT)? })
    }
}
