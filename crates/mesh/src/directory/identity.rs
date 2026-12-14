use aws_lc_rs::{
    agreement::{PrivateKey, UnparsedPublicKey, X25519, agree},
    digest::{SHA256, digest},
    hmac,
    signature::{Ed25519KeyPair, KeyPair},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use concord_platform::HomeDir;
use serde::{Deserialize, Serialize};
use std::{fs::File, io, sync::Arc};
use uuid::Uuid;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Seeds {
    signing: String,
    transport: String,
}

pub(crate) struct Identity {
    pub(crate) id: String,
    pub(crate) signing_public: String,
    pub(crate) uuid: String,
    pub(crate) encryption: String,
    pub(crate) decryption: String,
    secret: PrivateKey,
    signing: Ed25519KeyPair,
}
pub(super) struct Local {
    pub key: Arc<Identity>,
    _lock: File,
}

pub fn hash(bytes: &[u8]) -> String {
    digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn raw(text: &str) -> io::Result<[u8; 32]> {
    let mut buf = [0; 32];
    if text.len() != 43 || B64.decode_slice(text, &mut buf) != Ok(32) || buf == [0; 32] {
        return Err(invalid("invalid mesh key material"));
    }
    Ok(buf)
}

pub(crate) fn valid_id(id: &str) -> bool {
    (1..=63).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

impl Local {
    pub fn load(home: &HomeDir, existing: bool, explicit: Option<&str>) -> io::Result<Self> {
        let lock = home.lock_private("mesh-key.lock")?;
        let key = Identity::read(home, existing, explicit)?;
        Ok(Self {
            key: Arc::new(key),
            _lock: lock,
        })
    }
}
impl Identity {
    fn read(home: &HomeDir, existing: bool, explicit: Option<&str>) -> io::Result<Self> {
        let seeds: Seeds = match home.read_bounded("mesh-key.json", 4096) {
            Ok(buf) => serde_json::from_slice(&buf)
                .map_err(|_| invalid("unreadable mesh-key.json; restore identity"))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound && !existing => {
                let seeds = Seeds {
                    signing: B64.encode(rand::random::<[u8; 32]>()),
                    transport: B64.encode(rand::random::<[u8; 32]>()),
                };
                home.write_private("mesh-key.json", &serde_json::to_vec(&seeds)?)?;
                seeds
            }
            Err(e) => return Err(e),
        };
        let signing = Ed25519KeyPair::from_seed_unchecked(&raw(&seeds.signing)?)
            .map_err(|_| invalid("invalid signing seed"))?;
        let signed = signing.public_key().as_ref();
        let derived = hash(&[b"key:".as_slice(), signed].concat());
        let id = explicit.unwrap_or(&derived[..12]).to_owned();
        if !valid_id(&id) {
            return Err(invalid("invalid directory ID"));
        }
        let secret = PrivateKey::from_private_key(&X25519, &raw(&seeds.transport)?)
            .map_err(|_| invalid("invalid transport seed"))?;
        let public = B64.encode(
            secret
                .compute_public_key()
                .map_err(|_| invalid("invalid public key"))?
                .as_ref(),
        );
        let uuid = Uuid::parse_str(&hash(format!("mesh-device:{public}").as_bytes())[..32])
            .map_err(|_| invalid("bad device uuid"))?
            .to_string();
        Ok(Self {
            id,
            uuid,
            secret,
            signing_public: B64.encode(signed),
            signing,
            encryption: format!("mlkem768x25519plus.native.0rtt.{public}"),
            decryption: format!("mlkem768x25519plus.native.600s.{}", seeds.transport),
        })
    }

    pub(crate) fn pair(&self, public: &str, from: &str, to: &str) -> io::Result<[u8; 16]> {
        let key = raw(public
            .strip_prefix("mlkem768x25519plus.native.0rtt.")
            .ok_or_else(|| invalid("unsupported peer cipher"))?)?;
        let peer = UnparsedPublicKey::new(&X25519, key);
        agree(
            &self.secret,
            peer,
            invalid("invalid X25519 peer"),
            |shared| {
                let key = hmac::Key::new(hmac::HMAC_SHA256, shared);
                let tag = hmac::sign(&key, format!("mesh-v2/vless\0{from}\0{to}").as_bytes());
                let mut out = [0; 16];
                out.copy_from_slice(&tag.as_ref()[..16]);
                Ok(out)
            },
        )
    }

    pub(crate) fn sign(&self, method: &str, path: &str, time: u64, body: &[u8]) -> String {
        let text = format!("{method}\n{path}\n{time}\n{}\n{}", hash(body), self.id);
        B64.encode(self.signing.sign(text.as_bytes()).as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exclusive_creation_and_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::new(dir.path());
        assert!(Local::load(&home, true, None).is_err());
        let first = Local::load(&home, false, None).unwrap();
        assert!(Local::load(&home, false, None).is_err());
        let saved = first.key.id.clone();
        drop(first);
        assert_eq!(Local::load(&home, true, None).unwrap().key.id, saved);
        home.write_private("mesh-key.json", b"{}").unwrap();
        assert!(Local::load(&home, false, None).is_err());
        assert_eq!(home.read("mesh-key.json").unwrap(), b"{}");
    }
    #[test]
    fn opposite_ends_agree_only_in_one_direction() {
        let make = |d: &tempfile::TempDir, id| {
            Local::load(&HomeDir::new(d.path()), false, Some(id))
                .unwrap()
                .key
        };
        let (p, q) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, b) = (make(&p, "a"), make(&q, "b"));
        let forward = a.pair(&b.encryption, "a", "b").unwrap();
        assert_eq!(forward, b.pair(&a.encryption, "a", "b").unwrap());
        assert_ne!(forward, b.pair(&a.encryption, "b", "a").unwrap());
        assert!(
            a.pair(&format!("{}.other", b.encryption), "a", "b")
                .is_err()
        );
    }
}
