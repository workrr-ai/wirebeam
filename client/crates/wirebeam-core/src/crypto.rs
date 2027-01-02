use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::{rngs::OsRng, RngCore};
use ring::signature::{UnparsedPublicKey, ED25519};
use std::path::Path;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid base64 key: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("Key must be exactly 32 bytes, got {0}")]
    InvalidLength(usize),
    #[error("Invalid Ed25519 signature")]
    InvalidSignature,
}

/// Curve25519 keypair whose private material is zeroed on drop.
pub struct WirebeamKeypair {
    private_bytes: [u8; 32],
    public_bytes: [u8; 32],
}

impl Drop for WirebeamKeypair {
    fn drop(&mut self) {
        self.private_bytes.zeroize();
    }
}

impl WirebeamKeypair {
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self {
            private_bytes: secret.to_bytes(),
            public_bytes: public.to_bytes(),
        }
    }

    pub fn from_private_bytes(private_bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(private_bytes);
        let public = PublicKey::from(&secret);
        Self {
            private_bytes,
            public_bytes: public.to_bytes(),
        }
    }

    pub fn from_private_base64(encoded: &str) -> Result<Self, CryptoError> {
        let mut raw = B64.decode(encoded.trim())?;
        if raw.len() != 32 {
            raw.zeroize();
            return Err(CryptoError::InvalidLength(raw.len()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        raw.zeroize();
        Ok(Self::from_private_bytes(arr))
    }

    pub fn private_base64(&self) -> String {
        B64.encode(self.private_bytes)
    }

    pub fn public_base64(&self) -> String {
        B64.encode(self.public_bytes)
    }

    pub fn static_secret(&self) -> StaticSecret {
        StaticSecret::from(self.private_bytes)
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey::from(self.public_bytes)
    }

    pub fn save_private_key(&self, path: &Path) -> Result<(), CryptoError> {
        use std::io::Write;
        let mut file = crate::config::open_secret_file_write(path)?;
        let mut encoded = self.private_base64();
        let write_res = file.write_all(encoded.as_bytes());
        encoded.zeroize();
        write_res?;
        Ok(())
    }

    pub fn load_or_generate(path: &Path) -> Result<Self, CryptoError> {
        crate::config::ensure_not_symlink(path)?;
        if path.exists() {
            let mut content = crate::config::read_secret_file_to_string(path)?;
            let kp = Self::from_private_base64(&content);
            content.zeroize();
            kp
        } else {
            let kp = Self::generate();
            kp.save_private_key(path)?;
            Ok(kp)
        }
    }
}

pub fn decode_public_key(encoded: &str) -> Result<PublicKey, CryptoError> {
    let raw = B64.decode(encoded.trim())?;
    if raw.len() != 32 {
        return Err(CryptoError::InvalidLength(raw.len()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(PublicKey::from(arr))
}

/// Generates `num_bytes` of OS-CSPRNG randomness encoded as lowercase hex.
pub fn random_hex_token(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    let mut out = String::with_capacity(num_bytes * 2);
    for b in &buf {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    buf.zeroize();
    out
}

/// Verifies a detached Ed25519 signature (base64-encoded public key and signature).
pub fn verify_ed25519_signature(
    pubkey_b64: &str,
    message: &[u8],
    sig_b64: &str,
) -> Result<(), CryptoError> {
    let pk_bytes = B64.decode(pubkey_b64.trim())?;
    if pk_bytes.len() != 32 {
        return Err(CryptoError::InvalidLength(pk_bytes.len()));
    }
    let sig_bytes = B64.decode(sig_b64.trim())?;
    let pk = UnparsedPublicKey::new(&ED25519, &pk_bytes);
    pk.verify(message, &sig_bytes)
        .map_err(|_| CryptoError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_roundtrip() {
        let kp1 = WirebeamKeypair::generate();
        let kp2 = WirebeamKeypair::from_private_base64(&kp1.private_base64()).unwrap();
        assert_eq!(kp1.public_base64(), kp2.public_base64());
    }

    #[test]
    fn verifies_ed25519_signature_and_rejects_tampering() {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_b64 = B64.encode(kp.public_key().as_ref());

        let msg = b"0.2.6:abc123:aarch64-apple-darwin:deadbeef";
        let sig_b64 = B64.encode(kp.sign(msg).as_ref());

        assert!(verify_ed25519_signature(&pub_b64, msg, &sig_b64).is_ok());
        assert!(verify_ed25519_signature(&pub_b64, b"0.2.6:tampered", &sig_b64).is_err());

        let bad_sig = B64.encode([0u8; 64]);
        assert!(verify_ed25519_signature(&pub_b64, msg, &bad_sig).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn key_save_tightens_0644_and_rejects_symlink() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("wb-key-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let key_path = dir.join("private.key");
        std::fs::write(&key_path, "old").unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let kp = WirebeamKeypair::generate();
        kp.save_private_key(&key_path).unwrap();
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let victim = dir.join("victim.key");
        std::fs::write(&victim, "keep").unwrap();
        let link = dir.join("link.key");
        symlink(&victim, &link).unwrap();
        assert!(kp.save_private_key(&link).is_err());
        assert!(WirebeamKeypair::load_or_generate(&link).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
