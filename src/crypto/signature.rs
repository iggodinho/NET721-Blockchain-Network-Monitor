// src/crypto/signature.rs
use anyhow::{Result, anyhow};
use base64::{Engine as _, engine::general_purpose};
use ring::rand::SystemRandom;
use ring::signature::KeyPair;
use ring::{digest, signature};
use std::fs;
use std::path::Path;

pub struct CryptoManager {
    rng: SystemRandom,
    key_pair: Option<signature::Ed25519KeyPair>,
}

impl CryptoManager {
    pub fn new() -> Self {
        Self {
            rng: SystemRandom::new(),
            key_pair: None,
        }
    }

    pub fn generate_keypair(&mut self) -> Result<()> {
        let pkcs8_bytes = signature::Ed25519KeyPair::generate_pkcs8(&self.rng)
            .map_err(|e| anyhow!("Key generation failed: {:?}", e))?;
        let key_pair = signature::Ed25519KeyPair::from_pkcs8(pkcs8_bytes.as_ref())
            .map_err(|e| anyhow!("Key parsing failed: {:?}", e))?;
        self.key_pair = Some(key_pair);
        Ok(())
    }

    pub fn load_or_generate_keypair(&mut self, path: &Path) -> Result<()> {
        if path.exists() {
            let bytes = fs::read(path)?;
            let key_pair = signature::Ed25519KeyPair::from_pkcs8(&bytes)
                .map_err(|e| anyhow!("Key parsing failed: {:?}", e))?;
            self.key_pair = Some(key_pair);
            return Ok(());
        }

        let pkcs8_bytes = signature::Ed25519KeyPair::generate_pkcs8(&self.rng)
            .map_err(|e| anyhow!("Key generation failed: {:?}", e))?;
        fs::create_dir_all(path.parent().unwrap_or_else(|| Path::new(".")))?;
        fs::write(path, pkcs8_bytes.as_ref())?;

        let key_pair = signature::Ed25519KeyPair::from_pkcs8(pkcs8_bytes.as_ref())
            .map_err(|e| anyhow!("Key parsing failed: {:?}", e))?;
        self.key_pair = Some(key_pair);
        Ok(())
    }

    pub fn sign_data(&self, data: &[u8]) -> Result<String> {
        let key_pair = self
            .key_pair
            .as_ref()
            .ok_or_else(|| anyhow!("Key pair not generated"))?;
        let signature = key_pair.sign(data);
        Ok(general_purpose::STANDARD.encode(signature.as_ref()))
    }

    pub fn compute_hash(data: &[u8]) -> String {
        let hash = digest::digest(&digest::SHA256, data);
        general_purpose::STANDARD.encode(hash.as_ref())
    }

    pub fn verify_signature(public_key: &[u8], data: &[u8], signature: &[u8]) -> Result<bool> {
        let peer_public_key = signature::UnparsedPublicKey::new(&signature::ED25519, public_key);
        match peer_public_key.verify(data, signature) {
            Ok(()) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    pub fn get_public_key(&self) -> Option<Vec<u8>> {
        self.key_pair
            .as_ref()
            .map(|kp| kp.public_key().as_ref().to_vec())
    }
}
