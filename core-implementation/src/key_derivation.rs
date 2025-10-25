// Key Derivation Module for Zk-Headstash
// Simplified from Zcash ZIP-32 specification

use sha2::{Sha256, Digest};

/// Simplified key derivation structure
/// Omits: dk (diversifying key), ak (authorizing spending key), 
/// nk (nullifier private key), ovk (outgoing viewing key)
#[derive(Debug, Clone)]
pub struct SimplifiedKeyDerivation {
    /// Spending key (simplified)
    pub spending_key: [u8; 32],
    /// Incoming viewing key
    pub ivk: [u8; 32],
    /// Payment address
    pub payment_address: [u8; 32],
}

/// Domain separation tags for consistent hashing
pub const DST_KEY_DERIVATION: &[u8] = b"zk-headstash-key-derivation";
pub const DST_NOTE_COMMITMENT: &[u8] = b"zk-headstash-note-commitment";
pub const DST_NULLIFIER: &[u8] = b"zk-headstash-nullifier";

/// Key derivation function using SHA-256
pub fn derive_key(seed: &[u8], dst: &[u8], info: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(seed);
    hasher.update(dst);
    hasher.update(info);
    hasher.finalize().into()
}

/// Generate simplified key derivation from seed
pub fn generate_keys(seed: &[u8]) -> SimplifiedKeyDerivation {
    // Derive spending key
    let spending_key = derive_key(seed, DST_KEY_DERIVATION, b"spending");
    
    // Derive incoming viewing key
    let ivk = derive_key(&spending_key, DST_KEY_DERIVATION, b"ivk");
    
    // Derive payment address
    let payment_address = derive_key(&ivk, DST_KEY_DERIVATION, b"address");
    
    SimplifiedKeyDerivation {
        spending_key,
        ivk,
        payment_address,
    }
}

/// Validate key derivation consistency
pub fn validate_key_derivation(keys: &SimplifiedKeyDerivation) -> bool {
    // Basic validation - ensure keys are non-zero and properly sized
    keys.spending_key != [0u8; 32] &&
    keys.ivk != [0u8; 32] &&
    keys.payment_address != [0u8; 32]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_derivation() {
        let seed = b"test-seed-for-key-derivation";
        let keys = generate_keys(seed);
        
        assert!(validate_key_derivation(&keys));
        assert_ne!(keys.spending_key, [0u8; 32]);
        assert_ne!(keys.ivk, [0u8; 32]);
        assert_ne!(keys.payment_address, [0u8; 32]);
    }
    
    #[test]
    fn test_deterministic_derivation() {
        let seed = b"deterministic-test-seed";
        let keys1 = generate_keys(seed);
        let keys2 = generate_keys(seed);
        
        assert_eq!(keys1.spending_key, keys2.spending_key);
        assert_eq!(keys1.ivk, keys2.ivk);
        assert_eq!(keys1.payment_address, keys2.payment_address);
    }
}
