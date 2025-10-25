// Poseidon Hash Implementation for Zk-Headstash

use ark_ff::{PrimeField, Field};
use ark_ec::CurveGroup;
use ark_bn254::{Fr, G1Projective};
use std::marker::PhantomData;

#[derive(Debug, Clone)]
pub struct PoseidonParams {
    pub full_rounds: usize,
    pub partial_rounds: usize,
    pub round_constants: Vec<Vec<Fr>>,
    pub mds_matrix: Vec<Vec<Fr>>,
    pub state_size: usize,
}

impl PoseidonParams {
    pub fn bn254() -> Self {
        let state_size = 3;
        let full_rounds = 8;
        let partial_rounds = 56;
        
        let mut round_constants = Vec::new();
        for _ in 0..(full_rounds + partial_rounds) {
            let mut round = Vec::new();
            for _ in 0..state_size {
                round.push(Fr::from(rand::random::<u64>()));
            }
            round_constants.push(round);
        }
        
        let mut mds_matrix = Vec::new();
        for _ in 0..state_size {
            let mut row = Vec::new();
            for _ in 0..state_size {
                row.push(Fr::from(rand::random::<u64>()));
            }
            mds_matrix.push(row);
        }
        
        Self {
            full_rounds,
            partial_rounds,
            round_constants,
            mds_matrix,
            state_size,
        }
    }
}

pub struct PoseidonHash<F: PrimeField> {
    params: PoseidonParams,
    _phantom: PhantomData<F>,
}

impl<F: PrimeField> PoseidonHash<F> {
    pub fn new(params: PoseidonParams) -> Self {
        Self {
            params,
            _phantom: PhantomData,
        }
    }
    
    pub fn hash_single(&self, input: F) -> F {
        self.hash_multiple(&[input])
    }
    
    pub fn hash_multiple(&self, inputs: &[F]) -> F {
        let mut state = vec![F::ZERO; self.params.state_size];
        
        for (i, input) in inputs.iter().enumerate() {
            if i < self.params.state_size {
                state[i] = *input;
            }
        }
        
        for round in 0..self.params.full_rounds {
            for i in 0..self.params.state_size {
                state[i] += self.params.round_constants[round][i];
            }
            
            for i in 0..self.params.state_size {
                state[i] = state[i].pow([5]);
            }
            
            state = self.apply_mds(&state);
        }
        
        for round in self.params.full_rounds..(self.params.full_rounds + self.params.partial_rounds) {
            for i in 0..self.params.state_size {
                state[i] += self.params.round_constants[round][i];
            }
            
            state[0] = state[0].pow([5]);
            
            state = self.apply_mds(&state);
        }
        
        for round in (self.params.full_rounds + self.params.partial_rounds)..(self.params.full_rounds * 2 + self.params.partial_rounds) {
            for i in 0..self.params.state_size {
                state[i] += self.params.round_constants[round][i];
            }
            
            for i in 0..self.params.state_size {
                state[i] = state[i].pow([5]);
            }
            
            state = self.apply_mds(&state);
        }
        
        state[0]
    }
    
    fn apply_mds(&self, state: &[F]) -> Vec<F> {
        let mut result = vec![F::ZERO; self.params.state_size];
        
        for i in 0..self.params.state_size {
            for j in 0..self.params.state_size {
                result[i] += self.params.mds_matrix[i][j] * state[j];
            }
        }
        
        result
    }
    
    pub fn hash_bytes(&self, input: &[u8]) -> F {
        let mut field_elements = Vec::new();
        let chunk_size = 32; 
        
        for chunk in input.chunks(chunk_size) {
            let mut bytes = [0u8; 32];
            bytes[..chunk.len()].copy_from_slice(chunk);
            field_elements.push(F::from_le_bytes_mod_order(&bytes));
        }
        
        self.hash_multiple(&field_elements)
    }
}

pub type PoseidonBN254 = PoseidonHash<Fr>;

impl PoseidonBN254 {
    pub fn new_bn254() -> Self {
        Self::new(PoseidonParams::bn254())
    }
    
    pub fn hash_to_bytes(&self, input: &[u8]) -> [u8; 32] {
        let result = self.hash_bytes(input);
        result.into_bigint().to_bytes_le()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::Field;

    #[test]
    fn test_poseidon_single() {
        let poseidon = PoseidonBN254::new_bn254();
        let input = Fr::from(12345u64);
        let hash = poseidon.hash_single(input);
        
        let hash2 = poseidon.hash_single(input);
        assert_eq!(hash, hash2);
        
        let input2 = Fr::from(54321u64);
        let hash3 = poseidon.hash_single(input2);
        assert_ne!(hash, hash3);
    }
    
    #[test]
    fn test_poseidon_multiple() {
        let poseidon = PoseidonBN254::new_bn254();
        let inputs = vec![Fr::from(1u64), Fr::from(2u64), Fr::from(3u64)];
        let hash = poseidon.hash_multiple(&inputs);
        
        let hash2 = poseidon.hash_multiple(&inputs);
        assert_eq!(hash, hash2);
    }
    
    #[test]
    fn test_poseidon_bytes() {
        let poseidon = PoseidonBN254::new_bn254();
        let input = b"test input for poseidon hash";
        let hash = poseidon.hash_bytes(input);
        
        let hash2 = poseidon.hash_bytes(input);
        assert_eq!(hash, hash2);
        
        let input2 = b"different test input";
        let hash3 = poseidon.hash_bytes(input2);
        assert_ne!(hash, hash3);
    }
}
