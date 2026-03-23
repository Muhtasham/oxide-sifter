use oxide_sifter_core::{InstructionBytes, MAX_INSTRUCTION_LEN, ParseInstructionError};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use thiserror::Error;

const PREFIX_BYTES: &[u8] = &[
    0xf0, 0xf2, 0xf3, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65, 0x66, 0x67, 0x40, 0x41, 0x42, 0x43, 0x44,
    0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
];

pub trait CandidateGenerator {
    fn next_candidate(&mut self) -> Result<InstructionBytes, GeneratorError>;
}

#[derive(Debug, Clone)]
pub struct RandomGenerator {
    rng: StdRng,
    max_len: usize,
    prefix_bias_percent: u8,
}

impl RandomGenerator {
    pub fn new(seed: u64, max_len: usize) -> Result<Self, GeneratorError> {
        if max_len == 0 || max_len > MAX_INSTRUCTION_LEN {
            return Err(GeneratorError::InvalidMaxLen(max_len));
        }

        Ok(Self {
            rng: StdRng::seed_from_u64(seed),
            max_len,
            prefix_bias_percent: 30,
        })
    }

    pub fn with_prefix_bias_percent(mut self, prefix_bias_percent: u8) -> Self {
        self.prefix_bias_percent = prefix_bias_percent.min(100);
        self
    }
}

impl CandidateGenerator for RandomGenerator {
    fn next_candidate(&mut self) -> Result<InstructionBytes, GeneratorError> {
        let len = self.rng.random_range(1..=self.max_len);
        let mut bytes = Vec::with_capacity(len);

        for index in 0..len {
            let use_prefix = index < 2 && self.rng.random_range(0..100) < self.prefix_bias_percent;
            let byte = if use_prefix {
                let prefix_index = self.rng.random_range(0..PREFIX_BYTES.len());
                PREFIX_BYTES[prefix_index]
            } else {
                self.rng.random()
            };
            bytes.push(byte);
        }

        InstructionBytes::new(bytes).map_err(GeneratorError::InvalidCandidate)
    }
}

#[derive(Debug, Error)]
pub enum GeneratorError {
    #[error("max instruction length must be between 1 and {MAX_INSTRUCTION_LEN}, got {0}")]
    InvalidMaxLen(usize),
    #[error("generated candidate was invalid: {0}")]
    InvalidCandidate(ParseInstructionError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generator_is_deterministic_for_a_seed() {
        let mut left = RandomGenerator::new(7, 8).expect("generator should build");
        let mut right = RandomGenerator::new(7, 8).expect("generator should build");

        let left_bytes = left.next_candidate().expect("candidate should generate");
        let right_bytes = right.next_candidate().expect("candidate should generate");

        assert_eq!(left_bytes, right_bytes);
    }
}
