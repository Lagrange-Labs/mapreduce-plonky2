//! The curve a Groth16 proof is generated over, and what depends on it.

use mp2_common::F;
use plonky2x::backend::circuit::{
    Groth16Bls12381WrapperParameters, Groth16WrapperParameters, PlonkParameters,
};
use serde::Serialize;

pub use gnark_utils::Curve;

/// A curve the Groth16 proof can be generated over. It ties together:
/// - the plonky2x wrapper parameters, whose outer hash (Poseidon over the curve's scalar
///   field) the Groth16 circuit recomputes natively,
/// - the gnark curve the assets and proofs are generated over,
/// - the size of the EVM-encoded proof (`Groth16Proof::proofs`).
///
/// Note: the Go prover and verifier keep their keys in process-wide globals, so a process
/// can only have one prover and one verifier initialized at a time, whatever the curve.
pub trait Groth16Curve: std::fmt::Debug + Send + Sync + 'static {
    type WrapperParameters: PlonkParameters<2, Field = F, Config: Serialize>;

    const CURVE: Curve;

    /// Number of 32-byte words in `Groth16Proof::proofs`.
    const PROOF_WORDS: usize;
}

/// BN254: proofs are verified on-chain with the EIP-197 pairing precompile.
#[derive(Debug)]
pub struct Bn254;

impl Groth16Curve for Bn254 {
    type WrapperParameters = Groth16WrapperParameters;
    const CURVE: Curve = Curve::Bn254;
    /// A, B, C as gnark's BN254 Solidity verifier takes them (EIP-197 encoding): 2 + 4 + 2 words.
    const PROOF_WORDS: usize = 8;
}

/// BLS12-381: proofs are verified on-chain with the EIP-2537 precompiles.
#[derive(Debug)]
pub struct Bls12381;

impl Groth16Curve for Bls12381 {
    type WrapperParameters = Groth16Bls12381WrapperParameters;
    const CURVE: Curve = Curve::Bls12_381;
    /// A, B, C as gnark's BLS12-381 Solidity verifier takes them (48 bytes per base field
    /// element, 384 bytes): 3 + 6 + 3 words.
    const PROOF_WORDS: usize = 12;
}
