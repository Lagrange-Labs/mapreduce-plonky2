//! The verifier used to verify the Groth16 proof.

use crate::{
    curve::{Bn254, Groth16Curve},
    proof::Groth16Proof,
};
use anyhow::Result;
use std::marker::PhantomData;

/// Groth16 verifier over the curve `G` (BN254 by default).
#[derive(Debug)]
pub struct Groth16Verifier<G: Groth16Curve = Bn254>(PhantomData<G>);

impl<G: Groth16Curve> Groth16Verifier<G> {
    pub fn new(asset_dir: &str) -> Result<Self> {
        gnark_utils::init_verifier(asset_dir, G::CURVE)?;

        Ok(Self(PhantomData))
    }

    /// Verify the proof. Return Ok if it's verified successfully, otherwise
    /// it returns an error.
    pub fn verify(&self, proof: &Groth16Proof) -> Result<()> {
        let proof = serde_json::to_string(proof)?;

        gnark_utils::verify(&proof)
    }
}
