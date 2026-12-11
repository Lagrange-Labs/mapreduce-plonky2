//! The pairing-friendly curve a Groth16 proof is generated over.

use std::ffi::CString;

/// Curve of the Groth16 proof. It must match the scalar field the wrapped Plonky2 proof was
/// hashed over (plonky2x `Groth16WrapperParameters` for BN254,
/// `Groth16Bls12381WrapperParameters` for BLS12-381).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Curve {
    /// BN254, verified on-chain with the EIP-197 pairing precompile.
    #[default]
    Bn254,
    /// BLS12-381, verified on-chain with the EIP-2537 precompiles.
    Bls12_381,
}

impl Curve {
    /// The name the Go side understands (`ParseCurve` in lib/lib.go).
    pub fn name(self) -> &'static str {
        match self {
            Curve::Bn254 => "bn254",
            Curve::Bls12_381 => "bls12_381",
        }
    }

    pub(crate) fn c_name(self) -> CString {
        CString::new(self.name()).expect("curve names have no NUL byte")
    }
}
