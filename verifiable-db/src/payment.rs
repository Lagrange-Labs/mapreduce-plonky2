//! Public verification data for the independent indexing payment auditor.

use crate::{C, D, F};
use anyhow::{ensure, Context, Result};
use mp2_common::serialization::{deserialize, serialize};
use plonky2::plonk::{
    circuit_data::{CircuitData, VerifierCircuitData},
    plonk_common::salt_size,
    proof::ProofWithPublicInputs,
};
use recursion_framework::framework::RecursiveCircuits;
use serde::{Deserialize, Serialize};

/// Verification data for one indexing circuit, exported from trusted parameters.
///
/// The auditor selects the variant from the assigned task. It must also check
/// that the verified public inputs describe that task.
#[derive(Eq, PartialEq, Serialize, Deserialize)]
pub struct PaymentVerifier {
    /// Identifier used to look up this circuit in the serialized verifier bundle.
    pub variant: String,
    #[serde(serialize_with = "serialize", deserialize_with = "deserialize")]
    data: VerifierCircuitData<F, C, D>,
    set_digest: Option<Vec<F>>,
}

type Proof = ProofWithPublicInputs<F, C, D>;

impl PaymentVerifier {
    /// Build a verifier for a standalone proof without an embedded key.
    pub fn plain(variant: &str, circuit: &CircuitData<F, C, D>) -> Self {
        Self {
            variant: variant.to_owned(),
            data: circuit.verifier_data(),
            set_digest: None,
        }
    }

    /// Bind a recursive proof to its terminal circuit and the circuit set
    /// committed to in its public inputs.
    pub fn recursive(
        variant: &str,
        circuit: &CircuitData<F, C, D>,
        set: &RecursiveCircuits<F, C, D>,
    ) -> Self {
        Self {
            set_digest: Some(set.get_circuit_set_digest().flatten()),
            ..Self::plain(variant, circuit)
        }
    }

    /// Check the serialized proof layout against the trusted circuit dimensions.
    /// For recursive proofs, compare the embedded key byte for byte and check
    /// the circuit set digest. Call [`Self::verify`] on the decoded proof.
    pub fn decode(&self, bytes: &[u8]) -> Result<Proof> {
        let mut cursor = Layout(bytes);
        let common = &self.data.common;
        let config = &common.config;
        let fri = &common.fri_params;
        let cap = 1 << fri.config.cap_height;
        for _ in 0..3 {
            cursor.vector(cap, 4)?;
        }
        let challenges = config.num_challenges;
        let partial = challenges * common.num_partial_products;
        let quotient = challenges * common.quotient_degree_factor;
        let lookup = challenges * common.num_lookup_polys;
        for count in [
            common.num_constants,
            config.num_routed_wires,
            config.num_wires,
            challenges,
            challenges,
            partial,
            quotient,
            lookup,
            lookup,
        ] {
            cursor.vector(count, D)?;
        }

        let steps = &fri.reduction_arity_bits;
        cursor.length(steps.len())?;
        for _ in steps {
            cursor.vector(cap, 4)?;
        }
        let salt = salt_size(fri.hiding);
        cursor.length(fri.config.num_query_rounds)?;
        for _ in 0..fri.config.num_query_rounds {
            let mut depth = fri.lde_bits() - fri.config.cap_height;
            cursor.length(4)?;
            for count in [
                common.num_constants + config.num_routed_wires,
                config.num_wires + salt,
                challenges + partial + lookup + salt,
                quotient + salt,
            ] {
                cursor.vector(count, 1)?;
                cursor.vector(depth, 4)?;
            }
            cursor.length(steps.len())?;
            for bits in steps {
                depth -= bits;
                cursor.vector(1 << bits, D)?;
                cursor.vector(depth, 4)?;
            }
        }
        cursor.vector(fri.final_poly_len(), D)?;
        cursor.fields(1)?;
        cursor.vector(common.num_public_inputs, 1)?;
        let body = &bytes[..bytes.len() - cursor.0.len()];
        if self.set_digest.is_some() {
            let key = self
                .data
                .verifier_only
                .to_bytes()
                .map_err(|_| anyhow::anyhow!("verifier encoding"))?;
            cursor.length(key.len())?;
            ensure!(cursor.0 == key, "wrong verifier key");
        } else {
            ensure!(cursor.0.is_empty(), "unexpected trailing bytes");
        }
        let proof: Proof = bincode::deserialize(body)?;
        if let Some(digest) = &self.set_digest {
            ensure!(proof.public_inputs.ends_with(digest), "wrong circuit set");
        }
        Ok(proof)
    }

    /// Verify a proof returned by [`Self::decode`] using the trusted circuit data.
    pub fn verify(&self, proof: Proof) -> Result<()> {
        self.data.verify(proof)
    }
}

// Plonky2 serializes the raw Goldilocks limbs, including unreduced values.
// Check the layout here and leave field arithmetic to its own verifier.
struct Layout<'a>(&'a [u8]);

impl Layout<'_> {
    fn length(&mut self, expected: usize) -> Result<()> {
        let (size, rest) = self
            .0
            .split_first_chunk::<8>()
            .context("missing vector size")?;
        ensure!(
            u64::from_le_bytes(*size) == expected as u64,
            "invalid proof shape"
        );
        self.0 = rest;
        Ok(())
    }

    fn vector(&mut self, len: usize, width: usize) -> Result<()> {
        self.length(len)?;
        self.fields(len * width)
    }

    fn fields(&mut self, count: usize) -> Result<()> {
        self.0 = self.0.get(count * 8..).context("short proof")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mp2_common::{
        default_config,
        proof::{serialize_proof, ProofWithVK},
    };
    use plonky2::{
        field::types::Field, iop::witness::PartialWitness, plonk::circuit_builder::CircuitBuilder,
    };

    #[test]
    fn trusted_shape_key_and_set_are_required() -> Result<()> {
        let mut builder = CircuitBuilder::<F, D>::new(default_config());
        let one = builder.one();
        builder.register_public_input(one);
        let circuit = builder.build::<C>();
        let proof = circuit.prove(PartialWitness::new())?;
        let plain = PaymentVerifier::plain("block", &circuit);
        let bytes = serialize_proof(&proof)?;
        let restored: PaymentVerifier = bincode::deserialize(&bincode::serialize(&plain)?)?;
        restored.verify(restored.decode(&bytes)?)?;
        assert!(plain.decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(plain.decode(&[0; 128]).is_err());

        let mut malformed = bytes.clone();
        malformed[0..8].fill(255);
        assert!(plain.decode(&malformed).is_err());
        let mut keyed =
            ProofWithVK::new(proof.clone(), circuit.verifier_only.clone()).serialize()?;
        assert!(plain.decode(&keyed).is_err());
        // Stand in for the public-input suffix of a recursive proof.
        let mut recursive = plain;
        recursive.set_digest = Some(proof.public_inputs.clone());
        recursive.verify(recursive.decode(&keyed)?)?;
        assert!(recursive.decode(&bytes).is_err());
        recursive.set_digest = Some(vec![F::from_canonical_u64(2)]);
        assert!(recursive.decode(&keyed).is_err());
        recursive.set_digest = Some(proof.public_inputs);
        *keyed.last_mut().unwrap() ^= 1;
        assert!(recursive.decode(&keyed).is_err());
        *keyed.last_mut().unwrap() ^= 1;
        keyed.push(0);
        assert!(recursive.decode(&keyed).is_err());
        Ok(())
    }
}
