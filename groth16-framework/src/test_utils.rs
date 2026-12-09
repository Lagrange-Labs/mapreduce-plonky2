//! Utility functions used for testing
//! TODO: may move this code and the simple unit test of `lib.rs` to `tests/common`.

use crate::{
    curve::{Bn254, Curve, Groth16Curve},
    prover::groth16::combine_proofs,
    utils::{hex_to_u256, read_file, write_file},
    EVMVerifier, Groth16Proof, Groth16Prover, Groth16Verifier, C,
};
use alloy::{contract::Interface, dyn_abi::DynSolValue, json_abi::JsonAbi};
use mp2_common::{proof::deserialize_proof, D, F};
use plonky2::plonk::proof::ProofWithPublicInputs;
use std::path::Path;

/// Test Groth16 proving, verification and Solidity verification over BN254.
pub fn test_groth16_proving_and_verification(asset_dir: &str, plonky2_proof: &[u8]) {
    test_groth16_proving_and_verification_for::<Bn254>(asset_dir, plonky2_proof)
}

/// Test Groth16 proving, verification and Solidity verification over the curve `G`.
/// Solidity verification only runs in-process for BN254 (see the note below).
///
/// The prover loads `r1cs.bin`, `pk.bin` and `circuit.bin` with `Groth16Prover::new`, which
/// streams them from the asset dir, as lgn-provers does.
pub fn test_groth16_proving_and_verification_for<G: Groth16Curve>(
    asset_dir: &str,
    plonky2_proof: &[u8],
) {
    prove_and_verify::<G>(asset_dir, plonky2_proof, true)
}

/// Same as `test_groth16_proving_and_verification_for`, but the prover is built with
/// `Groth16Prover::from_bytes`, which holds the raw bytes, their Base64 copies and the decoded
/// keys at once: ~4-5x the key size in memory (too much for BLS12-381's ~26 GB pk.bin).
pub fn test_groth16_proving_and_verification_from_bytes_for<G: Groth16Curve>(
    asset_dir: &str,
    plonky2_proof: &[u8],
) {
    prove_and_verify::<G>(asset_dir, plonky2_proof, false)
}

fn prove_and_verify<G: Groth16Curve>(asset_dir: &str, plonky2_proof: &[u8], from_files: bool) {
    // Generate the Groth16 proof.
    let plonky2_proof = deserialize_proof(plonky2_proof).unwrap();
    let groth16_proof = groth16_prove::<G>(asset_dir, &plonky2_proof, from_files);
    assert_eq!(groth16_proof.proofs.len(), G::PROOF_WORDS);
    assert_eq!(groth16_proof.inputs.len(), 3);

    // Save the combined full proof.
    let full_proof_path = Path::new(asset_dir).join("full_proof.bin");
    let full_proof = combine_proofs(groth16_proof.clone(), plonky2_proof).unwrap();
    write_file(full_proof_path, &full_proof).unwrap();

    // Verify the proof off-chain.
    groth16_verify::<G>(asset_dir, &groth16_proof);

    // Verify the proof on-chain.
    if G::CURVE == Curve::Bn254 {
        evm_verify(asset_dir, &groth16_proof);
    } else {
        // revm 3.5 predates EIP-2537; the BLS12-381 contract is tested with forge in
        // gnark-utils (lib/solidity_bls12381_test.go).
        log::warn!(
            "Skipping in-process Solidity verification for {:?}",
            G::CURVE
        );
    }
}

/// Test to generate the proof.
fn groth16_prove<G: Groth16Curve>(
    asset_dir: &str,
    plonky2_proof: &ProofWithPublicInputs<F, C, D>,
    from_files: bool,
) -> Groth16Proof {
    // Initialize the Groth16 prover.
    let prover = if from_files {
        Groth16Prover::<G>::new(asset_dir)
    } else {
        // Read r1cs, pk and circuit bytes from asset dir.
        let r1cs = read_file(Path::new(asset_dir).join("r1cs.bin")).unwrap();
        let pk = read_file(Path::new(asset_dir).join("pk.bin")).unwrap();
        let circuit = read_file(Path::new(asset_dir).join("circuit.bin")).unwrap();
        Groth16Prover::<G>::from_bytes(r1cs, pk, circuit)
    }
    .expect("Failed to initialize the prover");

    // Construct the file paths to save the Groth16 and full proofs.
    let groth16_proof_path = Path::new(asset_dir).join("groth16_proof.json");

    // Generate the Groth16 proof.
    let groth16_proof = prover
        .generate_groth16_proof(plonky2_proof)
        .expect("Failed to generate the proof");
    write_file(
        groth16_proof_path,
        serde_json::to_string(&groth16_proof).unwrap().as_bytes(),
    )
    .unwrap();

    groth16_proof
}

/// Test to verify the proof.
fn groth16_verify<G: Groth16Curve>(asset_dir: &str, proof: &Groth16Proof) {
    let verifier = Groth16Verifier::<G>::new(asset_dir).expect("Failed to initialize the verifier");

    verifier.verify(proof).expect("Failed to verify the proof")
}

/// Test the Solidity verification.
fn evm_verify(asset_dir: &str, proof: &Groth16Proof) {
    let solidity_file_path = Path::new(asset_dir)
        .join("Verifier.sol")
        .to_string_lossy()
        .to_string();

    // Build the contract interface for encoding the arguments of verification function.
    let abi = JsonAbi::parse([
        "function verifyProof(uint256[8] calldata proof, uint256[3] calldata input)",
    ])
    .unwrap();
    let contract = Interface::new(abi);

    let input = [&proof.proofs, &proof.inputs].map(|s| {
        DynSolValue::FixedArray(
            s.iter()
                .map(|s| DynSolValue::Uint(hex_to_u256(s).unwrap(), 256))
                .collect(),
        )
    });
    let calldata = contract
        .encode_input("verifyProof", &input)
        .expect("Failed to encode the inputs of Solidity contract function verifyProof");

    let verifier =
        EVMVerifier::new(&solidity_file_path).expect("Failed to initialize the EVM verifier");

    let verified = verifier.verify(calldata);
    assert!(verified.is_ok());
}
