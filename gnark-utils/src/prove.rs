//! Initialize the prover and generate the proofs.

use crate::{go, utils::handle_c_result, Curve};
use anyhow::{bail, Result};
use base64::prelude::{Engine, BASE64_STANDARD};
use std::ffi::{CStr, CString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Initialize the prover by streaming the R1CS and proving key, generated over
/// `curve`, from the given files. The Go side parses them straight from disk,
/// so only the parsed keys are held in memory (unlike `init_prover_from_bytes`).
pub fn init_prover_from_files(
    r1cs_path: impl AsRef<Path>,
    pk_path: impl AsRef<Path>,
    curve: Curve,
) -> Result<()> {
    let r1cs_path = CString::new(r1cs_path.as_ref().as_os_str().as_bytes())?;
    let pk_path = CString::new(pk_path.as_ref().as_os_str().as_bytes())?;
    let curve = curve.c_name();

    let result =
        unsafe { go::InitProverFromFiles(r1cs_path.as_ptr(), pk_path.as_ptr(), curve.as_ptr()) };

    handle_c_result(result)
}

/// Initialize the prover with assets generated over `curve`.
pub fn init_prover(asset_dir: &str, curve: Curve) -> Result<()> {
    let asset_dir = CString::new(asset_dir)?;
    let curve = curve.c_name();

    let result = unsafe { go::InitProver(asset_dir.as_ptr(), curve.as_ptr()) };

    handle_c_result(result)
}

/// Initialize the prover from bytes generated over `curve`.
///
/// Note: the bytes are Base64-encoded to cross the FFI as C strings, so the raw
/// bytes, their Base64 copies and the decoded keys are in memory at once. For
/// large keys (BLS12-381: pk ~26 GB) prefer `init_prover_from_files`.
pub fn init_prover_from_bytes(r1cs: Vec<u8>, pk: Vec<u8>, curve: Curve) -> Result<()> {
    // Manual drop the Vecs of big memory before calling the Go function below.
    // It may cause out of memory.
    let base64_r1cs = CString::new(BASE64_STANDARD.encode(&r1cs))?;
    drop(r1cs);
    let base64_pk = CString::new(BASE64_STANDARD.encode(&pk))?;
    drop(pk);
    let curve = curve.c_name();

    let result = unsafe {
        go::InitProverFromBytes(base64_r1cs.as_ptr(), base64_pk.as_ptr(), curve.as_ptr())
    };

    handle_c_result(result)
}

/// Generate the proof.
pub fn prove(verifier_only_circuit_data: &str, proof_with_public_inputs: &str) -> Result<String> {
    let [verifier_only_circuit_data, proof_with_public_inputs] =
        [verifier_only_circuit_data, proof_with_public_inputs].map(CString::new);

    let result = unsafe {
        go::Prove(
            verifier_only_circuit_data?.as_ptr(),
            proof_with_public_inputs?.as_ptr(),
        )
    };

    if result.is_null() {
        bail!("Failed to generate the proof");
    }

    let c_proof = unsafe { CStr::from_ptr(result) };
    let proof = c_proof.to_str()?.to_string();

    unsafe { go::FreeString(c_proof.as_ptr()) };

    Ok(proof)
}
