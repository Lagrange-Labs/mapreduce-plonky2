//! Compile and generate asset files from the circuit data.

use crate::{go, utils::handle_c_result, Curve};
use anyhow::Result;
use std::ffi::CString;

/// Compile the circuit data and generate the asset files of `r1cs.bin`,
/// `pk.bin`, `vk.bin` and, for BN254 only, `Verifier.sol` (gnark cannot
/// export a Solidity verifier for BLS12-381).
pub fn compile_and_generate_assets(
    common_circuit_data: &str,
    verifier_only_circuit_data: &str,
    dst_asset_dir: &str,
    curve: Curve,
) -> Result<()> {
    let [common_circuit_data, verifier_only_circuit_data, dst_asset_dir] = [
        common_circuit_data,
        verifier_only_circuit_data,
        dst_asset_dir,
    ]
    .map(CString::new);
    let curve = curve.c_name();

    let result = unsafe {
        go::CompileAndGenerateAssets(
            common_circuit_data?.as_ptr(),
            verifier_only_circuit_data?.as_ptr(),
            dst_asset_dir?.as_ptr(),
            curve.as_ptr(),
        )
    };

    handle_c_result(result)
}
