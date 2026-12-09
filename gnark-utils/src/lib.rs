//! Build Go functions and export to Rust

mod compile;
mod curve;
mod prove;
mod utils;
mod verify;

pub use compile::compile_and_generate_assets;
pub use curve::Curve;
pub use prove::{init_prover, init_prover_from_bytes, init_prover_from_files, prove};
pub use verify::{init_verifier, verify};

mod go {
    use std::os::raw::c_char;

    extern "C" {
        /// Compile and generate the asset files from the circuit data to the
        /// specified dir, over `curve` ("bn254" or "bls12_381"). The generated
        /// files are `r1cs.bin`, `pk.bin`, `vk.bin` and, for BN254 only,
        /// `Verifier.sol`.
        pub fn CompileAndGenerateAssets(
            common_circuit_data: *const c_char,
            verifier_only_circuit_data: *const c_char,
            dst_asset_dir: *const c_char,
            curve: *const c_char,
        ) -> *const c_char;

        /// Initialize the prover. The asset dir must include `r1cs.bin` and
        /// `pk.bin`, generated over `curve`.
        pub fn InitProver(asset_dir: *const c_char, curve: *const c_char) -> *const c_char;

        /// Initialize the prover by streaming the R1CS and proving key,
        /// generated over `curve`, from the given files.
        pub fn InitProverFromFiles(
            r1cs_path: *const c_char,
            pk_path: *const c_char,
            curve: *const c_char,
        ) -> *const c_char;

        /// Initialize the prover from bytes. Both `r1cs` and `pk` bytes are
        /// encoded into Base64 and were generated over `curve`.
        pub fn InitProverFromBytes(
            base64_r1cs: *const c_char,
            base64_pk: *const c_char,
            curve: *const c_char,
        ) -> *const c_char;

        /// Generate the proof from data. The InitProver function must be called
        /// before.
        pub fn Prove(
            verifier_only_circuit_data: *const c_char,
            proof_with_public_inputs: *const c_char,
        ) -> *const c_char;

        /// Initialize the verifier. The asset dir must include `vk.bin`,
        /// generated over `curve`.
        pub fn InitVerifier(asset_dir: *const c_char, curve: *const c_char) -> *const c_char;

        /// Verify the proof. Return null if it's verified successfully,
        /// otherwise it returns an error string.
        pub fn Verify(proof: *const c_char) -> *const c_char;

        /// Free the C String returned from Go to Rust.
        pub fn FreeString(s: *const c_char);
    }
}
