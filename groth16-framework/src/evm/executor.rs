//! Test contract deployment and call
//! Originally copied and modified from [snark-verifier](https://github.com/privacy-scaling-explorations/snark-verifier),
//! ported to revm 23 so the EVM runs the Prague hardfork, which has the EIP-2537 BLS12-381
//! precompiles used by the BLS12-381 Groth16 verifier.
use anyhow::{anyhow, bail, Result};
use revm::{
    context::{
        result::{ExecutionResult, Output},
        Context, TxEnv,
    },
    database::InMemoryDB,
    primitives::{hardfork::SpecId, Address, TxKind},
    ExecuteCommitEvm, MainBuilder, MainContext,
};

/// Gas limit of both transactions: a realistic block-sized limit, far above what deploying
/// and calling a Groth16 verifier costs.
const GAS_LIMIT: u64 = 30_000_000;

/// Deploy contract and then call with calldata, on an in-memory Prague EVM.
/// Return the gas_used and the output bytes of call to deployed contract if
/// both transactions are successful.
pub fn deploy_and_call(deployment_code: Vec<u8>, calldata: Vec<u8>) -> Result<(u64, Vec<u8>)> {
    let mut evm = Context::mainnet()
        .with_db(InMemoryDB::default())
        .modify_cfg_chained(|cfg| {
            cfg.spec = SpecId::PRAGUE;
            // Both transactions come from the same default caller.
            cfg.disable_nonce_check = true;
        })
        .build_mainnet();

    let result = evm
        .transact_commit(TxEnv {
            kind: TxKind::Create,
            data: deployment_code.into(),
            gas_limit: GAS_LIMIT,
            ..Default::default()
        })
        .map_err(|err| anyhow!("Contract deployment transaction is invalid: {err:?}"))?;
    let contract: Address = match result {
        ExecutionResult::Success {
            output: Output::Create(_, Some(contract)),
            ..
        } => contract,
        ExecutionResult::Revert { gas_used, output } => bail!(
            "Contract deployment transaction reverts with gas_used {gas_used} and output {:#x}",
            output
        ),
        ExecutionResult::Halt { reason, gas_used } => bail!(
            "Contract deployment transaction halts unexpectedly with gas_used {gas_used} and reason {:?}",
            reason
        ),
        other => bail!("Contract deployment transaction did not create a contract: {other:?}"),
    };

    let result = evm
        .transact_commit(TxEnv {
            kind: TxKind::Call(contract),
            data: calldata.into(),
            gas_limit: GAS_LIMIT,
            ..Default::default()
        })
        .map_err(|err| anyhow!("Contract call transaction is invalid: {err:?}"))?;
    log::info!("EVM result: {result:?}");
    match result {
        ExecutionResult::Success {
            gas_used,
            output: Output::Call(bytes),
            ..
        } => Ok((gas_used, bytes.to_vec())),
        ExecutionResult::Revert { gas_used, output } => bail!(
            "Contract call transaction reverts with gas_used {gas_used} and output {:#x}",
            output
        ),
        ExecutionResult::Halt { reason, gas_used } => bail!(
            "Contract call transaction halts unexpectedly with gas_used {gas_used} and reason {:?}",
            reason
        ),
        other => bail!("Contract call transaction returned an unexpected result: {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::deploy_and_call;
    use crate::evm::utils::compile_solidity;

    /// `f()` staticcalls the EIP-2537 BLS12-381 G1ADD precompile (0x0b) on two points at
    /// infinity, which only succeeds (with a 128-byte result) on a Prague EVM.
    const PRAGUE_CHECK: &str = r#"
        // SPDX-License-Identifier: MIT
        pragma solidity ^0.8.0;
        contract C {
            function f() external view returns (bool ok, uint256 len) {
                (bool success, bytes memory out) = address(0x0b).staticcall(new bytes(256));
                return (success, out.length);
            }
        }
    "#;

    #[test]
    fn deploys_and_calls_on_prague() {
        if std::process::Command::new("solc")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("solc not on PATH, skipping");
            return;
        }
        let code = compile_solidity(PRAGUE_CHECK.as_bytes());
        // Selector of f().
        let (gas_used, output) = deploy_and_call(code, vec![0x26, 0x12, 0x1f, 0xf0]).unwrap();
        assert!(gas_used > 0);
        assert_eq!(output.len(), 64);
        assert_eq!(
            output[31], 1,
            "G1ADD precompile call failed: not a Prague EVM"
        );
        assert_eq!(output[63], 128, "unexpected G1ADD output length");
    }
}
