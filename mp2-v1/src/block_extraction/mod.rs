use plonky2::{
    iop::witness::PartialWitness,
    plonk::{circuit_builder::CircuitBuilder, circuit_data::CircuitData},
};

mod circuit;
pub(crate) mod public_inputs;

use crate::{C, D, F};
use alloy::{
    consensus::Header,
    primitives::{keccak256, U256},
    rlp::Decodable,
};
use anyhow::{ensure, Result};
use mp2_common::{
    default_config,
    proof::serialize_proof,
    serialization::{deserialize, serialize},
    utils::{Endianness, FromFields, Packer, ToFields},
};
use serde::{Deserialize, Serialize};

pub use public_inputs::PublicInputs;

/// Compare verified public inputs with the header supplied in the indexing task.
/// A malformed header, inconsistent task height or unexpected input layout
/// returns an error. A different statement returns `Ok(false)`.
pub fn matches_header(mut rlp: &[u8], inputs: &[F], block_number: u64) -> Result<bool> {
    let hash = keccak256(rlp);
    let header = Header::decode(&mut rlp)?;
    ensure!(
        rlp.is_empty() && header.number == block_number,
        "inconsistent block task"
    );
    ensure!(
        inputs.len() == PublicInputs::<F>::TOTAL_LEN,
        "unexpected block layout"
    );
    let pi = PublicInputs::from_slice(inputs);
    Ok(
        pi.block_hash_raw() == hash.pack(Endianness::Little).to_fields()
            && pi.prev_block_hash_raw() == header.parent_hash.pack(Endianness::Little).to_fields()
            && pi.state_root_raw() == header.state_root.pack(Endianness::Little).to_fields()
            && U256::from_fields(pi.block_number_raw()) == U256::from(header.number),
    )
}

#[derive(Serialize, Deserialize)]
pub struct CircuitInput(Vec<u8>);

impl CircuitInput {
    pub fn from_block_header(rlp_header: Vec<u8>) -> Self {
        Self(rlp_header)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PublicParameters {
    #[serde(serialize_with = "serialize", deserialize_with = "deserialize")]
    circuit_data: CircuitData<F, C, D>,
    wires: circuit::BlockWires,
}

/// Returns the parameters necessary to prove block extraction circuits
pub fn build_circuits_params() -> PublicParameters {
    PublicParameters::build()
}

impl PublicParameters {
    pub fn build() -> Self {
        let config = default_config();
        let mut cb = CircuitBuilder::new(config);
        let wires = circuit::BlockCircuit::build(&mut cb);
        let cd = cb.build();
        Self {
            circuit_data: cd,
            wires,
        }
    }

    pub fn generate_proof(&self, block_header: CircuitInput) -> Result<Vec<u8>> {
        let input = circuit::BlockCircuit::new(block_header.0)?;
        let mut pw = PartialWitness::new();
        input.assign(&mut pw, &self.wires);
        let proof = self.circuit_data.prove(pw)?;
        serialize_proof(&proof)
    }

    pub fn circuit_data(&self) -> &CircuitData<F, C, D> {
        &self.circuit_data
    }
}

#[cfg(test)]
mod test {
    use super::{matches_header, PublicInputs, PublicParameters};
    use crate::{C, D, F};
    use alloy::{
        consensus::Header,
        eips::BlockNumberOrTag,
        primitives::{B256, U256},
        providers::{Provider, ProviderBuilder},
        rlp,
    };
    use anyhow::Result;
    use mp2_common::{
        eth::BlockUtil,
        proof::deserialize_proof,
        utils::{Endianness, FromFields, Packer, ToFields},
    };
    use mp2_test::eth::get_sepolia_url;
    use plonky2::field::types::Field;

    #[test]
    fn test_matches_header() -> Result<()> {
        let header = Header {
            number: 20_000_000,
            parent_hash: B256::with_last_byte(1),
            state_root: B256::with_last_byte(2),
            ..Default::default()
        };
        let encoded = rlp::encode(&header);
        let inputs = PublicInputs::<F>::from_parts(
            &header.hash_slow().pack(Endianness::Little).to_fields(),
            &header.parent_hash.pack(Endianness::Little).to_fields(),
            &U256::from(header.number).to_fields(),
            &header.state_root.pack(Endianness::Little).to_fields(),
        )
        .to_vec();
        assert!(matches_header(&encoded, &inputs, header.number)?);

        // Change one limb at a time so every public input is checked independently.
        for i in 0..inputs.len() {
            let mut other = inputs.clone();
            other[i] += F::ONE;
            assert!(
                !matches_header(&encoded, &other, header.number)?,
                "input {i}"
            );
        }

        assert!(matches_header(&encoded, &inputs, header.number + 1).is_err());
        assert!(matches_header(&encoded, &inputs[1..], header.number).is_err());
        assert!(matches_header(&encoded[1..], &inputs, header.number).is_err());
        let mut trailing = encoded;
        trailing.push(0);
        assert!(matches_header(&trailing, &inputs, header.number).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn test_api() -> Result<()> {
        let params = PublicParameters::build();
        let url = get_sepolia_url();
        let provider = ProviderBuilder::new().connect_http(url.parse().unwrap());
        let block_number = BlockNumberOrTag::Latest;
        let block = provider
            .get_block_by_number(block_number)
            .full()
            .await
            .unwrap()
            .unwrap();

        let rlp_headers = super::CircuitInput::from_block_header(block.rlp());
        let proof = params.generate_proof(rlp_headers)?;
        // check public inputs
        let proof = deserialize_proof::<F, C, D>(&proof)?;
        let pi = PublicInputs::from_slice(&proof.public_inputs);
        assert_eq!(
            pi.block_hash_raw(),
            block.block_hash().pack(Endianness::Little).to_fields()
        );
        // sanity check to know we generate the hash the same way as what is included in headers
        assert_eq!(
            pi.block_hash_raw(),
            block
                .header
                .hash
                // XXX unclear why that fails when one removes the ".0" since we access things
                // directly underneath when calling pack directly or using as_slice, both fail.
                // XXX unclear why it is needed here but not for previous hash...
                .0
                .pack(Endianness::Little)
                .to_fields(),
        );
        assert_eq!(
            pi.prev_block_hash_raw(),
            block
                .header
                .parent_hash
                .pack(Endianness::Little)
                .to_fields(),
        );
        assert_eq!(
            U256::from_fields(pi.block_number_raw()),
            U256::from(block.header.number),
        );
        assert_eq!(
            pi.state_root_raw(),
            block.header.state_root.pack(Endianness::Little).to_fields(),
        );
        Ok(())
    }
}
