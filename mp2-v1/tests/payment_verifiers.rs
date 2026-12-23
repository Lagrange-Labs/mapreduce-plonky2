//! Integration tests use the production branch circuits, including b2 and b16.
#![allow(incomplete_features)]
#![feature(generic_const_exprs)]

use anyhow::Result;
use mp2_v1::api::build_circuits_params;
use std::collections::BTreeSet;
use verifiable_db::payment::PaymentVerifier;

#[test]
fn test_payment_verifier_exports() -> Result<()> {
    const MAX_COLUMNS: usize = 20;
    let verifiers = build_circuits_params::<MAX_COLUMNS>().payment_verifiers();
    let expected = BTreeSet::from([
        "block",
        "contract.leaf",
        "contract.extension",
        "contract.branch",
        "length.leaf",
        "length.extension",
        "length.branch",
        "values.leaf_single",
        "values.leaf_mapping",
        "values.extension",
        "values.b2",
        "values.b9",
        "values.b16",
        "final.simple",
        "final.lengthed",
        "final.merge",
        "final.offchain",
        "cell.leaf",
        "cell.partial",
        "cell.full",
        "row.leaf",
        "row.partial",
        "row.full",
        "index.leaf",
        "index.parent",
        "index.membership",
        "ivc",
    ]);

    let variants = verifiers
        .iter()
        .map(|verifier| verifier.variant.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        variants.len(),
        verifiers.len(),
        "duplicate verifier variant"
    );
    assert_eq!(variants, expected);

    let bytes = bincode::serialize(&verifiers)?;
    let restored: Vec<PaymentVerifier> = bincode::deserialize(&bytes)?;
    assert!(
        restored == verifiers,
        "verifier data changed during round trip"
    );
    Ok(())
}
