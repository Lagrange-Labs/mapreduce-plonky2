package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	groth16_bls12381 "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// Three public inputs, like the wrapper's VerifierCircuit (digest, input hash, output hash),
// so the generated contract has the production interface verifyProof(uint256[16], uint256[3]).
type threePublicCircuit struct {
	X frontend.Variable
	A frontend.Variable `gnark:",public"`
	B frontend.Variable `gnark:",public"`
	C frontend.Variable `gnark:",public"`
}

func (c *threePublicCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.X, c.X), c.A)
	api.AssertIsEqual(api.Add(c.X, c.A), c.B)
	api.AssertIsEqual(api.Mul(c.A, c.B), c.C)
	return nil
}

const solidityVerifierTest = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {Verifier} from "../src/Verifier.sol";

contract VerifierTest {
    Verifier v;
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    function setUp() public {
        v = new Verifier();
    }

    function proof() internal pure returns (uint256[16] memory p) {
%s    }

    function input() internal pure returns (uint256[3] memory i) {
%s    }

    function expectError(uint256[16] memory p, uint256[3] memory i, bytes4 selector) internal view {
        uint256 before = gasleft();
        try v.verifyProof(p, i) {
            revert("verifyProof should have reverted");
        } catch (bytes memory err) {
            require(err.length == 4 && bytes4(err) == selector, "wrong revert reason");
            // A failing precompile burns the gas it was given: it must be bounded.
            require(before - gasleft() < 1_000_000, "rejecting the proof used too much gas");
        }
    }

    function test_validProof() public view {
        v.verifyProof(proof(), input());
    }

    function test_wrongInput() public view {
        uint256[3] memory i = input();
        i[1] += 1;
        expectError(proof(), i, Verifier.ProofInvalid.selector);
    }

    function test_inputNotReduced() public view {
        uint256[3] memory i = input();
        i[0] += R;
        expectError(proof(), i, Verifier.PublicInputNotInField.selector);
    }

    function test_pointNotOnCurve() public view {
        uint256[16] memory p = proof();
        p[15] ^= 1; // C.y
        expectError(p, input(), Verifier.ProofInvalid.selector);
    }

    function test_nonCanonicalEncoding() public view {
        uint256[16] memory p = proof();
        p[0] |= 1 << 255; // A.x padding must be zero
        expectError(p, input(), Verifier.ProofInvalid.selector);
    }

    function test_swappedPoints() public view {
        uint256[16] memory p = proof();
        for (uint256 k = 0; k < 4; ++k) {
            (p[k], p[12 + k]) = (p[12 + k], p[k]); // swap A and C
        }
        expectError(p, input(), Verifier.ProofInvalid.selector);
    }
}
`

// forgeTools returns forge and solc, or skips the test if they are not available.
func forgeTools(t *testing.T) (string, string) {
	t.Helper()
	forge, err := exec.LookPath("forge")
	if err != nil {
		t.Skip("forge not on PATH")
	}
	solc := os.Getenv("SOLC")
	if solc == "" {
		if solc, err = exec.LookPath("solc"); err != nil {
			t.Skip("solc not on PATH and SOLC not set")
		}
	}
	return forge, solc
}

// runSolidityVerifierTests generates the verifier for vk and runs the Solidity test cases
// against `words` (the EVM-encoded proof) and `inputs` (the 3 public inputs, as Solidity
// literals) on Prague's EVM.
func runSolidityVerifierTests(t *testing.T, vk *groth16_bls12381.VerifyingKey, words, inputs []string) {
	t.Helper()
	forge, solc := forgeTools(t)
	if len(words) != 16 || len(inputs) != 3 {
		t.Fatalf("got %d proof words and %d inputs, want 16 and 3", len(words), len(inputs))
	}

	dir := t.TempDir()
	if out := os.Getenv("SOLIDITY_TEST_DIR"); out != "" { // keep the project for inspection
		dir = filepath.Join(out, t.Name())
	}
	for _, d := range []string{"src", "test"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var contract bytes.Buffer
	if err := ExportSolidityBLS12381(vk, &contract); err != nil {
		t.Fatal(err)
	}
	var proofLines, inputLines strings.Builder
	for i, word := range words {
		fmt.Fprintf(&proofLines, "        p[%d] = %s;\n", i, word)
	}
	for i, v := range inputs {
		fmt.Fprintf(&inputLines, "        i[%d] = %s;\n", i, v)
	}
	files := map[string]string{
		"src/Verifier.sol":    contract.String(),
		"test/Verifier.t.sol": fmt.Sprintf(solidityVerifierTest, proofLines.String(), inputLines.String()),
		"foundry.toml":        fmt.Sprintf("[profile.default]\nsrc = \"src\"\ntest = \"test\"\nout = \"out\"\nevm_version = \"prague\"\noffline = true\nsolc = %q\n", solc),
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.Command(forge, "test", "--root", dir, "-vv")
	out, err := cmd.CombinedOutput()
	t.Logf("forge output:\n%s", out)
	if err != nil {
		t.Fatalf("forge test failed: %v", err)
	}
	if !strings.Contains(string(out), "6 passed") {
		t.Fatal("expected all 6 Solidity tests to pass")
	}
}

// Generates a verifier for a small BLS12-381 circuit and checks it on Prague's EVM with forge:
// a valid proof verifies, and wrong inputs, unreduced inputs, invalid and non-canonical
// points and swapped points are rejected with the right error.
// Skipped when forge is not on PATH; forge must be able to use a local solc (SOLC env var or
// solc on PATH), e.g. `nix shell nixpkgs#foundry nixpkgs#solc`.
func TestSolidityVerifierBLS12381(t *testing.T) {
	forgeTools(t)

	curve := ecc.BLS12_381
	cs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &threePublicCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	pk, vk, err := groth16.Setup(cs)
	if err != nil {
		t.Fatal(err)
	}
	x := big.NewInt(1234567)
	a := new(big.Int).Mul(x, x)
	b := new(big.Int).Add(x, a)
	c := new(big.Int).Mul(a, b)
	w, err := frontend.NewWitness(&threePublicCircuit{X: x, A: a, B: b, C: c}, curve.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := groth16.Prove(cs, pk, w)
	if err != nil {
		t.Fatal(err)
	}
	words, _, err := EncodeProofForEVM(proof)
	if err != nil {
		t.Fatal(err)
	}
	runSolidityVerifierTests(t, vk.(*groth16_bls12381.VerifyingKey), words,
		[]string{a.String(), b.String(), c.String()})
}

// Same checks on the real wrapper circuit: GROTH16_ASSET_DIR must contain the vk.bin of a
// BLS12-381 setup and the groth16_proof.json produced by groth16-framework's
// test_groth16_proving_existing_assets_bls12_381 (or ..._simple_bls12_381).
func TestSolidityVerifierBLS12381RealAssets(t *testing.T) {
	assetDir := os.Getenv("GROTH16_ASSET_DIR")
	if assetDir == "" {
		t.Skip("GROTH16_ASSET_DIR not set")
	}
	forgeTools(t)

	vk, err := LoadVerifierKey(assetDir, ecc.BLS12_381)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(assetDir, "groth16_proof.json"))
	if err != nil {
		t.Fatal(err)
	}
	var proof Groth16Proof
	if err := json.Unmarshal(raw, &proof); err != nil {
		t.Fatal(err)
	}
	runSolidityVerifierTests(t, vk.(*groth16_bls12381.VerifyingKey), proof.Proofs, proof.Inputs)
}
