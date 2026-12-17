package main

import (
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
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// Three public inputs, like the wrapper's VerifierCircuit (digest, input hash, output hash),
// so the generated contract has the production interface verifyProof(bytes, uint256[3]).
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

// Solidity test cases, formatted with: the number of proof words, the number of words of a
// G1 point, the scalar field modulus, the proof words and the inputs.
// Tests named *NoPrecompiles only run on an EVM without EIP-2537 (see runSolidityVerifierTests).
const solidityVerifierTest = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Verifier} from "../src/Verifier.sol";

contract VerifierTest {
    uint256 constant N = %[1]d; // proof words
    uint256 constant G1 = %[2]d; // words of a G1 point
    uint256 constant R = %[3]s;

    Verifier v;

    function setUp() public {
        v = new Verifier();
    }

    function words() internal pure returns (uint256[N] memory p) {
%[4]s    }

    function input() internal pure returns (uint256[3] memory i) {
%[5]s    }

    function enc(uint256[N] memory p) internal pure returns (bytes memory) {
        return abi.encodePacked(p);
    }

    function expectError(bytes memory p, uint256[3] memory i, bytes4 selector) internal view {
        try v.verifyProof(p, i) {
            revert("verifyProof should have reverted");
        } catch (bytes memory err) {
            require(err.length == 4 && bytes4(err) == selector, "wrong revert reason");
        }
    }

    function expectRevert(bytes memory p, uint256[3] memory i) internal view {
        try v.verifyProof(p, i) {
            revert("verifyProof should have reverted");
        } catch {}
    }

    function test_validProof() public view {
        v.verifyProof(enc(words()), input());
    }

    function test_wrongInput() public view {
        uint256[3] memory i = input();
        i[1] += 1;
        expectError(enc(words()), i, Verifier.ProofInvalid.selector);
    }

    function test_inputNotReduced() public view {
        uint256[3] memory i = input();
        i[0] += R;
        expectError(enc(words()), i, Verifier.PublicInputNotInField.selector);
    }

    function test_pointNotOnCurve() public view {
        uint256[N] memory p = words();
        p[N - 1] ^= 1; // C.y
        expectRevert(enc(p), input());
    }

    function test_coordinateNotReduced() public view {
        uint256[N] memory p = words();
        p[0] |= 1 << 255; // A.x >= the base field modulus
        expectRevert(enc(p), input());
    }

    function test_swappedPoints() public view {
        uint256[N] memory p = words();
        for (uint256 k = 0; k < G1; ++k) {
            (p[k], p[N - G1 + k]) = (p[N - G1 + k], p[k]); // swap A and C
        }
        expectRevert(enc(p), input());
    }

    function test_wrongLength() public view {
        bytes memory p = enc(words());
        expectRevert(bytes.concat(p, bytes1(0)), input());
        assembly { mstore(p, sub(mload(p), 1)) }
        expectRevert(p, input());
    }

    // Without the EIP-2537 precompiles, calls to their addresses succeed and return nothing:
    // the verifier must still reject everything.
    function testNoPrecompiles_validProofRejected() public view {
        expectRevert(enc(words()), input());
    }

    function testNoPrecompiles_junkRejected() public view {
        uint256[N] memory p;
        for (uint256 k = 0; k < N; ++k) p[k] = k + 1;
        expectRevert(enc(p), [uint256(1), 2, 3]);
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

// Words of a G1 point in the Solidity proof encoding.
func g1Words(curve ecc.ID) int {
	if curve == ecc.BLS12_381 {
		return 3 // 2 * 48 bytes
	}
	return 2
}

// runSolidityVerifierTests exports gnark's Solidity verifier for vk and runs the Solidity test
// cases against `words` (EncodeProofForEVM's proof words) and `inputs` (the 3 public inputs,
// as Solidity literals) on Prague's EVM. For BLS12-381 it also checks, on Cancun's EVM (no
// EIP-2537), that the verifier rejects both the valid proof and junk.
func runSolidityVerifierTests(t *testing.T, curve ecc.ID, vk groth16.VerifyingKey, words, inputs []string) {
	t.Helper()
	forge, solc := forgeTools(t)
	if len(inputs) != 3 {
		t.Fatalf("got %d inputs, want 3", len(inputs))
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
	if err := SaveVerifierSolidity(dir, vk); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "Verifier.sol"))
	if err != nil {
		t.Fatal(err)
	}
	var proofLines, inputLines strings.Builder
	for i, word := range words {
		fmt.Fprintf(&proofLines, "        p[%d] = %s;\n", i, word)
	}
	for i, v := range inputs {
		fmt.Fprintf(&inputLines, "        i[%d] = %s;\n", i, v)
	}
	modulus := "0x" + curve.ScalarField().Text(16)
	files := map[string]string{
		"src/Verifier.sol":    string(raw),
		"test/Verifier.t.sol": fmt.Sprintf(solidityVerifierTest, len(words), g1Words(curve), modulus, proofLines.String(), inputLines.String()),
		"foundry.toml":        fmt.Sprintf("[profile.default]\nsrc = \"src\"\ntest = \"test\"\nout = \"out\"\nevm_version = \"prague\"\noffline = true\nsolc = %q\n", solc),
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	runForge := func(evm string, args ...string) string {
		cmd := exec.Command(forge, append([]string{"test", "--root", dir, "-vv", "--evm-version", evm}, args...)...)
		out, err := cmd.CombinedOutput()
		t.Logf("forge output (%s):\n%s", evm, out)
		if err != nil {
			t.Fatalf("forge test failed on %s: %v", evm, err)
		}
		return string(out)
	}
	if out := runForge("prague", "--no-match-test", "NoPrecompiles"); !strings.Contains(out, "7 passed") {
		t.Fatal("expected all 7 Solidity tests to pass on prague")
	}
	if curve == ecc.BLS12_381 {
		if out := runForge("cancun", "--match-test", "NoPrecompiles"); !strings.Contains(out, "2 passed") {
			t.Fatal("expected both no-precompile tests to pass on cancun")
		}
	}
}

// Generates gnark's verifier for a small circuit and checks it on Prague's EVM with forge:
// a valid proof verifies, and wrong inputs, unreduced inputs, invalid and non-canonical
// points, swapped points and wrong lengths are rejected.
// Skipped when forge is not on PATH; forge must be able to use a local solc (SOLC env var or
// solc on PATH), e.g. `nix shell nixpkgs#foundry nixpkgs#solc`.
func TestSolidityVerifier(t *testing.T) {
	forgeTools(t)

	for _, curve := range []ecc.ID{ecc.BN254, ecc.BLS12_381} {
		t.Run(curve.String(), func(t *testing.T) {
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
			runSolidityVerifierTests(t, curve, vk, words, []string{a.String(), b.String(), c.String()})
		})
	}
}

// Same checks on the real wrapper circuit: GROTH16_ASSET_DIR must contain the vk.bin of a
// setup over GROTH16_CURVE (bn254 or bls12_381, default bls12_381) and the groth16_proof.json
// produced by groth16-framework's test_groth16_proving_existing_assets* tests.
func TestSolidityVerifierRealAssets(t *testing.T) {
	assetDir := os.Getenv("GROTH16_ASSET_DIR")
	if assetDir == "" {
		t.Skip("GROTH16_ASSET_DIR not set")
	}
	forgeTools(t)

	curveName := os.Getenv("GROTH16_CURVE")
	if curveName == "" {
		curveName = "bls12_381"
	}
	curve, err := ParseCurve(curveName)
	if err != nil {
		t.Fatal(err)
	}
	vk, err := LoadVerifierKey(assetDir, curve)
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
	runSolidityVerifierTests(t, curve, vk, proof.Proofs, proof.Inputs)
}
