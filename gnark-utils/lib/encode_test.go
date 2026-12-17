package main

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark/backend/groth16"
	groth16_bls12381 "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// x * x == y
type squareCircuit struct {
	X frontend.Variable
	Y frontend.Variable `gnark:",public"`
}

func (c *squareCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.X, c.X), c.Y)
	return nil
}

func proveSquare(t *testing.T, curve ecc.ID) groth16.Proof {
	t.Helper()
	cs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &squareCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	pk, vk, err := groth16.Setup(cs)
	if err != nil {
		t.Fatal(err)
	}
	w, err := frontend.NewWitness(&squareCircuit{X: 7, Y: 49}, curve.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := groth16.Prove(cs, pk, w)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := w.Public()
	if err := groth16.Verify(proof, vk, pub); err != nil {
		t.Fatal(err)
	}
	return proof
}

func decodeWords(t *testing.T, words []string) []byte {
	t.Helper()
	var out []byte
	for _, w := range words {
		b, err := hex.DecodeString(strings.TrimPrefix(w, "0x"))
		if err != nil || len(b) != fpSize {
			t.Fatalf("word %q is not 32 hex bytes", w)
		}
		out = append(out, b...)
	}
	return out
}

// The BLS12-381 encoding is gnark's MarshalSolidity: 12 words = A (G1, 96 bytes), B (G2,
// 192 bytes), C (G1, 96 bytes), uncompressed. Decoding the words back must give exactly the
// proof's points, on the curve and in the subgroup.
func TestEncodeProofForEVMBLS12381(t *testing.T) {
	proof := proveSquare(t, ecc.BLS12_381)
	words, raw, err := EncodeProofForEVM(proof)
	if err != nil {
		t.Fatal(err)
	}
	if len(words) != 12 {
		t.Fatalf("got %d words, want 12", len(words))
	}
	if len(raw) == 0 {
		t.Fatal("raw proof is empty")
	}
	b := decodeWords(t, words)

	var a, c bls12381.G1Affine
	var bs bls12381.G2Affine
	if _, err := a.SetBytes(b[:96]); err != nil {
		t.Fatalf("A: %v", err)
	}
	if _, err := bs.SetBytes(b[96:288]); err != nil {
		t.Fatalf("B: %v", err)
	}
	if _, err := c.SetBytes(b[288:]); err != nil {
		t.Fatalf("C: %v", err)
	}

	p := proof.(*groth16_bls12381.Proof)
	if !a.Equal(&p.Ar) || !bs.Equal(&p.Bs) || !c.Equal(&p.Krs) {
		t.Fatal("decoded points differ from the proof's A, B, C")
	}
	for name, ok := range map[string]bool{
		"A": a.IsOnCurve() && a.IsInSubGroup(),
		"B": bs.IsOnCurve() && bs.IsInSubGroup(),
		"C": c.IsOnCurve() && c.IsInSubGroup(),
	} {
		if !ok {
			t.Fatalf("%s is not a valid subgroup point", name)
		}
	}
}

// BN254 keeps its previous encoding: the first 8 words of gnark's raw serialization.
func TestEncodeProofForEVMBN254Unchanged(t *testing.T) {
	proof := proveSquare(t, ecc.BN254)
	words, raw, err := EncodeProofForEVM(proof)
	if err != nil {
		t.Fatal(err)
	}
	if len(words) != 8 {
		t.Fatalf("got %d words, want 8", len(words))
	}
	if got := decodeWords(t, words); hex.EncodeToString(got) != hex.EncodeToString(raw[:8*fpSize]) {
		t.Fatal("BN254 words are not the first 256 raw proof bytes")
	}
}

func TestParseCurve(t *testing.T) {
	for name, want := range map[string]ecc.ID{"bn254": ecc.BN254, "bls12_381": ecc.BLS12_381} {
		if got, err := ParseCurve(name); err != nil || got != want {
			t.Fatalf("ParseCurve(%q) = %v, %v", name, got, err)
		}
	}
	if _, err := ParseCurve("bls12-377"); err == nil {
		t.Fatal("ParseCurve accepted an unsupported curve")
	}
}
