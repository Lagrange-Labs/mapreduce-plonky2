package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// writeSquareAssets sets up the x*x == y circuit over `curve` and writes r1cs.bin and pk.bin
// to `dir` like SaveVerifierCircuit does. It returns the verifying key.
func writeSquareAssets(t *testing.T, curve ecc.ID, dir string) groth16.VerifyingKey {
	t.Helper()
	cs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &squareCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	pk, vk, err := groth16.Setup(cs)
	if err != nil {
		t.Fatal(err)
	}
	for name, write := range map[string]func(*os.File) error{
		"r1cs.bin": func(f *os.File) error { _, err := cs.WriteTo(f); return err },
		"pk.bin":   func(f *os.File) error { _, err := pk.WriteRawTo(f); return err },
	} {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := write(f); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	return vk
}

func curveName(curve ecc.ID) string {
	if curve == ecc.BLS12_381 {
		return "bls12_381"
	}
	return "bn254"
}

// Keys streamed from files must be usable for proving, for both curves.
func TestInitProverFromFiles(t *testing.T) {
	for _, curve := range []ecc.ID{ecc.BN254, ecc.BLS12_381} {
		t.Run(curve.String(), func(t *testing.T) {
			dir := t.TempDir()
			vk := writeSquareAssets(t, curve, dir)

			err := initProverFromFiles(filepath.Join(dir, "r1cs.bin"), filepath.Join(dir, "pk.bin"), curveName(curve))
			if err != nil {
				t.Fatal(err)
			}
			if PK.CurveID() != curve {
				t.Fatalf("loaded proving key is over %s, want %s", PK.CurveID(), curve)
			}

			w, err := frontend.NewWitness(&squareCircuit{X: 9, Y: 81}, curve.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			proof, err := groth16.Prove(R1CS, PK, w)
			if err != nil {
				t.Fatal(err)
			}
			pub, _ := w.Public()
			if err := groth16.Verify(proof, vk, pub); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A failed load must report the file, and must not leave half-replaced prover keys behind.
func TestInitProverFromFilesErrors(t *testing.T) {
	dir := t.TempDir()
	writeSquareAssets(t, ecc.BLS12_381, dir)
	r1csPath, pkPath := filepath.Join(dir, "r1cs.bin"), filepath.Join(dir, "pk.bin")
	if err := initProverFromFiles(r1csPath, pkPath, "bls12_381"); err != nil {
		t.Fatal(err)
	}
	r1csBefore, pkBefore := R1CS, PK

	missing := filepath.Join(dir, "missing-pk.bin")
	err := initProverFromFiles(r1csPath, missing, "bls12_381")
	if err == nil || !strings.Contains(err.Error(), "open pk file") {
		t.Fatalf("missing pk.bin: got %v", err)
	}
	if err := initProverFromFiles(r1csPath, pkPath, "bn254"); err == nil {
		t.Fatal("loading BLS12-381 assets as BN254 succeeded")
	}
	if err := initProverFromFiles(r1csPath, pkPath, "bls12-377"); err == nil {
		t.Fatal("unsupported curve accepted")
	}

	// UnsafeReadFrom skips point checks, not decoding: a truncated key must still fail.
	raw, err := os.ReadFile(pkPath)
	if err != nil {
		t.Fatal(err)
	}
	truncated := filepath.Join(dir, "truncated-pk.bin")
	if err := os.WriteFile(truncated, raw[:len(raw)/2], 0o644); err != nil {
		t.Fatal(err)
	}
	if err := initProverFromFiles(r1csPath, truncated, "bls12_381"); err == nil {
		t.Fatal("truncated pk.bin loaded")
	}
	if R1CS != r1csBefore || PK != pkBefore {
		t.Fatal("a failed load replaced the prover keys")
	}
}
