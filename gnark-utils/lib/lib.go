// This module is implemented by referencing PR [succinctx#353](https://github.com/succinctlabs/succinctx/pull/353).
// There're some reasons I don't use code of this PR directly:
// - It's a pending PR, will loss the commit if it's rebased or merged.
// - It's build with a tool of command line which only operates via files. But
//   we want to call proving and verifying as functions with string arguments.
// - We want to use Go as functions not a seprate process (or thread). Since it
//   could handle concurrent easily for the proving and verifying processes.
//
// The Groth16 proof can be over BN254 or BLS12-381. The curve is chosen when compiling the
// assets and when loading them (InitProver*, InitVerifier); proving and verifying then use
// the curve of the loaded keys. The wrapped Plonky2 proof must have been hashed over the same
// curve's scalar field (plonky2x Groth16WrapperParameters / Groth16Bls12381WrapperParameters).

package main

/*
   #include <stdlib.h>
*/
import "C"
import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"time"
	"unsafe"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381_fp "github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark/backend/groth16"
	groth16_bls12381 "github.com/consensys/gnark/backend/groth16/bls12-381"
	groth16_bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/logger"
	"github.com/pkg/errors"
	"github.com/succinctlabs/gnark-plonky2-verifier/types"
)

// Global variables for the proving process are only necessary to initialize
// once by InitProver function.
var R1CS constraint.ConstraintSystem
var PK groth16.ProvingKey

// Global variables for the verifying process are only necessary to initialize
// once by InitVerifier function.
var VK groth16.VerifyingKey

// Global logger
var Logger = logger.Logger()

// ParseCurve maps the curve names used across the FFI ("bn254", "bls12_381") to gnark's IDs.
func ParseCurve(name string) (ecc.ID, error) {
	switch name {
	case "bn254":
		return ecc.BN254, nil
	case "bls12_381":
		return ecc.BLS12_381, nil
	}
	return ecc.UNKNOWN, fmt.Errorf("unsupported curve %q (want bn254 or bls12_381)", name)
}

//export CompileAndGenerateAssets
func CompileAndGenerateAssets(
	commonCircuitData *C.char,
	verifierOnlyCircuitData *C.char,
	dstAssetDirStr *C.char,
	curveStr *C.char,
) *C.char {
	dstAssetDir := C.GoString(dstAssetDirStr)
	curve, err := ParseCurve(C.GoString(curveStr))
	if err != nil {
		return C.CString(err.Error())
	}

	// Check if the asset dir exists.
	_, err = os.Stat(dstAssetDir)
	if err != nil {
		return C.CString(fmt.Sprintf("destination asset dir doesn't exist: %v", err))
	}

	// Explicitly use the bit decomposition range checker could avoid
	// generating Groth16 Commitments which cause an error in Solidity
	// verification, could reference:
	// <https://github.com/Consensys/gnark/issues/860>
	// <https://github.com/succinctlabs/gnark-plonky2-verifier/blob/c01f530fe1d0107cc20da226cfec541ece9fb882/goldilocks/base.go#L131>
	// TODO: need to test if the below fixes could work with Groth16 commitments.
	// <https://github.com/Consensys/gnark/pull/1063>
	// <https://github.com/Lagrange-Labs/gnark-plonky2-verifier/pull/1>
	os.Setenv("USE_BIT_DECOMPOSITION_RANGE_CHECK", "true")

	// Bound the garbage that piles up during the setup (see setupMemoryLimit).
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(setupMemoryLimit()))

	Logger.Info().Msgf("starting compiling verifier circuit over %s", curve)

	// Compile the verifier circuit and generate the assets (R1CS, PK and VK).
	r1cs, pk, vk, err := CompileVerifierCircuit(
		C.GoString(commonCircuitData),
		C.GoString(verifierOnlyCircuitData),
		curve)
	if err != nil {
		return C.CString(fmt.Sprintf("failed to compile verifier circuit: %v", err))
	}

	// Save the asset files for further proving and verifying processes. These
	// asset files are only related with the common circuit data.
	err = SaveVerifierCircuit(dstAssetDir, r1cs, pk, vk)
	if err != nil {
		return C.CString(fmt.Sprintf("failed to save verifier circuit: %v", err))
	}

	Logger.Info().Msg("successfully compiled verifier circuit")

	// The keys are on disk and unreferenced: give their memory back to the OS rather than
	// keeping it in the Go heap for the rest of the (Rust) process.
	r1cs, pk, vk = nil, nil, nil
	releaseMemory("after saving the Groth16 assets")

	return nil
}

// defaultSetupMemoryLimit is the soft Go memory limit applied during the Groth16 setup.
// Measured on the BLS12-381 query circuit (gen-params --only-groth16): the process peak went
// from 89.3 GiB to 72.4 GiB with 40 GiB, for ~1.4% more time. The live heap of the setup is
// above this value, so a lower limit would mostly make the GC run continuously.
const defaultSetupMemoryLimit = 40 << 30

// setupMemoryLimit returns the soft memory limit to use during the Groth16 setup: the one set
// with the GOMEMLIMIT environment variable if any (the Go runtime already applies it), else
// defaultSetupMemoryLimit.
func setupMemoryLimit() int64 {
	if _, ok := os.LookupEnv("GOMEMLIMIT"); ok {
		// A negative value only reads the current limit.
		return debug.SetMemoryLimit(-1)
	}
	return defaultSetupMemoryLimit
}

// releaseMemory runs the garbage collector and returns freed memory to the OS. The Go GC
// otherwise lets the heap grow to ~2x the live data (GOGC=100) and keeps freed pages, which
// for the multi-GB Groth16 objects inflates the process' peak memory.
func releaseMemory(when string) {
	debug.FreeOSMemory()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	Logger.Info().Msgf("Go heap %s: %.1f GiB in use, %.1f GiB held from the OS",
		when, float64(stats.HeapInuse)/(1<<30), float64(stats.HeapSys-stats.HeapReleased)/(1<<30))
}

//export InitProver
func InitProver(assetDirStr *C.char, curveStr *C.char) *C.char {
	assetDir := C.GoString(assetDirStr)
	return cResult(initProverFromFiles(assetDir+"/r1cs.bin", assetDir+"/pk.bin", C.GoString(curveStr)))
}

// InitProverFromFiles initializes the prover by streaming the R1CS and proving key from the
// given files. Only the parsed keys are kept in memory, in Go; nothing is copied through
// Rust. Prefer it to InitProverFromBytes, which needs the raw bytes, their Base64 copies
// and the decoded keys in memory at once.
//
//export InitProverFromFiles
func InitProverFromFiles(r1csPath *C.char, pkPath *C.char, curveStr *C.char) *C.char {
	return cResult(initProverFromFiles(C.GoString(r1csPath), C.GoString(pkPath), C.GoString(curveStr)))
}

// cResult converts a Go error to the FFI convention: nil on success, an error string
// (freed by the caller with FreeString) otherwise.
func cResult(err error) *C.char {
	if err != nil {
		return C.CString(err.Error())
	}
	return nil
}

func initProverFromFiles(r1csPath, pkPath, curveName string) error {
	os.Setenv("USE_BIT_DECOMPOSITION_RANGE_CHECK", "true")

	curve, err := ParseCurve(curveName)
	if err != nil {
		return err
	}
	start := time.Now()
	r1cs, err := LoadCircuitFromPath(r1csPath, curve)
	if err != nil {
		return fmt.Errorf("failed to load verifier circuit: %w", err)
	}
	Logger.Info().Msgf("loaded %s R1CS from %s in %s", curve, r1csPath, time.Since(start))
	start = time.Now()
	pk, err := LoadProvingKeyFromPath(pkPath, curve)
	if err != nil {
		return fmt.Errorf("failed to load proving key: %w", err)
	}
	Logger.Info().Msgf("loaded %s proving key from %s in %s (no point checks: the file must be checksummed)", curve, pkPath, time.Since(start))
	// Only replace the prover's keys once both loaded.
	R1CS, PK = r1cs, pk
	setProverGCPercent()

	return nil
}

// defaultProverGCPercent is the Go GC percentage used once the prover's keys are loaded.
// The keys are most of the live heap (38-47 GB for the BLS12-381 query circuit), so with the
// default GOGC=100 the heap may grow to ~2x that between collections. Next to the worker's
// ~50 GB of Rust-side parameters, a large BLS12-381 worker was OOM-killed on a 125 GB host
// after 3-4 back-to-back proofs (RSS 95, 105, 112, then over 123 GB). With 20 it held at
// at most 111 GB over 10 back-to-back proofs, with the same proving time (~32 s) and
// negligible GC time.
// A memory limit does not fit here: the right value depends on the Rust side's memory.
const defaultProverGCPercent = 20

// setProverGCPercent applies defaultProverGCPercent, unless the GOGC environment variable is set
// (the Go runtime already applies it).
func setProverGCPercent() {
	if _, ok := os.LookupEnv("GOGC"); ok {
		return
	}
	debug.SetGCPercent(defaultProverGCPercent)
	Logger.Info().Msgf("Go GC percentage set to %d for proving (override with GOGC)", defaultProverGCPercent)
}

//export InitProverFromBytes
func InitProverFromBytes(base64R1CS *C.char, base64PK *C.char, curveStr *C.char) *C.char {
	os.Setenv("USE_BIT_DECOMPOSITION_RANGE_CHECK", "true")

	curve, err := ParseCurve(C.GoString(curveStr))
	if err != nil {
		return C.CString(err.Error())
	}

	r1csBytes, err := base64.StdEncoding.DecodeString(C.GoString(base64R1CS))
	if err != nil {
		return C.CString(fmt.Sprintf("failed to decode Base64 R1CS: %v", err))
	}

	pkBytes, err := base64.StdEncoding.DecodeString(C.GoString(base64PK))
	if err != nil {
		return C.CString(fmt.Sprintf("failed to decode Base64 PK: %v", err))
	}

	R1CS, err = LoadCircuitFromBytes(r1csBytes, curve)
	if err != nil {
		return C.CString(fmt.Sprintf("failed to load verifier circuit: %v", err))
	}
	PK, err = LoadProvingKeyFromBytes(pkBytes, curve)
	if err != nil {
		return C.CString(fmt.Sprintf("failed to load proving key: %v", err))
	}
	setProverGCPercent()

	return nil
}

//export Prove
func Prove(
	verifierOnlyCircuitData *C.char,
	proofWithPublicInputs *C.char,
) *C.char {
	os.Setenv("USE_BIT_DECOMPOSITION_RANGE_CHECK", "true")

	Logger.Info().Msg("starting prove -- generating proof")
	proof, err := ProveCircuit(C.GoString(verifierOnlyCircuitData), C.GoString(proofWithPublicInputs))
	if err != nil {
		// TODO: we only log the error here, since no tuple in C and we don't
		// want to make it complicated.
		Logger.Info().Msgf("failed to generate proof: %v", err)
		return nil
	}

	Logger.Info().Msg("successfully created proof")

	return C.CString(proof)
}

//export InitVerifier
func InitVerifier(assetDir *C.char, curveStr *C.char) *C.char {
	os.Setenv("USE_BIT_DECOMPOSITION_RANGE_CHECK", "true")

	curve, err := ParseCurve(C.GoString(curveStr))
	if err != nil {
		return C.CString(err.Error())
	}
	VK, err = LoadVerifierKey(C.GoString(assetDir), curve)
	if err != nil {
		return C.CString(fmt.Sprintf("failed to load verifier key: %v", err))
	}

	return nil
}

//export Verify
func Verify(proofStr *C.char) *C.char {
	os.Setenv("USE_BIT_DECOMPOSITION_RANGE_CHECK", "true")

	Logger.Info().Msg("starting verify")

	if VK == nil {
		return C.CString("verifier is not initialized: call InitVerifier first")
	}
	curve := VK.CurveID()

	var groth16Proof Groth16Proof
	err := json.Unmarshal([]byte(C.GoString(proofStr)), &groth16Proof)
	if err != nil {
		return C.CString(fmt.Sprintf("failed to unmarshal Groth16 proof: %v", err))
	}

	proof := groth16.NewProof(curve)
	_, err = proof.ReadFrom(bytes.NewReader(groth16Proof.RawProof))
	if err != nil {
		return C.CString(fmt.Sprintf("failed to load proof: %v", err))
	}

	publicWitness, err := witness.New(curve.ScalarField())
	if err != nil {
		return C.CString(fmt.Sprintf("failed to create public witness: %v", err))
	}

	_, err = publicWitness.ReadFrom(bytes.NewReader(groth16Proof.RawPublicWitness))
	if err != nil {
		return C.CString(fmt.Sprintf("failed to load public witness: %v", err))
	}

	err = groth16.Verify(proof, VK, publicWitness)
	if err != nil {
		return C.CString(fmt.Sprintf("failed to verify proof: %v", err))
	}

	Logger.Info().Msg("successfully verified proof")
	return nil
}

//export FreeString
func FreeString(str *C.char) {
	C.free(unsafe.Pointer(str))
}

func CompileVerifierCircuit(
	commonCircuitDataStr string,
	verifierOnlyCircuitDataStr string,
	curve ecc.ID,
) (constraint.ConstraintSystem, groth16.ProvingKey, groth16.VerifyingKey, error) {
	verifierOnlyCircuitData, err := DeserializeVerifierOnlyCircuitData(verifierOnlyCircuitDataStr)
	if err != nil {
		return nil, nil, nil, err
	}
	commonCircuitData, err := DeserializeCommonCircuitData(commonCircuitDataStr)
	if err != nil {
		return nil, nil, nil, err
	}
	proofWithPis := NewProofWithPublicInputs(commonCircuitData)

	circuit := VerifierCircuit{
		ProofWithPis:      proofWithPis,
		VerifierData:      *verifierOnlyCircuitData,
		VerifierDigest:    new(frontend.Variable),
		InputHash:         new(frontend.Variable),
		OutputHash:        new(frontend.Variable),
		CommonCircuitData: *commonCircuitData,
	}

	// Compile the verifier circuit. Its Poseidon chip is picked from this field.
	r1cs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &circuit)
	if err != nil {
		return nil, nil, nil, errors.Wrap(err, "compile verifier circuit")
	}
	// The circuit builder's intermediate state is garbage now; return it to the OS before
	// the setup, which needs the most memory.
	releaseMemory("after compiling the verifier circuit")

	Logger.Info().Msg("running circuit setup")
	start := time.Now()
	pk, vk, err := groth16.Setup(r1cs)
	if err != nil {
		return nil, nil, nil, err
	}
	elapsed := time.Since(start)
	Logger.Info().Msg("successfully ran circuit setup in " + elapsed.String())

	return r1cs, pk, vk, nil
}

func SaveVerifierCircuit(assetDir string, r1cs constraint.ConstraintSystem, pk groth16.ProvingKey, vk groth16.VerifyingKey) error {
	// Create the asset dir if not exists.
	os.MkdirAll(assetDir, 0755)

	// Save the R1CS.
	r1csFile, err := os.Create(assetDir + "/r1cs.bin")
	if err != nil {
		return errors.Wrap(err, "create r1cs file")
	}
	r1cs.WriteTo(r1csFile)
	r1csFile.Close()
	Logger.Info().Msg("Successfully saved circuit constraints to r1cs.bin")

	// Save the PK.
	Logger.Info().Msg("Saving proving key to pk.bin")
	pkFile, err := os.Create(assetDir + "/pk.bin")
	if err != nil {
		return errors.Wrap(err, "create pk file")
	}
	pk.WriteRawTo(pkFile)
	pkFile.Close()
	Logger.Info().Msg("Successfully saved proving key to pk.bin")

	// Save the VK.
	vkFile, err := os.Create(assetDir + "/vk.bin")
	if err != nil {
		return errors.Wrap(err, "create vk file")
	}
	vk.WriteRawTo(vkFile)
	vkFile.Close()
	Logger.Info().Msg("Successfully saved verifying key to vk.bin")

	// Save the Solidity verifier contract.
	err = SaveVerifierSolidity(assetDir, vk)
	if err != nil {
		return err
	}

	return nil
}

func SaveVerifierSolidity(assetDir string, vk groth16.VerifyingKey) error {
	// Create a new buffer and export the VerifyingKey into it as a Solidity
	// contract and convert the buffer content to a string for further
	// manipulation. gnark only exports BN254 verifiers; the BLS12-381 one
	// (EIP-2537) comes from solidity_bls12381.go.
	buf := new(bytes.Buffer)
	var err error
	switch vk := vk.(type) {
	case *groth16_bls12381.VerifyingKey:
		err = ExportSolidityBLS12381(vk, buf)
	default:
		err = vk.ExportSolidity(buf)
	}
	if err != nil {
		return errors.Wrap(err, "export verifying key to solidity")
	}
	content := buf.String()

	contractFile, err := os.Create(assetDir + "/Verifier.sol")
	if err != nil {
		return errors.Wrap(err, "create Verifier.sol file")
	}
	defer contractFile.Close()

	w := bufio.NewWriter(contractFile)
	// write the new content to the writer
	if _, err = w.Write([]byte(content)); err != nil {
		return errors.Wrap(err, "write to Verifier.sol")
	}

	return nil
}

func LoadCircuitFromBytes(r1csBytes []byte, curve ecc.ID) (constraint.ConstraintSystem, error) {
	r1cs := groth16.NewCS(curve)
	r1csReader := bytes.NewReader(r1csBytes)
	_, err := r1cs.ReadFrom(r1csReader)
	if err != nil {
		return nil, errors.Wrap(err, "read r1cs bytes")
	}

	return r1cs, nil
}

// fileReadBufferSize is the read buffer used to stream the (multi-GB) asset files.
const fileReadBufferSize = 1 << 20

func LoadCircuitFromFile(assetDir string, curve ecc.ID) (constraint.ConstraintSystem, error) {
	return LoadCircuitFromPath(assetDir+"/r1cs.bin", curve)
}

// LoadCircuitFromPath streams the R1CS from `path`.
func LoadCircuitFromPath(path string, curve ecc.ID) (constraint.ConstraintSystem, error) {
	r1cs := groth16.NewCS(curve)
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.Wrap(err, "open r1cs file")
	}
	defer f.Close()
	_, err = r1cs.ReadFrom(bufio.NewReaderSize(f, fileReadBufferSize))
	if err != nil {
		return nil, errors.Wrapf(err, "read r1cs file %s", path)
	}

	return r1cs, nil
}

func LoadProvingKeyFromBytes(pkBytes []byte, curve ecc.ID) (groth16.ProvingKey, error) {
	pk := groth16.NewProvingKey(curve)
	pkReader := bytes.NewReader(pkBytes)
	_, err := pk.ReadFrom(pkReader)
	if err != nil {
		return pk, errors.Wrap(err, "read pk bytes")
	}

	return pk, nil
}

func LoadProvingKeyFromFile(assetDir string, curve ecc.ID) (groth16.ProvingKey, error) {
	return LoadProvingKeyFromPath(assetDir+"/pk.bin", curve)
}

// LoadProvingKeyFromPath streams the proving key from `path`.
//
// It uses UnsafeReadFrom, which skips the on-curve and subgroup checks of every point (tens
// of millions of them for the wrapper circuit). This trusts the file: callers must have
// verified its integrity, as lgn-provers does with a blake3 checksum of every asset file
// before loading it. A key with invalid points does not threaten soundness (the verifier
// checks the proof), but would make proving fail or produce invalid proofs.
func LoadProvingKeyFromPath(path string, curve ecc.ID) (groth16.ProvingKey, error) {
	pk := groth16.NewProvingKey(curve)
	f, err := os.Open(path)
	if err != nil {
		return pk, errors.Wrap(err, "open pk file")
	}
	defer f.Close()
	_, err = pk.UnsafeReadFrom(bufio.NewReaderSize(f, fileReadBufferSize))
	if err != nil {
		return pk, errors.Wrapf(err, "read pk file %s", path)
	}

	return pk, nil
}

func LoadVerifierKey(assetDir string, curve ecc.ID) (groth16.VerifyingKey, error) {
	vk := groth16.NewVerifyingKey(curve)
	f, err := os.Open(assetDir + "/vk.bin")
	if err != nil {
		return nil, errors.Wrap(err, "open vk file")
	}
	_, err = vk.ReadFrom(f)
	if err != nil {
		return nil, errors.Wrap(err, "read vk file")
	}
	f.Close()

	return vk, nil
}

// fpSize is the size of a 32-byte EVM word, used for BN254 base field elements and for the
// scalar field elements (public inputs) of both curves.
const fpSize = 4 * 8

// EncodeProofForEVM returns the raw gnark proof bytes and the proof as 32-byte hex words in
// the layout the on-chain verifier expects:
//   - BN254 (8 words): A, B, C as EIP-197 encodes them (gnark's raw serialization, G2
//     coordinates ordered c1, c0).
//   - BLS12-381 (16 words): A (G1), B (G2), C (G1) in EIP-2537 encoding: every base field
//     element as 64 bytes (16 zero bytes, then 48 big-endian bytes), G2 coordinates ordered
//     c0, c1. A G1 point is 4 words, a G2 point 8.
func EncodeProofForEVM(proof groth16.Proof) ([]string, []byte, error) {
	var buf bytes.Buffer
	if _, err := proof.WriteRawTo(&buf); err != nil {
		return nil, nil, errors.Wrap(err, "serialize proof")
	}
	proofBytes := buf.Bytes()
	Logger.Info().Msg("proof byte length: " + strconv.Itoa(len(proofBytes)))

	switch p := proof.(type) {
	case *groth16_bn254.Proof:
		// Ensure proofBytes contains enough data for the expected operation.
		expectedLength := fpSize * 8
		if len(proofBytes) < expectedLength {
			return nil, nil, fmt.Errorf("proofBytes length is %d, expected at least %d", len(proofBytes), expectedLength)
		}
		proofs := make([]string, 8)
		for i := 0; i < 8; i++ {
			proofs[i] = "0x" + hex.EncodeToString(proofBytes[i*fpSize:(i+1)*fpSize])
		}
		return proofs, proofBytes, nil

	case *groth16_bls12381.Proof:
		// Commitments would need extra on-chain handling; the bit decomposition range
		// checker is what keeps the circuit free of them.
		if len(p.Commitments) != 0 {
			return nil, nil, fmt.Errorf("proof has %d Pedersen commitments, the EVM encoding supports none", len(p.Commitments))
		}
		var words []string
		appendFp := func(e *bls12381_fp.Element) {
			b := e.Bytes() // 48 bytes, big-endian, canonical
			var padded [2 * fpSize]byte
			copy(padded[2*fpSize-len(b):], b[:])
			words = append(words,
				"0x"+hex.EncodeToString(padded[:fpSize]),
				"0x"+hex.EncodeToString(padded[fpSize:]))
		}
		appendFp(&p.Ar.X)
		appendFp(&p.Ar.Y)
		appendFp(&p.Bs.X.A0)
		appendFp(&p.Bs.X.A1)
		appendFp(&p.Bs.Y.A0)
		appendFp(&p.Bs.Y.A1)
		appendFp(&p.Krs.X)
		appendFp(&p.Krs.Y)
		return words, proofBytes, nil
	}
	return nil, nil, fmt.Errorf("unsupported proof type %T", proof)
}

func ProveCircuit(
	verifierOnlyCircuitDataStr string,
	proofWithPublicInputsStr string,
) (string, error) {
	if PK == nil || R1CS == nil {
		return "", errors.New("prover is not initialized: call InitProver first")
	}
	curve := PK.CurveID()

	Logger.Info().Msg("loading verifier only circuit data and proof with public inputs")
	verifierOnlyCircuitData, err := DeserializeVerifierOnlyCircuitData(verifierOnlyCircuitDataStr)
	if err != nil {
		return "", err
	}
	var proofWithPisRaw types.ProofWithPublicInputsRaw
	err = json.Unmarshal([]byte(proofWithPublicInputsStr), &proofWithPisRaw)
	proofWithPis, err := DeserializeProofWithPublicInputs(proofWithPublicInputsStr)
	if err != nil {
		return "", err
	}

	inputHash, outputHash := GetInputHashOutputHash(proofWithPisRaw)

	// Circuit assignment
	assignment := &VerifierCircuit{
		ProofWithPis:   *proofWithPis,
		VerifierData:   *verifierOnlyCircuitData,
		VerifierDigest: verifierOnlyCircuitData.CircuitDigest,
		InputHash:      frontend.Variable(inputHash),
		OutputHash:     frontend.Variable(outputHash),
	}

	Logger.Info().Msg("generating witness")
	start := time.Now()
	witness, err := frontend.NewWitness(assignment, curve.ScalarField())
	if err != nil {
		return "", errors.Wrap(err, "generate witness")
	}
	elapsed := time.Since(start)
	Logger.Info().Msg("successfully generated witness in " + elapsed.String())

	Logger.Info().Msgf("creating proof over %s", curve)
	start = time.Now()
	proof, err := groth16.Prove(R1CS, PK, witness)
	if err != nil {
		return "", errors.Wrap(err, "create proof")
	}

	elapsed = time.Since(start)
	Logger.Info().Msg("successfully created proof in " + elapsed.String())

	proofs, proofBytes, err := EncodeProofForEVM(proof)
	if err != nil {
		return "", err
	}

	publicWitness, _ := witness.Public()
	rawPublicWitnessBytes, _ := publicWitness.MarshalBinary()
	// We cut off the first 12 bytes because they encode length information.
	publicWitnessBytes := rawPublicWitnessBytes[12:]
	if len(publicWitnessBytes) < 3*fpSize {
		return "", fmt.Errorf("public witness is %d bytes, expected at least %d", len(publicWitnessBytes), 3*fpSize)
	}

	inputs := make([]string, 3)
	// Print out the public witness bytes.
	for i := 0; i < 3; i++ {
		inputs[i] = "0x" + hex.EncodeToString(publicWitnessBytes[i*fpSize:(i+1)*fpSize])
	}

	// Format the Groth16 proof.
	jsonProofWithWitness, err := json.Marshal(Groth16Proof{
		Inputs:           inputs,
		Proofs:           proofs,
		RawProof:         proofBytes,
		RawPublicWitness: rawPublicWitnessBytes,
	})
	if err != nil {
		return "", errors.Wrap(err, "marshal proof with witness")
	}

	return string(jsonProofWithWitness), nil
}

func GetInputHashOutputHash(proofWithPis types.ProofWithPublicInputsRaw) (*big.Int, *big.Int) {
	publicInputs := proofWithPis.PublicInputs
	if len(publicInputs) != 64 {
		panic("publicInputs must be 64 bytes")
	}
	publicInputsBytes := make([]byte, 64)
	for i, v := range publicInputs {
		publicInputsBytes[i] = byte(v & 0xFF)
	}
	inputHash := new(big.Int).SetBytes(publicInputsBytes[0:32])
	outputHash := new(big.Int).SetBytes(publicInputsBytes[32:64])
	// 253 bits fit both scalar fields (BN254 r ~ 2^253.6, BLS12-381 r ~ 2^254.9).
	if inputHash.BitLen() > 253 {
		panic("inputHash must be at most 253 bits")
	}
	if outputHash.BitLen() > 253 {
		panic("outputHash must be at most 253 bits")
	}
	return inputHash, outputHash
}

// Necessary for go-build
func main() {}
