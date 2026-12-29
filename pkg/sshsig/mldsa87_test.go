// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"io"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// A development build of OpenSSH from December 2026 produced the test files
// before the 10.7 release. They contain an ssh-mldsa87-p384 key, signatures
// of goldenData and a certificate issued by another ssh-mldsa87-p384 key.
func readTestdata(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func goldenMLDSA87P384Key(t *testing.T) string {
	t.Helper()
	fields := strings.Fields(readTestdata(t, "mldsa87-p384.pub"))
	return fields[0] + " " + fields[1]
}

func goldenMLDSA87P384(t *testing.T) *Signature {
	t.Helper()
	sig, err := SignatureRead(strings.NewReader(readTestdata(t, "mldsa87-p384-sha512.sig")))
	if err != nil {
		t.Fatalf("SignatureRead() error = %v", err)
	}
	return sig
}

func TestMLDSA87P384PublicKey(t *testing.T) {
	line := goldenMLDSA87P384Key(t)
	pk, err := ParsePublicKeyLine(line + " comment")
	if err != nil {
		t.Fatalf("ParsePublicKeyLine() error = %v", err)
	}
	if pk.Type() != KeyAlgoMLDSA87P384 {
		t.Errorf("Type() = %q, want %q", pk.Type(), KeyAlgoMLDSA87P384)
	}
	if got := PublicKeyString(pk); got != line {
		t.Errorf("PublicKeyString() = %.60q..., want the parsed key line", got)
	}
	// As printed by `ssh-keygen -l`.
	const fingerprint = "SHA256:hjXkW9tGuKU2h2y29CCq8a5yYjue9ak2C4UCCYPe814"
	if got := ssh.FingerprintSHA256(pk); got != fingerprint {
		t.Errorf("FingerprintSHA256() = %q, want %q", got, fingerprint)
	}
	info := NewPublicKeyInfo(pk)
	if info.Format != KeyAlgoMLDSA87P384 || info.Application != nil {
		t.Errorf("NewPublicKeyInfo() = %+v, want format %q and no application",
			info, KeyAlgoMLDSA87P384)
	}
}

func TestMLDSA87P384OpenSSHSignaturesVerify(t *testing.T) {
	key, err := ParsePublicKeyLine(goldenMLDSA87P384Key(t))
	if err != nil {
		t.Fatal(err)
	}
	for file, hash := range map[string]HashAlgorithm{
		"mldsa87-p384-sha512.sig": HashSHA512,
		"mldsa87-p384-sha256.sig": HashSHA256,
	} {
		t.Run(string(hash), func(t *testing.T) {
			sig, err := SignatureRead(strings.NewReader(readTestdata(t, file)))
			if err != nil {
				t.Fatalf("SignatureRead() error = %v", err)
			}
			if sig.HashAlgorithm != hash || sig.Signature.Format != KeyAlgoMLDSA87P384 {
				t.Errorf("hash, format = %q, %q, want %q, %q",
					sig.HashAlgorithm, sig.Signature.Format, hash, KeyAlgoMLDSA87P384)
			}
			if !PublicKeyEqual(sig.PublicKey, key) {
				t.Error("signature key differs from the key file")
			}
			if err := SignatureVerify(strings.NewReader(goldenData), sig); err != nil {
				t.Errorf("SignatureVerify() error = %v", err)
			}
			if err := SignatureVerify(strings.NewReader("other\n"), sig); err == nil {
				t.Error("SignatureVerify() of other data error = nil, want a failure")
			}
		})
	}
}

// mldsa87P384Wire returns the ML-DSA-87 key and the P-384 point of a key blob.
func mldsa87P384Wire(t *testing.T, blob []byte) (name string, mldsaKey, point []byte) {
	t.Helper()
	var wire struct {
		Name string
		Key  []byte
	}
	if err := ssh.Unmarshal(blob, &wire); err != nil {
		t.Fatal(err)
	}
	var ec struct{ Point []byte }
	if err := ssh.Unmarshal(wire.Key[mldsa.MLDSA87PublicKeySize:], &ec); err != nil {
		t.Fatal(err)
	}
	return wire.Name, wire.Key[:mldsa.MLDSA87PublicKeySize], ec.Point
}

func mldsa87P384Blob(name string, key []byte, rest ...[]byte) []byte {
	key = bytes.Clone(key)
	for _, r := range rest {
		key = append(key, r...)
	}
	return ssh.Marshal(struct {
		Name string
		Key  []byte
	}{name, key})
}

func sshString(b []byte) []byte { return ssh.Marshal(struct{ B []byte }{b}) }

func TestMLDSA87P384RejectsMalformedKeys(t *testing.T) {
	pk, err := ParsePublicKeyLine(goldenMLDSA87P384Key(t))
	if err != nil {
		t.Fatal(err)
	}
	name, mldsaKey, point := mldsa87P384Wire(t, pk.Marshal())
	x, y := point[1:49], point[49:]
	offCurve := bytes.Clone(point)
	offCurve[len(offCurve)-1] ^= 1
	compressed := append([]byte{2 + y[len(y)-1]&1}, x...)
	hybrid := append([]byte{6 + y[len(y)-1]&1}, point[1:]...)

	for name, blob := range map[string][]byte{
		"short ml-dsa key":   mldsa87P384Blob(name, mldsaKey[1:], sshString(point)),
		"long ml-dsa key":    mldsa87P384Blob(name, append(bytes.Clone(mldsaKey), 0), sshString(point)),
		"missing point":      mldsa87P384Blob(name, mldsaKey),
		"empty point":        mldsa87P384Blob(name, mldsaKey, sshString(nil)),
		"point at infinity":  mldsa87P384Blob(name, mldsaKey, sshString([]byte{0})),
		"compressed point":   mldsa87P384Blob(name, mldsaKey, sshString(compressed)),
		"hybrid point":       mldsa87P384Blob(name, mldsaKey, sshString(hybrid)),
		"point off curve":    mldsa87P384Blob(name, mldsaKey, sshString(offCurve)),
		"short point":        mldsa87P384Blob(name, mldsaKey, sshString(point[:len(point)-1])),
		"trailing in key":    mldsa87P384Blob(name, mldsaKey, sshString(point), []byte{0}),
		"trailing after key": append(pk.Marshal(), 0, 0, 0, 0),
		"other type name":    mldsa87P384Blob(KeyAlgoMLDSA44Ed25519, mldsaKey, sshString(point)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParsePublicKey(base64.StdEncoding.EncodeToString(blob)); err == nil {
				t.Error("ParsePublicKey() error = nil, want a failure")
			}
		})
	}
}

// mldsa87P384Signer signs like OpenSSH, offering its key the way an agent
// listing does.
type mldsa87P384Signer struct {
	mldsa *mldsa.PrivateKey
	ecdsa *ecdsa.PrivateKey
}

func newMLDSA87P384Signer(t *testing.T) mldsa87P384Signer {
	t.Helper()
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("generating ML-DSA key: %v", err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generating ECDSA key: %v", err)
	}
	return mldsa87P384Signer{mldsa: mldsaKey, ecdsa: ecdsaKey}
}

func (s mldsa87P384Signer) PublicKey() ssh.PublicKey {
	point, err := s.ecdsa.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	blob := mldsa87P384Blob(KeyAlgoMLDSA87P384, s.mldsa.PublicKey().Bytes(), sshString(point))
	return &agent.Key{Format: KeyAlgoMLDSA87P384, Blob: blob}
}

func (s mldsa87P384Signer) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	const label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
	digest := sha512.Sum512(data)
	message := append([]byte("CompositeAlgorithmSignatures2025"+label+"\x00"), digest[:]...)
	sig, err := s.mldsa.Sign(nil, message, &mldsa.Options{Context: label})
	if err != nil {
		return nil, err
	}
	ecDigest := sha512.Sum384(message)
	r, ss, err := ecdsa.Sign(rand.Reader, s.ecdsa, ecDigest[:])
	if err != nil {
		return nil, err
	}
	sig = append(sig, ssh.Marshal(struct{ R, S *big.Int }{r, ss})...)
	return &ssh.Signature{Format: KeyAlgoMLDSA87P384, Blob: sig}, nil
}

func TestMLDSA87P384AgentSignatureVerifies(t *testing.T) {
	sig, err := SignatureCreate(newMLDSA87P384Signer(t), "file", strings.NewReader(goldenData))
	if err != nil {
		t.Fatalf("SignatureCreate() error = %v", err)
	}
	if err := SignatureVerify(strings.NewReader(goldenData), sig); err != nil {
		t.Errorf("SignatureVerify() error = %v, want nil", err)
	}
}

// splitMLDSA87P384Signature returns the ML-DSA signature and the ECDSA r and s.
func splitMLDSA87P384Signature(t *testing.T, blob []byte) (mldsaSig []byte, r, s *big.Int) {
	t.Helper()
	var ec struct{ R, S *big.Int }
	if err := ssh.Unmarshal(blob[mldsa.MLDSA87SignatureSize:], &ec); err != nil {
		t.Fatal(err)
	}
	return blob[:mldsa.MLDSA87SignatureSize], ec.R, ec.S
}

// Each half must verify on its own, or the hybrid is only as strong as the
// weaker algorithm.
func TestMLDSA87P384RequiresBothSignatures(t *testing.T) {
	for name, mutate := range map[string]func(mldsaSig []byte, r, s *big.Int){
		"ml-dsa": func(mldsaSig []byte, _, _ *big.Int) { mldsaSig[0] ^= 1 },
		"ecdsa":  func(_ []byte, _, s *big.Int) { s.Add(s, big.NewInt(1)) },
	} {
		t.Run(name, func(t *testing.T) {
			sig := goldenMLDSA87P384(t)
			mldsaSig, r, s := splitMLDSA87P384Signature(t, sig.Signature.Blob)
			mutate(mldsaSig, r, s)
			sig.Signature.Blob = append(mldsaSig, ssh.Marshal(struct{ R, S *big.Int }{r, s})...)
			err := SignatureVerify(strings.NewReader(goldenData), sig)
			if err == nil || err.Error() != "signature did not verify" {
				t.Errorf("SignatureVerify() error = %v, want %q", err, "signature did not verify")
			}
		})
	}
}

// OpenSSH reads r and s with sshbuf_get_bignum2, which refuses a set high bit
// and encodings over 2049 bytes but accepts shorter runs of leading zero bytes.
// Range checks are left to the verification.
func TestMLDSA87P384SignatureEncoding(t *testing.T) {
	n := elliptic.P384().Params().N
	signer := newMLDSA87P384Signer(t)
	var sig *Signature
	var mldsaSig []byte
	var r, s *big.Int
	// Find an r that needs a zero byte to stay positive.
	for {
		var err error
		sig, err = SignatureCreate(signer, "file", strings.NewReader(goldenData))
		if err != nil {
			t.Fatal(err)
		}
		if mldsaSig, r, s = splitMLDSA87P384Signature(t, sig.Signature.Blob); r.BitLen()%8 == 0 {
			break
		}
	}
	unsigned := func(i *big.Int) []byte { return sshString(i.Bytes()) }
	mpint := func(i *big.Int) []byte { return ssh.Marshal(struct{ I *big.Int }{i}) }
	padded := func(i *big.Int) []byte { return sshString(append([]byte{0, 0}, i.Bytes()...)) }
	padTo := func(i *big.Int, size int) []byte { return sshString(i.FillBytes(make([]byte, size))) }
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

	for name, tt := range map[string]struct {
		blob []byte
		ok   bool
	}{
		"as signed":        {join(mldsaSig, mpint(r), mpint(s)), true},
		"padded r":         {join(mldsaSig, padded(r), mpint(s)), true},
		"padded s":         {join(mldsaSig, mpint(r), padded(s)), true},
		"r of 2049 bytes":  {join(mldsaSig, padTo(r, 2049), mpint(s)), true},
		"r of 2050 bytes":  {join(mldsaSig, padTo(r, 2050), mpint(s)), false},
		"s of 2050 bytes":  {join(mldsaSig, mpint(r), padTo(s, 2050)), false},
		"n - s":            {join(mldsaSig, mpint(r), mpint(new(big.Int).Sub(n, s))), true},
		"r with high bit":  {join(mldsaSig, unsigned(r), mpint(s)), false},
		"r + n":            {join(mldsaSig, mpint(new(big.Int).Add(r, n)), mpint(s)), false},
		"zero r":           {join(mldsaSig, sshString(nil), mpint(s)), false},
		"missing s":        {join(mldsaSig, mpint(r)), false},
		"trailing data":    {join(mldsaSig, mpint(r), mpint(s), []byte{0}), false},
		"short ml-dsa":     {join(mldsaSig[1:], mpint(r), mpint(s)), false},
		"only ml-dsa":      {bytes.Clone(mldsaSig), false},
		"empty":            {nil, false},
		"other ml-dsa key": {join(goldenMLDSA87P384(t).Signature.Blob[:len(mldsaSig)], mpint(r), mpint(s)), false},
	} {
		t.Run(name, func(t *testing.T) {
			err := sig.PublicKey.Verify(signedDataFor(t, sig), &ssh.Signature{
				Format: KeyAlgoMLDSA87P384, Blob: tt.blob,
			})
			if (err == nil) != tt.ok {
				t.Errorf("Verify() error = %v, want success %v", err, tt.ok)
			}
		})
	}
	other := &ssh.Signature{Format: KeyAlgoMLDSA44Ed25519, Blob: sig.Signature.Blob}
	if err := sig.PublicKey.Verify(signedDataFor(t, sig), other); err == nil {
		t.Error("Verify() with another signature format error = nil, want a failure")
	}
}

func signedDataFor(t *testing.T, sig *Signature) []byte {
	t.Helper()
	digest, err := hashMessage(strings.NewReader(goldenData), sig.HashAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	return signedData(sig.Namespace, sig.HashAlgorithm, digest)
}

func TestMLDSA87P384Certificate(t *testing.T) {
	line := strings.TrimSpace(readTestdata(t, "mldsa87-p384-cert.pub"))
	pk, err := ParsePublicKeyLine(line)
	if err != nil {
		t.Fatalf("ParsePublicKeyLine() error = %v", err)
	}
	if got, want := pk.Type(), KeyAlgoMLDSA87P384+"-cert"; got != want {
		t.Errorf("Type() = %q, want %q", got, want)
	}
	if got := PublicKeyString(pk); !strings.HasPrefix(line, got+" ") {
		t.Errorf("PublicKeyString() = %.60q..., want the parsed key line", got)
	}
	if err := CertificateValidAt(pk, time.Now()); err != nil {
		t.Errorf("CertificateValidAt() error = %v", err)
	}
	cert, err := CertificateDetails(pk)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Key.Type() != KeyAlgoMLDSA87P384 || cert.SignatureKey.Type() != KeyAlgoMLDSA87P384 {
		t.Errorf("subject, CA = %q, %q, want %q", cert.Key.Type(), cert.SignatureKey.Type(),
			KeyAlgoMLDSA87P384)
	}
	key, err := ParsePublicKeyLine(goldenMLDSA87P384Key(t))
	if err != nil {
		t.Fatal(err)
	}
	if !PublicKeyEqual(cert.Key, key) {
		t.Error("certificate subject differs from the key file")
	}

	blob := pk.Marshal()
	blob[len(blob)-1] ^= 1
	const want = "certificate signature is invalid"
	if _, err := ParsePublicKeyBlob(blob); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("ParsePublicKeyBlob() of a tampered certificate error = %v, want %q", err, want)
	}
}

func TestMLDSA87P384RejectsTruncatedCertificate(t *testing.T) {
	blob := ssh.Marshal(struct {
		Name  string
		Nonce []byte
	}{KeyAlgoMLDSA87P384 + "-cert", []byte("nonce")})
	_, err := ParsePublicKey(base64.StdEncoding.EncodeToString(blob))
	const want = "invalid ML-DSA certificate"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("ParsePublicKey() error = %v, want %q", err, want)
	}
}
