// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"bytes"
	"crypto/dsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// newSigner returns an ephemeral ed25519 signer.
func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("creating signer: %v", err)
	}
	return signer
}

func TestSignatureRoundTrip(t *testing.T) {
	const data = "round trip\n"
	signer := newSigner(t)

	sig, err := SignatureCreate(signer, "git", strings.NewReader(data))
	if err != nil {
		t.Fatalf("SignatureCreate() error = %v", err)
	}

	read, err := SignatureRead(strings.NewReader(string(Armor(sig))))
	if err != nil {
		t.Fatalf("SignatureRead() error = %v", err)
	}
	if read.Namespace != "git" {
		t.Errorf("Namespace = %q, want %q", read.Namespace, "git")
	}
	if err := SignatureVerify(strings.NewReader(data), read); err != nil {
		t.Errorf("SignatureVerify() error = %v, want nil", err)
	}
}

func newRSACertificateSigner(t *testing.T) ssh.Signer {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatalf("creating RSA signer: %v", err)
	}
	ca := newSigner(t)
	cert := &ssh.Certificate{
		Key:         signer.PublicKey(),
		CertType:    ssh.UserCert,
		KeyId:       "test",
		ValidBefore: ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatalf("signing certificate: %v", err)
	}
	certSigner, err := ssh.NewCertSigner(cert, signer)
	if err != nil {
		t.Fatalf("creating certificate signer: %v", err)
	}
	return certSigner
}

func TestSignatureCreateUsesSHA2ForRSACertificate(t *testing.T) {
	sig, err := SignatureCreate(
		newRSACertificateSigner(t), "file", strings.NewReader("data\n"),
	)
	if err != nil {
		t.Fatalf("SignatureCreate() error = %v", err)
	}
	if sig.Signature.Format != ssh.KeyAlgoRSASHA512 {
		t.Errorf("signature format = %q, want %q", sig.Signature.Format, ssh.KeyAlgoRSASHA512)
	}
}

func TestSignatureReadRejectsSHA1ForRSACertificate(t *testing.T) {
	sig, err := Sign(
		strings.NewReader("data\n"), newRSACertificateSigner(t), HashSHA512, "file",
	)
	if err != nil {
		t.Fatalf("creating legacy certificate signature: %v", err)
	}
	if sig.Signature.Format != ssh.KeyAlgoRSA {
		t.Fatalf("legacy signature format = %q, want %q", sig.Signature.Format, ssh.KeyAlgoRSA)
	}

	_, err = SignatureRead(strings.NewReader(string(Armor(sig))))
	if err == nil || !strings.Contains(err.Error(), "invalid RSA signature format") {
		t.Fatalf("SignatureRead() error = %v, want an invalid RSA signature format error", err)
	}
}

func TestSignatureReadRejectsDSA(t *testing.T) {
	var params dsa.Parameters
	if err := dsa.GenerateParameters(&params, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatalf("generating DSA parameters: %v", err)
	}
	privateKey := &dsa.PrivateKey{PublicKey: dsa.PublicKey{Parameters: params}}
	if err := dsa.GenerateKey(privateKey, rand.Reader); err != nil {
		t.Fatalf("generating DSA key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatalf("creating DSA signer: %v", err)
	}

	// Bypass SignatureCreate, which rejects DSA.
	sig, err := Sign(strings.NewReader("data\n"), signer, HashSHA512, "file")
	if err != nil {
		t.Fatalf("creating DSA signature: %v", err)
	}
	if _, err := SignatureRead(strings.NewReader(string(Armor(sig)))); err == nil ||
		!strings.Contains(err.Error(), `unsupported signature algorithm "ssh-dss"`) {
		t.Fatalf("SignatureRead() error = %v, want a rejected DSA signature", err)
	}
	if _, err := SignatureCreate(signer, "file", strings.NewReader("data\n")); err == nil {
		t.Fatal("SignatureCreate() error = nil, want a rejected DSA signature")
	}
}

// craftedSignature armors a hand-built SSHSIG blob.
func craftedSignature(t *testing.T, wire signatureWire) string {
	t.Helper()
	copy(wire.MagicPreamble[:], []byte("SSHSIG"))
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  PEMType,
		Bytes: ssh.Marshal(wire),
	}))
}

func TestSignatureReadBoundsHostileFields(t *testing.T) {
	// Large enough to need truncating in an error, small enough that the
	// armored signature still fits under maxSignatureArmorSize.
	huge := strings.Repeat("F", 1<<16)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}
	rsaPublicKey, err := ssh.NewPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatalf("converting RSA key: %v", err)
	}

	tests := map[string]struct {
		input   string
		wantErr string
	}{
		"signature format": {
			input: craftedSignature(t, signatureWire{
				Version:       1,
				PublicKey:     string(rsaPublicKey.Marshal()),
				Namespace:     "file",
				HashAlgorithm: "sha512",
				Signature:     string(ssh.Marshal(ssh.Signature{Format: huge, Blob: []byte("x")})),
			}),
			wantErr: "invalid signature format",
		},
		"hash algorithm": {
			input: craftedSignature(t, signatureWire{
				Version:       1,
				PublicKey:     string(rsaPublicKey.Marshal()),
				Namespace:     "file",
				HashAlgorithm: huge,
				Signature:     string(ssh.Marshal(ssh.Signature{Format: "x", Blob: []byte("x")})),
			}),
			wantErr: "unsupported hash algorithm",
		},
		// pem.Decode reads the type up to the last "-----" on the line, so a
		// hostile type can still follow the required header.
		"PEM type": {
			input: "-----BEGIN SSH SIGNATURE-----" + huge + "-----\nAAAA\n" +
				"-----END SSH SIGNATURE-----" + huge + "-----\n",
			wantErr: "invalid PEM type",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := SignatureRead(strings.NewReader(tt.input))
			if err == nil {
				t.Fatalf("SignatureRead() error = nil, want %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("SignatureRead() error = %.120q, want it to contain %q", err, tt.wantErr)
			}
			if len(err.Error()) > 1024 {
				t.Errorf("SignatureRead() error is %d bytes long, want it bounded",
					len(err.Error()))
			}
			if !strings.Contains(err.Error(), "bytes total") {
				t.Errorf("SignatureRead() error = %.120q, want the full length reported", err)
			}
		})
	}
}

func TestSignatureVerifyRejectsOtherData(t *testing.T) {
	signer := newSigner(t)

	sig, err := SignatureCreate(signer, "git", strings.NewReader("original\n"))
	if err != nil {
		t.Fatalf("SignatureCreate() error = %v", err)
	}

	err = SignatureVerify(strings.NewReader("tampered\n"), sig)
	if err == nil {
		t.Fatal("SignatureVerify() error = nil, want a failure")
	}
	// The library's "ssh: " prefix is stripped for readability.
	if strings.HasPrefix(err.Error(), "ssh: ") {
		t.Errorf("SignatureVerify() error = %q, want the ssh: prefix removed", err)
	}
}

func TestSignatureRead(t *testing.T) {
	signer := newSigner(t)
	sig, err := SignatureCreate(signer, "git", strings.NewReader("data\n"))
	if err != nil {
		t.Fatalf("SignatureCreate() error = %v", err)
	}
	armored := string(Armor(sig))
	if _, err := SignatureRead(strings.NewReader(armored + " \t\r\n")); err != nil {
		t.Fatalf("SignatureRead() with trailing whitespace: %v", err)
	}
	block, _ := pem.Decode([]byte(armored))
	var wire signatureWire
	if err := ssh.Unmarshal(block.Bytes, &wire); err != nil {
		t.Fatalf("unmarshaling signature wire data: %v", err)
	}
	wire.Reserved = "future use"
	nonEmptyReserved := string(pem.EncodeToMemory(&pem.Block{
		Type:  PEMType,
		Bytes: ssh.Marshal(&wire),
	}))

	tests := map[string]struct {
		input   string
		max     int64
		wantErr string
	}{
		"empty":       {input: "", wantErr: "no data read"},
		"not armored": {input: "hello\n", wantErr: "unarmoring data failed"},
		"non-empty reserved field": {
			input: nonEmptyReserved, wantErr: "reserved field is not empty",
		},
		// Reject a malformed header even if a valid block follows it.
		"data before signature": {
			input:   "-----BEGIN SSH SIGNATURE-----\ngarbage\n" + armored,
			wantErr: "data found before signature",
		},
		"data after signature": {
			input:   armored + "garbage",
			wantErr: "data found after signature",
		},
		// Oversized input is refused rather than buffered without bound.
		"too large": {
			input:   armored + strings.Repeat("x", 8192),
			max:     8192,
			wantErr: "exceeds 8192 bytes",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var err error
			if tt.max == 0 {
				_, err = SignatureRead(strings.NewReader(tt.input))
			} else {
				_, err = signatureRead(strings.NewReader(tt.input), tt.max)
			}
			if err == nil {
				t.Fatalf("SignatureRead() error = nil, want %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("SignatureRead() error = %q, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestNewSignatureInfo(t *testing.T) {
	signer := newSigner(t)
	sig, err := SignatureCreate(signer, "git", strings.NewReader("data\n"))
	if err != nil {
		t.Fatalf("SignatureCreate() error = %v", err)
	}

	info := NewSignatureInfo(sig)
	if info.Version != 1 {
		t.Errorf("Version = %d, want 1", info.Version)
	}
	if info.Namespace != "git" {
		t.Errorf("Namespace = %q, want %q", info.Namespace, "git")
	}
	if info.HashAlgorithm != "sha512" {
		t.Errorf("HashAlgorithm = %q, want %q", info.HashAlgorithm, "sha512")
	}
	if info.Signature.Format != "ssh-ed25519" {
		t.Errorf("Signature.Format = %q, want %q", info.Signature.Format, "ssh-ed25519")
	}
	if info.PublicKey.Fingerprint != ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Errorf("PublicKey.Fingerprint = %q, want the signer's", info.PublicKey.Fingerprint)
	}
}

// Sign rejects a nil signer, so SignatureCreate must not panic on one first.
func TestSignatureCreateRejectsANilSigner(t *testing.T) {
	_, err := SignatureCreate(nil, "file", strings.NewReader("data\n"))
	if err == nil || !strings.Contains(err.Error(), "a signer is required") {
		t.Fatalf("SignatureCreate() error = %v, want a rejected signer", err)
	}
}

func TestNewSecurityKeyInfo(t *testing.T) {
	got := newSecurityKeyInfo(&SecurityKeyFields{Flags: 0x19, Counter: 7})
	want := SecurityKeyInfo{
		Flags:          "0x19",
		UserPresence:   true,
		BackupEligible: true,
		BackedUp:       true,
		Counter:        7,
	}
	if *got != want {
		t.Errorf("newSecurityKeyInfo() = %+v, want %+v", *got, want)
	}
}

func TestSecurityKeyInfoFlagsTextAfterJSONRoundTrip(t *testing.T) {
	for _, flags := range []byte{0x02, 0x03, 0x18} {
		original := newSecurityKeyInfo(&SecurityKeyFields{Flags: flags})
		encoded, err := json.Marshal(original)
		if err != nil {
			t.Fatal(err)
		}
		var decoded SecurityKeyInfo
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatal(err)
		}
		if got, want := decoded.FlagsText(), original.FlagsText(); got != want {
			t.Errorf("flags 0x%02x: FlagsText() after JSON round trip = %q, want %q", flags, got, want)
		}
	}
}

func TestSecurityKeyInfoFlagsTextUsesFlags(t *testing.T) {
	info := SecurityKeyInfo{Flags: "0x00", UserPresence: true}
	if got := info.FlagsText(); got != "0x00 (none)" {
		t.Errorf("FlagsText() = %q, want labels from Flags", got)
	}
}

func TestSecurityKeyInfoFlagsText(t *testing.T) {
	for name, tt := range map[string]struct {
		flags byte
		want  string
	}{
		"presence": {
			flags: 0x01,
			want:  "0x01 (presence)",
		},
		"presence and verification": {
			flags: 0x05,
			want:  "0x05 (presence,user-verified)",
		},
		"no-touch-required": {
			flags: 0x00,
			want:  "0x00 (none)",
		},
		"backup eligibility without presence": {
			flags: 0x08,
			want:  "0x08 (backup-eligible)",
		},
		"backup flags": {
			flags: 0x18,
			want:  "0x18 (backup-eligible,backed-up)",
		},
		"presence and backup eligibility": {
			flags: 0x09,
			want:  "0x09 (presence,backup-eligible)",
		},
		"other bit without presence": {
			flags: 0x02,
			want:  "0x02 (other-bits)",
		},
		"other bit with presence": {
			flags: 0x03,
			want:  "0x03 (presence,other-bits)",
		},
	} {
		t.Run(name, func(t *testing.T) {
			info := newSecurityKeyInfo(&SecurityKeyFields{Flags: tt.flags})
			if got := info.FlagsText(); got != tt.want {
				t.Errorf("FlagsText() = %q, want %q", got, tt.want)
			}
		})
	}
}

// ssh-keygen could not read a signature with this certificate.
func TestSignatureCreateRejectsAMalformedRSACertificate(t *testing.T) {
	cert := newRSACertificateSigner(t).PublicKey().(*ssh.Certificate)
	cert.KeyId = "cert\x00x"
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert.Key = signer.PublicKey()
	if err := cert.SignCert(rand.Reader, newSigner(t)); err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(cert, signer)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignatureCreate(certSigner, "file", strings.NewReader("data"))
	if sig != nil || err == nil || !strings.Contains(err.Error(), "NUL byte") {
		t.Errorf("SignatureCreate() = %v, %v, want a NUL byte error", sig, err)
	}
}

// rsaPublicKeyOfSize returns an RSA public key whose modulus has bits bits.
func rsaPublicKeyOfSize(t *testing.T, bits int) ssh.PublicKey {
	t.Helper()
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	pk, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Name string
		E, N *big.Int
	}{ssh.KeyAlgoRSA, big.NewInt(65537), n.Add(n, big.NewInt(1))}))
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func TestCheckKeySize(t *testing.T) {
	if err := CheckKeySize(rsaPublicKeyOfSize(t, 1024)); err != nil {
		t.Errorf("CheckKeySize(1024 bits) = %v, want nil", err)
	}
	err := CheckKeySize(rsaPublicKeyOfSize(t, 1023))
	if err == nil || err.Error() != "RSA key size 1023 is below the minimum of 1024" {
		t.Errorf("CheckKeySize(1023 bits) = %v, want the minimum size error", err)
	}
}

// Go refuses RSA keys under 1024 bits unless GODEBUG says otherwise, which
// must not make ssh-sign accept them.
func TestSignatureRejectsSmallRSAKeys(t *testing.T) {
	t.Setenv("GODEBUG", "rsa1024min=0")
	key, err := rsa.GenerateKey(rand.Reader, 768)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	const want = "RSA key size 768 is below the minimum of 1024"
	if _, err := SignatureCreate(signer, "file", strings.NewReader("data\n")); err == nil ||
		!strings.Contains(err.Error(), want) {
		t.Errorf("SignatureCreate() error = %v, want %q", err, want)
	}
	// Bypass SignatureCreate, which rejects the key.
	sig, err := Sign(strings.NewReader("data\n"), signer, HashSHA512, "file")
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(strings.NewReader("data\n"), sig); err == nil || err.Error() != want {
		t.Errorf("Verify() error = %v, want %q", err, want)
	}
	if _, err := SignatureRead(bytes.NewReader(Armor(sig))); err == nil || err.Error() != want {
		t.Errorf("SignatureRead() error = %v, want %q", err, want)
	}

	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSigner, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: edSigner.PublicKey(), CertType: ssh.UserCert}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(cert, edSigner)
	if err != nil {
		t.Fatal(err)
	}
	sig, err = Sign(strings.NewReader("data\n"), certSigner, HashSHA512, "file")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignatureRead(bytes.NewReader(Armor(sig))); err == nil ||
		err.Error() != "certificate CA key: "+want {
		t.Errorf("SignatureRead(certificate from small CA) error = %v, want %q", err, "certificate CA key: "+want)
	}
	if err := CertificateSignatureValid(sig.PublicKey); err == nil || err.Error() != "certificate CA key: "+want {
		t.Errorf("CertificateSignatureValid() = %v, want %q", err, "certificate CA key: "+want)
	}
}

// ssh-keygen cannot parse a certificate whose RSA subject is too small, even
// if the CA's signature over it is valid.
func TestCertificateRejectsSmallRSASubject(t *testing.T) {
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caSigner, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key:             rsaPublicKeyOfSize(t, 768),
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{"alice"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatal(err)
	}
	const want = "RSA key size 768 is below the minimum of 1024"
	if _, err := ParsePublicKeyBlob(cert.Marshal()); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("ParsePublicKeyBlob() error = %v, want %q", err, want)
	}
	if err := CertificateSignatureValid(cert); err == nil || err.Error() != want {
		t.Errorf("CertificateSignatureValid() = %v, want %q", err, want)
	}
	if err := CertificateValidAt(cert, time.Now()); err == nil || err.Error() != want {
		t.Errorf("CertificateValidAt() = %v, want %q", err, want)
	}
}

// OpenSSH decodes a certificate's subject key before its CA key, so a small
// RSA subject is reported even when the CA is one it refuses.
func TestSmallRSASubjectComesBeforeTheCA(t *testing.T) {
	cas := map[string]ssh.Signer{
		"DSA":          newDSASigner(t),
		"ssh-mldsa-44": newPureMLDSASigner(t, "ssh-mldsa-44", mldsa.MLDSA44()),
	}
	for name, ca := range cas {
		t.Run(name, func(t *testing.T) {
			cert := &ssh.Certificate{Key: rsaPublicKeyOfSize(t, 768), CertType: ssh.UserCert,
				ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
			if err := cert.SignCert(rand.Reader, ca); err != nil {
				t.Fatal(err)
			}
			_, err := ParsePublicKeyBlob(cert.Marshal())
			if !errors.As(err, new(*KeySizeError)) {
				t.Errorf("ParsePublicKeyBlob() error = %v, want a *KeySizeError", err)
			}
		})
	}
}
