// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"pxy.se/go/ssh-sign/internal/sshtest"
)

// pureMLDSASigner signs with a pure ML-DSA key, which x/crypto reads and
// OpenSSH does not.
type pureMLDSASigner struct {
	keyType string
	key     *mldsa.PrivateKey
}

func newPureMLDSASigner(t *testing.T, keyType string, params mldsa.Parameters) ssh.Signer {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	return pureMLDSASigner{keyType: keyType, key: key}
}

func (s pureMLDSASigner) PublicKey() ssh.PublicKey {
	return wrappedKey{format: s.keyType, blob: ssh.Marshal(struct {
		Name string
		Key  []byte
	}{s.keyType, s.key.PublicKey().Bytes()})}
}

func (s pureMLDSASigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	sig, err := s.key.Sign(nil, data, &mldsa.Options{})
	if err != nil {
		return nil, err
	}
	return &ssh.Signature{Format: s.keyType, Blob: sig}, nil
}

// Refuse the key types x/crypto reads beyond OpenSSH's, as signers and CAs.
func TestRefusesKeyTypesOpenSSHDoesNotRead(t *testing.T) {
	signers := map[string]ssh.Signer{
		"ssh-mldsa-44": newPureMLDSASigner(t, "ssh-mldsa-44", mldsa.MLDSA44()),
		"ssh-mldsa-65": newPureMLDSASigner(t, "ssh-mldsa-65", mldsa.MLDSA65()),
		"ssh-mldsa-87": newPureMLDSASigner(t, "ssh-mldsa-87", mldsa.MLDSA87()),
	}
	for keyType, signer := range signers {
		t.Run(keyType, func(t *testing.T) {
			const data = "data\n"
			want := "ssh: unknown key algorithm: " + keyType
			line := keyType + " " + base64.StdEncoding.EncodeToString(signer.PublicKey().Marshal())
			if _, err := ParsePublicKeyLine(line); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("ParsePublicKeyLine() error = %v, want %q", err, want)
			}

			sig, err := Sign(strings.NewReader(data), signer, HashSHA512, "file")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := SignatureRead(strings.NewReader(string(Armor(sig)))); err == nil ||
				!strings.Contains(err.Error(), want) {
				t.Errorf("SignatureRead() error = %v, want %q", err, want)
			}
			wantSig := fmt.Sprintf("unsupported signature algorithm %q", keyType)
			if err := Verify(strings.NewReader(data), sig); err == nil || err.Error() != wantSig {
				t.Errorf("Verify() error = %v, want %q", err, wantSig)
			}
			if _, err := SignatureCreate(signer, "file", strings.NewReader(data)); err == nil ||
				!strings.Contains(err.Error(), wantSig) {
				t.Errorf("SignatureCreate() error = %v, want %q", err, wantSig)
			}

			cert := &ssh.Certificate{Key: newSigner(t).PublicKey(), CertType: ssh.UserCert,
				ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
			if err := sshtest.SignCert(cert, signer); err != nil {
				t.Fatal(err)
			}
			wantCA := "invalid certificate CA key: " + want
			if _, err := ParsePublicKeyLine(PublicKeyString(cert)); err == nil || !strings.Contains(err.Error(), wantCA) {
				t.Errorf("ParsePublicKeyLine(certificate) error = %v, want %q", err, wantCA)
			}
			wantCert := fmt.Sprintf("unsupported certificate signature algorithm %q", keyType)
			if err := CertificateValidAt(cert, time.Now()); err == nil || err.Error() != wantCert {
				t.Errorf("CertificateValidAt() error = %v, want %q", err, wantCert)
			}
		})
	}
}

// x/crypto names certificates of pure ML-DSA keys under golang.org.
func TestRefusesPureMLDSACertificates(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		key, err := mldsa.GenerateKey(params)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		cert := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.UserCert,
			ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
		if err := sshtest.SignCert(cert, newSigner(t)); err != nil {
			t.Fatal(err)
		}
		t.Run(cert.Type(), func(t *testing.T) {
			want := "ssh: unknown key algorithm: " + cert.Type()
			if _, err := ParsePublicKeyLine(PublicKeyString(cert)); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("ParsePublicKeyLine() error = %v, want %q", err, want)
			}
			certSigner, err := ssh.NewCertSigner(cert, signer)
			if err != nil {
				t.Fatal(err)
			}
			wantSig := fmt.Sprintf("unsupported signature algorithm %q", signer.PublicKey().Type())
			if _, err := SignatureCreate(certSigner, "file", strings.NewReader("data\n")); err == nil ||
				!strings.Contains(err.Error(), wantSig) {
				t.Errorf("SignatureCreate() error = %v, want %q", err, wantSig)
			}
		})
	}
}

// Like v0.5.1, parse DSA keys and refuse them as signers and CAs when
// verifying. Parsing refuses certificates of DSA keys.
func TestDSAKeysParseButDoNotVerify(t *testing.T) {
	const data = "data\n"
	dsaSigner := newDSASigner(t)
	pk, err := ParsePublicKeyLine(PublicKeyString(dsaSigner.PublicKey()))
	if err != nil {
		t.Fatalf("ParsePublicKeyLine() error = %v", err)
	}
	if pk.Type() != ssh.InsecureKeyAlgoDSA || !bytes.Equal(pk.Marshal(), dsaSigner.PublicKey().Marshal()) {
		t.Errorf("ParsePublicKeyLine() = %s, want the DSA key", PublicKeyString(pk))
	}

	signer := newSigner(t)
	cert := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.UserCert,
		ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
	if err := sshtest.SignCert(cert, dsaSigner); err != nil {
		t.Fatal(err)
	}
	sig, err := Sign(strings.NewReader(data), certificateTestSigner{signer, cert}, HashSHA512, "file")
	if err != nil {
		t.Fatal(err)
	}
	read, err := SignatureRead(strings.NewReader(string(Armor(sig))))
	if err != nil {
		t.Fatalf("SignatureRead() error = %v", err)
	}
	if !bytes.Equal(read.PublicKey.Marshal(), cert.Marshal()) {
		t.Error("SignatureRead() changed the certificate")
	}
	const want = `unsupported certificate signature algorithm "ssh-dss"`
	if err := CertificateValidAt(read.PublicKey, time.Now()); err == nil || err.Error() != want {
		t.Errorf("CertificateValidAt() error = %v, want %q", err, want)
	}
}

func TestParseRefusesDSACertificates(t *testing.T) {
	blob := ssh.Marshal(struct{ Name, Nonce string }{ssh.InsecureCertAlgoDSAv01, "nonce"})
	const want = "ssh: unknown key algorithm: " + ssh.InsecureCertAlgoDSAv01
	if _, err := ParsePublicKeyBlob(blob); err == nil || err.Error() != want {
		t.Errorf("ParsePublicKeyBlob() error = %v, want %q", err, want)
	}
}

// x/crypto names signature algorithms that are not key formats.
func TestParseNamesSignatureAlgorithmsAsKeyTypes(t *testing.T) {
	rsaKey := rsaPublicKeyOfSize(t, 2048).Marshal()
	blob := append(ssh.Marshal(struct{ Name string }{ssh.KeyAlgoRSASHA512}), rsaKey[4+len(ssh.KeyAlgoRSA):]...)
	const want = `ssh: signature algorithm "rsa-sha2-512" isn't a key format`
	if _, err := ParsePublicKeyBlob(blob); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("ParsePublicKeyBlob() error = %v, want %q", err, want)
	}
}
