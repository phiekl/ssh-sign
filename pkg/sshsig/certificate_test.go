// Copyright 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"pxy.se/go/ssh-sign/internal/sshtest"
)

// testCertificate creates a certificate with Unix-second validity bounds.
func testCertificate(t *testing.T, certType uint32, validAfter, validBefore uint64) *ssh.Certificate {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("creating signer: %v", err)
	}
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating CA key: %v", err)
	}
	ca, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatalf("creating CA signer: %v", err)
	}

	cert := &ssh.Certificate{
		Key:         signer.PublicKey(),
		CertType:    certType,
		KeyId:       "test",
		ValidAfter:  validAfter,
		ValidBefore: validBefore,
	}
	if err := sshtest.SignCert(cert, ca); err != nil {
		t.Fatalf("signing certificate: %v", err)
	}
	return cert
}

func TestCertificateValidAt(t *testing.T) {
	const day = 24 * 60 * 60
	now := time.Unix(1_000_000, 0)

	tests := map[string]struct {
		cert    *ssh.Certificate
		wantErr string
	}{
		"within window": {
			cert: testCertificate(t, ssh.UserCert, 1_000_000-day, 1_000_000+day),
		},
		"no expiry": {
			cert: testCertificate(t, ssh.UserCert, 0, uint64(ssh.CertTimeInfinity)),
		},
		"expired": {
			cert:    testCertificate(t, ssh.UserCert, 0, 1_000_000-day),
			wantErr: "certificate expired",
		},
		"not yet valid": {
			cert:    testCertificate(t, ssh.UserCert, 1_000_000+day, uint64(ssh.CertTimeInfinity)),
			wantErr: "certificate is not valid until",
		},
		// The window runs up to but not including ValidBefore, as in OpenSSH.
		"expires exactly now": {
			cert:    testCertificate(t, ssh.UserCert, 0, 1_000_000),
			wantErr: "certificate expired",
		},
		"valid from exactly now": {
			cert: testCertificate(t, ssh.UserCert, 1_000_000, uint64(ssh.CertTimeInfinity)),
		},
		// A host certificate authenticates a host, never a file signer.
		"host certificate": {
			cert:    testCertificate(t, ssh.HostCert, 0, uint64(ssh.CertTimeInfinity)),
			wantErr: "not a user certificate",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			err := CertificateValidAt(tt.cert, now)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("CertificateValidAt() error = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("CertificateValidAt() error = nil, want %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("CertificateValidAt() error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestParsePublicKeyBlobRejectsUnknownCertificateType(t *testing.T) {
	const unknownType = 3
	cert := testCertificate(t, unknownType, 0, ssh.CertTimeInfinity)
	if _, err := ParsePublicKeyBlob(cert.Marshal()); err == nil ||
		!strings.Contains(err.Error(), "unsupported certificate type 3") {
		t.Errorf("ParsePublicKeyBlob() error = %v, want an unsupported type error", err)
	}
	host := testCertificate(t, ssh.HostCert, 0, ssh.CertTimeInfinity)
	if _, err := ParsePublicKeyBlob(host.Marshal()); err != nil {
		t.Errorf("ParsePublicKeyBlob() rejected a host certificate: %v", err)
	}
}

func TestCertificateValidAtRejectsUnsignedCertificate(t *testing.T) {
	cert := testCertificate(t, ssh.UserCert, 0, ssh.CertTimeInfinity)
	cert.SignatureKey = nil
	cert.Signature = nil
	if err := CertificateValidAt(cert, time.Now()); err == nil || err.Error() != "certificate signature is missing" {
		t.Errorf("CertificateValidAt() error = %v, want a missing signature error", err)
	}
}

func TestVerifyRejectsACertificateWithoutAKey(t *testing.T) {
	cert := testCertificate(t, ssh.UserCert, 0, ssh.CertTimeInfinity)
	cert.Key = nil
	for name, cert := range map[string]*ssh.Certificate{"nil": nil, "no key": cert} {
		t.Run(name, func(t *testing.T) {
			sig := &Signature{
				Version: sigVersion, PublicKey: cert, Namespace: "file",
				HashAlgorithm: HashSHA512, Signature: &ssh.Signature{Format: ssh.KeyAlgoED25519},
			}
			if err := Verify(strings.NewReader(goldenData), sig); err == nil || err.Error() != "certificate has no key" {
				t.Errorf("Verify() error = %v, want a missing key error", err)
			}
		})
	}
}

// Only a caller can supply such a certificate, as parsing refuses it.
func TestIncompleteCertificatesGiveErrors(t *testing.T) {
	keyring := agent.NewKeyring()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	calls := map[string]func(*ssh.Certificate) error{
		"CheckKeyType": func(cert *ssh.Certificate) error { return CheckKeyType(cert) },
		"SignatureCreate": func(cert *ssh.Certificate) error {
			_, err := SignatureCreate(
				certificateTestSigner{newSigner(t), cert}, "file", strings.NewReader(goldenData),
			)
			return err
		},
		"AgentSigner": func(cert *ssh.Certificate) error {
			_, err := AgentSigner(nil, nil, keyring, cert)
			return err
		},
	}
	for name, line := range map[string]string{
		"Ed25519":            PublicKeyString(testCertificate(t, ssh.UserCert, 0, ssh.CertTimeInfinity)),
		"ML-DSA-87":          readTestdata(t, "mldsa87-p384-cert.pub"),
		"P-384 security key": goldenSKECDSA384Cert,
	} {
		newCert := func() *ssh.Certificate {
			pk, err := ParsePublicKeyLine(line)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := CertificateDetails(pk)
			if err != nil {
				t.Fatal(err)
			}
			return cert
		}
		noKey, noCA := newCert(), newCert()
		noKey.Key = nil
		noCA.SignatureKey = nil
		for _, tt := range []struct {
			name    string
			cert    *ssh.Certificate
			wantErr string
		}{
			{"nil", nil, "certificate has no key"},
			{"no key", noKey, "certificate has no key"},
			{"no CA key", noCA, "certificate signature is missing"},
		} {
			for call, check := range calls {
				t.Run(name+"/"+tt.name+"/"+call, func(t *testing.T) {
					if err := check(tt.cert); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
						t.Errorf("%s() error = %v, want it to contain %q", call, err, tt.wantErr)
					}
				})
			}
		}
	}
}

// offCurveKey returns a key for curve with a point from another one. Its Marshal
// panics.
func offCurveKey(t *testing.T, curve elliptic.Curve) ssh.PublicKey {
	t.Helper()
	other := elliptic.P256()
	if curve == other {
		other = elliptic.P224()
	}
	key, err := ecdsa.GenerateKey(other, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key.PublicKey.Curve = curve
	pk, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

// malformedKeys returns keys that only a Go caller can supply, as parsing never
// returns them, with the error each one gives.
func malformedKeys(t *testing.T) map[string]struct {
	pk      ssh.PublicKey
	wantErr string
} {
	t.Helper()
	newCert := func(change func(*ssh.Certificate)) *ssh.Certificate {
		cert := testCertificate(t, ssh.UserCert, 0, ssh.CertTimeInfinity)
		change(cert)
		return cert
	}
	// x/crypto wraps the nil pointer in a key.
	nilRSAKey, err := ssh.NewPublicKey((*rsa.PublicKey)(nil))
	if err != nil {
		t.Fatal(err)
	}
	noModulus, err := ssh.NewPublicKey(&rsa.PublicKey{})
	if err != nil {
		t.Fatal(err)
	}
	noPoint, err := ssh.NewPublicKey(&ecdsa.PublicKey{Curve: elliptic.P256()})
	if err != nil {
		t.Fatal(err)
	}
	offCurve := offCurveKey(t, elliptic.P256())
	const offCurveErr = "invalid ECDSA key: P256 point not on curve"
	// A caller can change x/crypto's keys through their crypto key.
	newECDSAKey := func(change func(*ecdsa.PublicKey)) ssh.PublicKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pk, err := ssh.NewPublicKey(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		change(&key.PublicKey)
		return pk
	}
	p224 := newECDSAKey(func(key *ecdsa.PublicKey) {
		other, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		*key = other.PublicKey
	})
	const curveErr = "invalid ECDSA key: unsupported curve"
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	emptyMLDSA, err := ssh.NewPublicKey(mldsaKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	*emptyMLDSA.(ssh.CryptoPublicKey).CryptoPublicKey().(*mldsa.PublicKey) = mldsa.PublicKey{}
	hybridKey, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	emptyHybrid, err := ssh.NewPublicKey(hybridKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	*emptyHybrid.(ssh.CryptoPublicKey).CryptoPublicKey().(*ssh.CompositePublicKey) = ssh.CompositePublicKey{}
	plain := newSigner(t).PublicKey()
	custom := func(cryptoKey crypto.PublicKey) ssh.PublicKey {
		return sshtest.CustomKey{PublicKey: plain, KeyType: plain.Type(), CryptoKey: cryptoKey}
	}
	return map[string]struct {
		pk      ssh.PublicKey
		wantErr string
	}{
		"off curve ECDSA key": {offCurve, offCurveErr},
		"off curve ECDSA key as key": {
			newCert(func(c *ssh.Certificate) { c.Key = offCurve }), "certificate key: " + offCurveErr,
		},
		"off curve ECDSA key as CA key": {
			newCert(func(c *ssh.Certificate) { c.SignatureKey = offCurve }), "certificate CA key: " + offCurveErr,
		},
		"ECDSA key without a point": {noPoint, "invalid ECDSA key"},
		"ECDSA key without a curve": {
			newECDSAKey(func(key *ecdsa.PublicKey) { key.Curve = nil }), curveErr,
		},
		"P-224 key":        {p224, curveErr},
		"P-224 key as key": {newCert(func(c *ssh.Certificate) { c.Key = p224 }), "certificate key: " + curveErr},
		"P-224 key as CA key": {
			newCert(func(c *ssh.Certificate) { c.SignatureKey = p224 }), "certificate CA key: " + curveErr,
		},
		"empty ML-DSA key":           {emptyMLDSA, "invalid ML-DSA key"},
		"empty hybrid key":           {emptyHybrid, "invalid ML-DSA key"},
		"custom key, nil ECDSA key":  {custom((*ecdsa.PublicKey)(nil)), "invalid ECDSA key"},
		"custom key, nil RSA key":    {custom((*rsa.PublicKey)(nil)), "invalid RSA key"},
		"custom key, nil ML-DSA key": {custom((*mldsa.PublicKey)(nil)), "invalid ML-DSA key"},
		"custom key, nil hybrid key": {custom((*ssh.CompositePublicKey)(nil)), "invalid ML-DSA key"},
		"custom key, off curve ECDSA key": {
			custom(offCurve.(ssh.CryptoPublicKey).CryptoPublicKey()), offCurveErr,
		},
		"RSA key without a modulus": {noModulus, "invalid RSA key"},
		"RSA key without a modulus as key": {
			newCert(func(c *ssh.Certificate) { c.Key = noModulus }), "certificate key: invalid RSA key",
		},
		"RSA key without a modulus as CA key": {
			newCert(func(c *ssh.Certificate) { c.SignatureKey = noModulus }),
			"certificate CA key: invalid RSA key",
		},
		"nil key":         {nil, "a public key is required"},
		"nil certificate": {(*Certificate)(nil), "certificate has no key"},
		"nil agent key":   {(*agent.Key)(nil), "a public key is required"},
		"nil RSA key":     {nilRSAKey, "a public key is required"},
		"nil agent key as key": {
			newCert(func(c *ssh.Certificate) { c.Key = (*agent.Key)(nil) }), "certificate has no key",
		},
		"nil agent key as CA key": {
			newCert(func(c *ssh.Certificate) { c.SignatureKey = (*agent.Key)(nil) }),
			"certificate signature is missing",
		},
		"nil RSA key as CA key": {
			newCert(func(c *ssh.Certificate) { c.SignatureKey = nilRSAKey }), "certificate signature is missing",
		},
		"no key": {
			newCert(func(c *ssh.Certificate) { c.Key = nil }), "certificate has no key",
		},
		"no CA key": {
			newCert(func(c *ssh.Certificate) { c.SignatureKey = nil }), "certificate signature is missing",
		},
		"DSA key": {
			newCert(func(c *ssh.Certificate) { c.Key = newDSASigner(t).PublicKey() }),
			`unsupported certificate key type "ssh-dss"`,
		},
		"certificate as key": {
			newCert(func(c *ssh.Certificate) { c.Key = newCert(func(*ssh.Certificate) {}) }),
			"certificate key is a certificate",
		},
		"nil certificate as key": {
			newCert(func(c *ssh.Certificate) { c.Key = (*ssh.Certificate)(nil) }),
			"certificate key is a certificate",
		},
		"empty certificate as CA key": {
			newCert(func(c *ssh.Certificate) { c.SignatureKey = &ssh.Certificate{} }),
			"certificate signature key is a certificate",
		},
	}
}

func TestMalformedKeysGiveErrors(t *testing.T) {
	calls := map[string]func(ssh.PublicKey) error{
		"AsCertificate":      func(pk ssh.PublicKey) error { _, err := AsCertificate(pk); return err },
		"CertificateValidAt": func(pk ssh.PublicKey) error { return CertificateValidAt(pk, time.Now()) },
		"CheckKeyType":       CheckKeyType,
		"AgentSigner": func(pk ssh.PublicKey) error {
			_, err := AgentSigner(nil, nil, listedAgent{signers: []ssh.Signer{newSigner(t)}}, pk)
			return err
		},
		"Sign": func(pk ssh.PublicKey) error {
			_, err := Sign(strings.NewReader(goldenData), certificateTestSigner{newSigner(t), pk}, HashSHA512, "file")
			return err
		},
		"SignatureCreate": func(pk ssh.PublicKey) error {
			_, err := SignatureCreate(certificateTestSigner{newSigner(t), pk}, "file", strings.NewReader(goldenData))
			return err
		},
		"SignatureVerify": func(pk ssh.PublicKey) error {
			sig, err := SignatureCreate(newSigner(t), "file", strings.NewReader(goldenData))
			if err != nil {
				t.Fatal(err)
			}
			sig.PublicKey = pk
			return SignatureVerify(strings.NewReader(goldenData), sig)
		},
	}
	for name, tt := range malformedKeys(t) {
		for call, check := range calls {
			if (name == "nil key" || name == "nil certificate") && call == "AsCertificate" {
				// AsCertificate returns nil for these.
				continue
			}
			if call == "SignatureVerify" && !strings.Contains(tt.wantErr, "invalid ") {
				// CertificateValidAt checks the other parts of a certificate.
				continue
			}
			t.Run(name+"/"+call, func(t *testing.T) {
				if err := check(tt.pk); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("%s() error = %v, want it to contain %q", call, err, tt.wantErr)
				}
			})
		}
	}
}

// Two keys without an encoding must not count as the same key.
func TestMalformedKeysHaveNoEncoding(t *testing.T) {
	plain := newSigner(t)
	for name, tt := range malformedKeys(t) {
		t.Run(name, func(t *testing.T) {
			if got := PublicKeyString(tt.pk); got != "" {
				t.Errorf("PublicKeyString() = %q, want an empty string", got)
			}
			if got := NewPublicKeyInfo(tt.pk); got != (PublicKeyInfo{}) {
				t.Errorf("NewPublicKeyInfo() = %+v, want an empty value", got)
			}
			if got := OpenSSHFingerprint(tt.pk); got != "" {
				t.Errorf("OpenSSHFingerprint() = %q, want an empty string", got)
			}
			for _, other := range []ssh.PublicKey{tt.pk, plain.PublicKey()} {
				if PublicKeyEqual(tt.pk, other) || PublicKeyEqual(other, tt.pk) {
					t.Error("PublicKeyEqual() = true, want false")
				}
				if PublicKeyMatcher(tt.pk)(other) || PublicKeyMatcher(other)(tt.pk) {
					t.Error("PublicKeyMatcher() matched, want no match")
				}
			}
			// An agent that lists such a key can still offer others.
			a := listedAgent{signers: []ssh.Signer{certificateTestSigner{newSigner(t), tt.pk}, plain}}
			if _, err := AgentSigner(nil, nil, a, plain.PublicKey()); err != nil {
				t.Errorf("AgentSigner() error = %v", err)
			}
			if _, err := AgentSignerByFingerprint(nil, nil, a, ssh.FingerprintSHA256(plain.PublicKey())); err != nil {
				t.Errorf("AgentSignerByFingerprint() error = %v", err)
			}
		})
	}
}

// An agent's key names its type twice, and a caller's own key type can name
// another type than the key it wraps. A Go caller can make the two differ.
func TestKeysMustNameTheirType(t *testing.T) {
	signer, ca := newSigner(t), newSigner(t)
	pk := signer.PublicKey()
	issue := func(subject, authority ssh.PublicKey) *ssh.Certificate {
		cert := &ssh.Certificate{
			Key: subject, CertType: ssh.UserCert,
			ValidPrincipals: []string{"alice@example.com"}, ValidBefore: ssh.CertTimeInfinity,
		}
		if err := cert.SignCert(rand.Reader, certificateTestSigner{ca, authority}); err != nil {
			t.Fatal(err)
		}
		return cert
	}
	labelled := func(keyType string, pk ssh.PublicKey) *agent.Key {
		return &agent.Key{Format: keyType, Blob: pk.Marshal()}
	}
	custom := func(keyType string, pk ssh.PublicKey) ssh.PublicKey {
		return sshtest.CustomKey{
			PublicKey: pk, KeyType: keyType, CryptoKey: signer.PublicKey().(ssh.CryptoPublicKey).CryptoPublicKey(),
		}
	}
	cert := issue(pk, ca.PublicKey())
	mldsa87, err := ParsePublicKeyLine(readTestdata(t, "mldsa87-p384-cert.pub"))
	if err != nil {
		t.Fatal(err)
	}
	const mismatch = "key type %q does not match its encoding %q"
	for name, tt := range map[string]struct {
		pk                ssh.PublicKey
		prefix            string
		keyType, encoding string
	}{
		"certificate as another certificate": {
			labelled(ssh.CertAlgoRSAv01, cert), "", ssh.CertAlgoRSAv01, ssh.CertAlgoED25519v01,
		},
		"ML-DSA-87 certificate as another certificate": {
			labelled(ssh.CertAlgoRSAv01, mldsa87), "", ssh.CertAlgoRSAv01, certAlgoMLDSA87P384,
		},
		"certificate as a plain key": {
			labelled(ssh.KeyAlgoED25519, cert), "", ssh.KeyAlgoED25519, ssh.CertAlgoED25519v01,
		},
		"plain key as a certificate": {
			labelled(ssh.CertAlgoED25519v01, pk), "", ssh.CertAlgoED25519v01, ssh.KeyAlgoED25519,
		},
		"plain key as another key": {
			labelled(ssh.KeyAlgoECDSA256, pk), "", ssh.KeyAlgoECDSA256, ssh.KeyAlgoED25519,
		},
		"certificate subject": {
			issue(labelled(ssh.KeyAlgoECDSA256, pk), ca.PublicKey()),
			"certificate key: ", ssh.KeyAlgoECDSA256, ssh.KeyAlgoED25519,
		},
		"CA key": {
			issue(pk, labelled(ssh.KeyAlgoECDSA256, ca.PublicKey())),
			"certificate CA key: ", ssh.KeyAlgoECDSA256, ssh.KeyAlgoED25519,
		},
		"custom key as another key": {
			custom(ssh.KeyAlgoECDSA256, pk), "", ssh.KeyAlgoECDSA256, ssh.KeyAlgoED25519,
		},
		"custom key as a certificate": {
			custom(ssh.CertAlgoED25519v01, pk), "", ssh.CertAlgoED25519v01, ssh.KeyAlgoED25519,
		},
		"custom certificate as another certificate": {
			custom(ssh.CertAlgoRSAv01, cert), "", ssh.CertAlgoRSAv01, ssh.CertAlgoED25519v01,
		},
		"custom certificate as a plain key": {
			custom(ssh.KeyAlgoED25519, cert), "", ssh.KeyAlgoED25519, ssh.CertAlgoED25519v01,
		},
		"custom certificate subject": {
			issue(custom(ssh.KeyAlgoECDSA256, pk), ca.PublicKey()),
			"certificate key: ", ssh.KeyAlgoECDSA256, ssh.KeyAlgoED25519,
		},
		"custom CA key": {
			issue(pk, custom(ssh.KeyAlgoECDSA256, ca.PublicKey())),
			"certificate CA key: ", ssh.KeyAlgoECDSA256, ssh.KeyAlgoED25519,
		},
	} {
		want := tt.prefix + fmt.Sprintf(mismatch, tt.keyType, tt.encoding)
		for call, check := range map[string]func() error{
			"AsCertificate":             func() error { _, err := AsCertificate(tt.pk); return err },
			"CertificateSignatureValid": func() error { return CertificateSignatureValid(tt.pk) },
			"SignatureCreate": func() error {
				_, err := SignatureCreate(certificateTestSigner{signer, tt.pk}, "file", strings.NewReader(goldenData))
				return err
			},
			"SignatureVerify": func() error {
				sig, err := SignatureCreate(signer, "file", strings.NewReader(goldenData))
				if err != nil {
					t.Fatal(err)
				}
				sig.PublicKey = tt.pk
				return SignatureVerify(strings.NewReader(goldenData), sig)
			},
		} {
			t.Run(name+"/"+call, func(t *testing.T) {
				if err := check(); err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("%s() error = %v, want it to contain %q", call, err, want)
				}
			})
		}
		t.Run(name+"/encoding", func(t *testing.T) {
			if PublicKeyEqual(tt.pk, tt.pk) || PublicKeyMatcher(tt.pk)(pk) {
				t.Error("the key equals another, want no match")
			}
			if got := PublicKeyString(tt.pk); got != "" {
				t.Errorf("PublicKeyString() = %q, want an empty string", got)
			}
			if got := NewPublicKeyInfo(tt.pk); got != (PublicKeyInfo{}) {
				t.Errorf("NewPublicKeyInfo() = %+v, want an empty value", got)
			}
			if got := OpenSSHFingerprint(tt.pk); got != "" {
				t.Errorf("OpenSSHFingerprint() = %q, want an empty string", got)
			}
			// The certificates here certify pk, which an agent can list too.
			a := listedAgent{signers: []ssh.Signer{certificateTestSigner{signer, tt.pk}, signer}}
			if _, err := AgentSignerByFingerprint(nil, nil, a, ssh.FingerprintSHA256(pk)); err != nil {
				t.Errorf("AgentSignerByFingerprint() error = %v", err)
			}
		})
	}
}

func TestVerifyRefusesAnOffCurveKey(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		offCurve := offCurveKey(t, curve)
		cert := testCertificate(t, ssh.UserCert, 0, ssh.CertTimeInfinity)
		cert.Key = offCurve
		for name, pk := range map[string]ssh.PublicKey{"key": offCurve, "certificate": cert} {
			t.Run(curve.Params().Name+"/"+name, func(t *testing.T) {
				sig, err := SignatureCreate(signer, "file", strings.NewReader(goldenData))
				if err != nil {
					t.Fatal(err)
				}
				sig.PublicKey = pk
				const want = "invalid ECDSA key: "
				err = SignatureVerify(strings.NewReader(goldenData), sig)
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("SignatureVerify() error = %v, want it to contain %q", err, want)
				}
			})
		}
	}
}

func TestKeysWithoutASubjectHaveNoName(t *testing.T) {
	keys := malformedKeys(t)
	for _, name := range []string{
		"off curve ECDSA key", "off curve ECDSA key as key",
		"ECDSA key without a point", "RSA key without a modulus", "RSA key without a modulus as key",
		"ECDSA key without a curve", "P-224 key", "P-224 key as key", "empty ML-DSA key", "empty hybrid key",
		"custom key, nil ECDSA key", "custom key, nil RSA key",
		"nil key", "nil certificate", "nil agent key", "nil RSA key", "nil agent key as key",
		"no key", "certificate as key", "nil certificate as key",
	} {
		t.Run(name, func(t *testing.T) {
			pk := keys[name].pk
			if got := OpenSSHKeyName(pk); got != "UNKNOWN" {
				t.Errorf("OpenSSHKeyName() = %q, want UNKNOWN", got)
			}
			if _, err := PlainPublicKeyBlob(pk); err == nil {
				t.Error("PlainPublicKeyBlob() error = nil, want an error")
			}
			sig := &Signature{PublicKey: pk, Signature: &ssh.Signature{}}
			if _, err := sig.SecurityKeyFields(); err == nil {
				t.Error("SecurityKeyFields() error = nil, want an error")
			}
		})
	}
}

func TestCheckKeySizeRefusesAnInvalidCAKey(t *testing.T) {
	keys := malformedKeys(t)
	for name, want := range map[string]string{
		"off curve ECDSA key as CA key":       "certificate CA key: invalid ECDSA key: P256 point not on curve",
		"RSA key without a modulus as CA key": "certificate CA key: invalid RSA key",
	} {
		if err := CheckKeySize(keys[name].pk); err == nil || err.Error() != want {
			t.Errorf("CheckKeySize(%s) error = %v, want %q", name, err, want)
		}
	}
}

func TestCertificateRejectsDSACASignatures(t *testing.T) {
	cert := testCertificate(t, ssh.UserCert, 0, ssh.CertTimeInfinity)
	if err := sshtest.SignCert(cert, newDSASigner(t)); err != nil {
		t.Fatalf("signing certificate: %v", err)
	}
	const want = `unsupported certificate signature algorithm "ssh-dss"`
	if err := CertificateValidAt(cert, time.Now()); err == nil || err.Error() != want {
		t.Errorf("CertificateValidAt() error = %v, want %q", err, want)
	}
	if _, err := ParsePublicKeyLine(PublicKeyString(cert)); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("ParsePublicKeyLine() error = %v, want it to contain %q", err, want)
	}
}

// ssh-keygen parses a certificate whose CA signed with the legacy ssh-rsa SHA-1
// algorithm, for example in a revocation list. Only cert-authority entries
// refuse it.
func TestCertificateParsesSHA1RSACASignatures(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerWithAlgorithms(ca.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}
	cert := testCertificate(t, ssh.UserCert, 0, ssh.CertTimeInfinity)
	if err := sshtest.SignCert(cert, signer); err != nil {
		t.Fatalf("signing certificate: %v", err)
	}
	if cert.Signature.Format != ssh.KeyAlgoRSA {
		t.Fatalf("signature format = %q, want %q", cert.Signature.Format, ssh.KeyAlgoRSA)
	}
	if err := CertificateValidAt(cert, time.Now()); err != nil {
		t.Errorf("CertificateValidAt() error = %v", err)
	}
	if _, err := ParsePublicKeyLine(PublicKeyString(cert)); err != nil {
		t.Errorf("ParsePublicKeyLine() error = %v", err)
	}
}

// wrappedKey mimics agent.Key by wrapping a public key blob.
type wrappedKey struct {
	format string
	blob   []byte
}

func (k wrappedKey) Type() string                      { return k.format }
func (k wrappedKey) Marshal() []byte                   { return k.blob }
func (wrappedKey) Verify([]byte, *ssh.Signature) error { return nil }

// Certificate validity must also be checked through agent wrappers.
func TestCertificateValidAtSeesThroughAnAgentKey(t *testing.T) {
	const day = 24 * 60 * 60
	now := time.Unix(1_000_000, 0)
	cert := testCertificate(t, ssh.UserCert, 0, 1_000_000-day)

	wrapped := wrappedKey{format: cert.Type(), blob: cert.Marshal()}
	if _, isCert := ssh.PublicKey(wrapped).(*ssh.Certificate); isCert {
		t.Fatal("wrappedKey is a *ssh.Certificate, so it does not cover the agent case")
	}

	err := CertificateValidAt(wrapped, now)
	if err == nil {
		t.Fatal("CertificateValidAt() accepted an expired certificate behind an agent key")
	}
	if !strings.Contains(err.Error(), "certificate expired") {
		t.Errorf("CertificateValidAt() error = %v, want it to report expiry", err)
	}
}

// Malformed certificate blobs must not pass as plain keys.
func TestCertificateValidAtRejectsAMalformedCertificate(t *testing.T) {
	wrapped := wrappedKey{format: "ssh-ed25519" + certificateSuffix, blob: []byte("junk")}
	if err := CertificateValidAt(wrapped, time.Now()); err == nil {
		t.Error("CertificateValidAt() accepted a malformed certificate blob")
	}
}

// Reject a nil interface; a nil *ssh.Certificate is ignored.
func TestCertificateValidAtHandlesNilKeys(t *testing.T) {
	if err := CertificateValidAt(nil, time.Now()); err == nil {
		t.Error("CertificateValidAt(nil) error = nil, want a required-key error")
	}
	if err := CertificateValidAt((*ssh.Certificate)(nil), time.Now()); err != nil {
		t.Errorf("CertificateValidAt() error = %v, want nil for a typed nil", err)
	}
}

// Plain keys have no certificate validity window.
func TestCertificateValidAtIgnoresPlainKeys(t *testing.T) {
	pk, err := ParsePublicKeyLine(testKey)
	if err != nil {
		t.Fatalf("ParsePublicKeyLine() error = %v", err)
	}
	if err := CertificateValidAt(pk, time.Now()); err != nil {
		t.Errorf("CertificateValidAt() error = %v, want nil for a plain key", err)
	}
}

// ssh-keygen checks the CA signature when it parses a certificate.
func TestCertificateValidAtRejectsAForgedCertificate(t *testing.T) {
	now := time.Unix(1_000_000, 0)

	tampered := testCertificate(t, ssh.UserCert, 0, uint64(ssh.CertTimeInfinity))
	tampered.ValidPrincipals = []string{"mallory"}

	wrongCA := testCertificate(t, ssh.UserCert, 0, uint64(ssh.CertTimeInfinity))
	wrongCA.SignatureKey = testCertificate(t, ssh.UserCert, 0, 0).SignatureKey

	caIsCert := testCertificate(t, ssh.UserCert, 0, uint64(ssh.CertTimeInfinity))
	caIsCert.SignatureKey = testCertificate(t, ssh.UserCert, 0, 0)

	for name, cert := range map[string]*ssh.Certificate{
		"tampered principals": tampered,
		"wrong CA key":        wrongCA,
		"certificate CA key":  caIsCert,
	} {
		t.Run(name, func(t *testing.T) {
			err := CertificateValidAt(cert, now)
			if err == nil || !strings.Contains(err.Error(), "certificate signature") {
				t.Errorf("CertificateValidAt() error = %v, want a certificate signature error", err)
			}
			wrapped := wrappedKey{format: cert.Type(), blob: cert.Marshal()}
			if CertificateValidAt(wrapped, now) == nil {
				t.Error("CertificateValidAt() accepted a forged certificate behind an agent key")
			}
			if err := CertificateSignatureValid(wrapped); err == nil {
				t.Error("CertificateSignatureValid() accepted an invalid CA signature")
			}
		})
	}
}

// reencodedCertificate returns a certificate blob whose permit-pty extension
// payload is an encoded empty string rather than empty. Go normalises it back
// on Marshal. With resign, the CA signs the changed bytes.
func reencodedCertificate(t *testing.T, resign bool) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	key, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("creating signer: %v", err)
	}
	return reencodeCertificate(t, key.PublicKey(), resign)
}

// reencodeCertificate is reencodedCertificate for the given subject key.
func reencodeCertificate(t *testing.T, subject ssh.PublicKey, resign bool) []byte {
	t.Helper()
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating CA key: %v", err)
	}
	ca, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatalf("creating CA signer: %v", err)
	}
	cert := &ssh.Certificate{
		Key:             subject,
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{"alice@example.com"},
		ValidBefore:     ssh.CertTimeInfinity,
		Permissions:     ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}},
	}
	if err := sshtest.SignCert(cert, ca); err != nil {
		t.Fatalf("signing certificate: %v", err)
	}

	return reencodeOption(t, cert, ca, "permit-pty", resign)
}

func reencodeOption(t *testing.T, cert *ssh.Certificate, ca ssh.Signer, name string, resign bool) []byte {
	t.Helper()
	field := func(payload string) []byte {
		return ssh.Marshal(struct{ B []byte }{ssh.Marshal(struct{ N, P string }{name, payload})})
	}
	blob := cert.Marshal()
	sigField := ssh.Marshal(struct{ B []byte }{ssh.Marshal(cert.Signature)})
	signed := bytes.Replace(blob[:len(blob)-len(sigField)], field(""), field("\x00\x00\x00\x00"), 1)
	if bytes.Equal(signed, blob[:len(blob)-len(sigField)]) {
		t.Fatal("option field not found")
	}
	if resign {
		sig, err := ca.Sign(rand.Reader, signed)
		if err != nil {
			t.Fatalf("re-signing: %v", err)
		}
		sigField = ssh.Marshal(struct{ B []byte }{ssh.Marshal(sig)})
	}
	return append(signed, sigField...)
}

func TestCertificateVerifyRequiredRejectsAnEncodedEmptyValue(t *testing.T) {
	cert := testCertificate(t, ssh.UserCert, 0, ssh.CertTimeInfinity)
	cert.CriticalOptions = map[string]string{"verify-required": ""}
	ca := newSigner(t)
	if err := sshtest.SignCert(cert, ca); err != nil {
		t.Fatal(err)
	}
	pk, err := ParsePublicKeyBlob(reencodeOption(t, cert, ca, "verify-required", true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CertificateVerifyRequired(pk); err == nil {
		t.Error("CertificateVerifyRequired() accepted a nonempty payload")
	}
}

// The CA signs the received bytes, which Go's Marshal may not reproduce.
func TestCertificateSignatureCoversTheReceivedEncoding(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	for name, tt := range map[string]struct {
		resign bool
		valid  bool
	}{
		"changed without re-signing": {resign: false, valid: false},
		"changed and re-signed":      {resign: true, valid: true},
	} {
		t.Run(name, func(t *testing.T) {
			blob := reencodedCertificate(t, tt.resign)

			pk, err := ParsePublicKey(base64.StdEncoding.EncodeToString(blob))
			if (err == nil) != tt.valid {
				t.Errorf("ParsePublicKey() error = %v, want valid %v", err, tt.valid)
			}

			pk, err = parseKeyBlob(blob)
			if err != nil {
				t.Fatalf("parseKeyBlob() error = %v", err)
			}
			if !bytes.Equal(pk.Marshal(), blob) {
				t.Error("Marshal() does not return the received encoding")
			}
			if err := CertificateValidAt(pk, now); (err == nil) != tt.valid {
				t.Errorf("CertificateValidAt() error = %v, want valid %v", err, tt.valid)
			}
		})
	}
}

// Like OpenSSH, certificates are equal only if their encodings are.
func TestPublicKeyEqualComparesTheReceivedEncoding(t *testing.T) {
	blob := reencodedCertificate(t, true)
	pk, err := parseKeyBlob(blob)
	if err != nil {
		t.Fatalf("parseKeyBlob() error = %v", err)
	}
	normalised, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatalf("ssh.ParsePublicKey() error = %v", err)
	}
	if PublicKeyEqual(pk, normalised) {
		t.Error("PublicKeyEqual() = true for differently encoded certificates")
	}
}

// Changing a certificate obtained from CertificateDetails must not change what
// the received key authorizes; only its CA-signed encoding counts.
func TestCertificateDetailsReturnsACopy(t *testing.T) {
	blob := reencodedCertificate(t, true)
	pk, err := ParsePublicKey(base64.StdEncoding.EncodeToString(blob))
	if err != nil {
		t.Fatalf("ParsePublicKey() error = %v", err)
	}
	cert, err := CertificateDetails(pk)
	if err != nil {
		t.Fatalf("CertificateDetails() error = %v", err)
	}
	nonce, reserved, sig := bytes.Clone(cert.Nonce), bytes.Clone(cert.Reserved), bytes.Clone(cert.Signature.Blob)
	cert.ValidPrincipals[0] = "mallory@example.com"
	cert.ValidPrincipals = append(cert.ValidPrincipals, "mallory@example.com")
	cert.Nonce[0] ^= 1
	cert.Reserved = append(cert.Reserved, 1)
	cert.CriticalOptions["force-command"] = "true"
	cert.Extensions["permit-user-rc"] = ""
	cert.Signature.Blob[0] ^= 1

	again, err := CertificateDetails(pk)
	if err != nil {
		t.Fatalf("CertificateDetails() error = %v", err)
	}
	if len(again.ValidPrincipals) != 1 || again.ValidPrincipals[0] != "alice@example.com" {
		t.Errorf("ValidPrincipals = %q after changing a copy, want [alice@example.com]", again.ValidPrincipals)
	}
	if !bytes.Equal(again.Nonce, nonce) || !bytes.Equal(again.Reserved, reserved) ||
		len(again.CriticalOptions) != 0 || len(again.Extensions) != 1 ||
		!bytes.Equal(again.Signature.Blob, sig) {
		t.Errorf("CertificateDetails() = %+v after changing a copy", again)
	}
	if err := CertificateSignatureValid(pk); err != nil {
		t.Errorf("CertificateSignatureValid() error = %v after changing a copy", err)
	}
}

// The keys of a copy may expose their bytes, so the copy needs its own keys.
func TestCertificateDetailsCopiesTheKeys(t *testing.T) {
	pk, err := ParsePublicKey(base64.StdEncoding.EncodeToString(reencodedCertificate(t, true)))
	if err != nil {
		t.Fatalf("ParsePublicKey() error = %v", err)
	}
	want, err := CertificateDetails(pk)
	if err != nil {
		t.Fatalf("CertificateDetails() error = %v", err)
	}
	subject, ca := want.Key.Marshal(), want.SignatureKey.Marshal()
	for _, key := range []ssh.PublicKey{want.Key, want.SignatureKey} {
		key.(ssh.CryptoPublicKey).CryptoPublicKey().(ed25519.PublicKey)[0] ^= 1
	}
	again, err := CertificateDetails(pk)
	if err != nil {
		t.Fatalf("CertificateDetails() error = %v", err)
	}
	if !bytes.Equal(again.Key.Marshal(), subject) || !bytes.Equal(again.SignatureKey.Marshal(), ca) {
		t.Error("changing the keys of a copy changed the certificate")
	}
	if err := CertificateSignatureValid(pk); err != nil {
		t.Errorf("CertificateSignatureValid() error = %v after changing a copy", err)
	}
}

// OpenSSH's certificate parser limits apply with either kind of CA.
func TestParsePublicKeyRejectsCertificatesOpenSSHCannotParse(t *testing.T) {
	principals := func(n int) []string {
		names := make([]string, n)
		for i := range names {
			names[i] = fmt.Sprintf("user%d@example.com", i)
		}
		return names
	}
	tests := []struct {
		name       string
		keyID      string
		principals []string
		wantErr    string
	}{
		{name: "256 principals", principals: principals(256)},
		{name: "65536 bytes", principals: []string{strings.Repeat("å", 32768)}},
		{name: "65537 bytes", principals: []string{"alice", strings.Repeat("å", 32768) + "b"},
			wantErr: "certificate principal exceeds 65536 bytes"},
		{name: "257 principals", principals: principals(257),
			wantErr: "certificate has more than 256 principals"},
		{name: "NUL in the key ID", keyID: "revoked\x00x",
			wantErr: "certificate key ID contains a NUL byte"},
		{name: "NUL in a principal", principals: []string{"alice@example.com", "bob\x00x"},
			wantErr: "certificate principal contains a NUL byte"},
		{name: "trailing NULs", keyID: "cert\x00", principals: []string{"alice@example.com\x00"}},
	}
	for _, ca := range []ssh.Signer{newSigner(t), newMLDSA44Ed25519Signer(t)} {
		for _, tt := range tests {
			t.Run(ca.PublicKey().Type()+" "+tt.name, func(t *testing.T) {
				cert := testCertificate(t, ssh.UserCert, 0, ssh.CertTimeInfinity)
				cert.KeyId = tt.keyID
				cert.ValidPrincipals = tt.principals
				if err := sshtest.SignCert(cert, ca); err != nil {
					t.Fatalf("signing certificate: %v", err)
				}
				pk, err := ParsePublicKey(base64.StdEncoding.EncodeToString(cert.Marshal()))
				if tt.wantErr == "" {
					if err != nil {
						t.Fatalf("ParsePublicKey() error = %v", err)
					}
					parsed, err := CertificateDetails(pk)
					if err != nil {
						t.Fatalf("CertificateDetails() error = %v", err)
					}
					// The fields keep the signed bytes, which re-encoding must reproduce.
					if parsed.KeyId != tt.keyID || !slices.Equal(parsed.ValidPrincipals, tt.principals) {
						t.Errorf("key ID %q, principals %q, want %q, %q",
							parsed.KeyId, parsed.ValidPrincipals, tt.keyID, tt.principals)
					}
					if err := CertificateValidAt(pk, time.Now()); err != nil {
						t.Errorf("CertificateValidAt() error = %v", err)
					}
					keyID, principals := CertificateKeyID(parsed), CertificatePrincipals(parsed)
					if keyID != strings.TrimSuffix(tt.keyID, "\x00") || len(principals) != len(tt.principals) ||
						principals[0] != strings.TrimSuffix(tt.principals[0], "\x00") {
						t.Errorf("CertificateKeyID() = %q, CertificatePrincipals() = %q, "+
							"want them without a trailing NUL", keyID, principals)
					}
				} else if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("ParsePublicKey() error = %v, want it to contain %q", err, tt.wantErr)
				}
			})
		}
	}
}

// The immutable certificate supports ML-DSA encoding through all public APIs.
func TestAsCertificateResultWorksWithMLDSASubjects(t *testing.T) {
	for keyType, file := range map[string]string{
		KeyAlgoMLDSA44Ed25519: "mldsa44-ed25519-cert.pub",
		KeyAlgoMLDSA87P384:    "mldsa87-p384-cert.pub",
	} {
		t.Run(keyType, func(t *testing.T) {
			line, err := os.ReadFile("testdata/" + file)
			if err != nil {
				t.Fatal(err)
			}
			pk, err := ParsePublicKeyLine(string(line))
			if err != nil {
				t.Fatalf("ParsePublicKeyLine() error = %v", err)
			}
			cert, err := AsCertificate(pk)
			if err != nil {
				t.Fatalf("AsCertificate() error = %v", err)
			}
			if err := CertificateValidAt(cert, time.Now()); err != nil {
				t.Errorf("CertificateValidAt() error = %v", err)
			}
			if !PublicKeyEqual(cert, pk) {
				t.Error("PublicKeyEqual() = false, want true")
			}
			if got, want := PublicKeyString(cert), PublicKeyString(pk); got != want {
				t.Errorf("PublicKeyString() = %q, want %q", got, want)
			}
			if got, want := NewPublicKeyInfo(cert), NewPublicKeyInfo(pk); got != want {
				t.Errorf("NewPublicKeyInfo() = %+v, want %+v", got, want)
			}
			sig := &Signature{Version: 1, PublicKey: pk, Namespace: "file", HashAlgorithm: HashSHA512,
				Signature: &ssh.Signature{Format: keyType}}
			want := Armor(sig)
			sig.PublicKey = cert
			if got := Armor(sig); !bytes.Equal(got, want) {
				t.Errorf("Armor() = %q, want %q", got, want)
			}
			_, other, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			keyring := agent.NewKeyring()
			if err := keyring.Add(agent.AddedKey{PrivateKey: other}); err != nil {
				t.Fatal(err)
			}
			const wantErr = "no key matched"
			if _, err := AgentSigner(nil, nil, keyring, cert); err == nil ||
				!strings.Contains(err.Error(), wantErr) {
				t.Errorf("AgentSigner() error = %v, want it to contain %q", err, wantErr)
			}
		})
	}
}

type countingKey struct {
	ssh.PublicKey
	verifications int
}

func (k *countingKey) Verify(data []byte, sig *ssh.Signature) error {
	k.verifications++
	return k.PublicKey.Verify(data, sig)
}

func TestCertificateValidAtVerifiesTheCASignatureOnce(t *testing.T) {
	cert := testCertificate(t, ssh.UserCert, 0, ssh.CertTimeInfinity)
	blob := cert.Marshal()
	ca := &countingKey{PublicKey: cert.SignatureKey}
	cert.SignatureKey = ca
	pk := &Certificate{cert: cert, blob: blob}
	for range 3 {
		if err := CertificateValidAt(pk, time.Now()); err != nil {
			t.Fatalf("CertificateValidAt() error = %v", err)
		}
	}
	if ca.verifications != 1 {
		t.Errorf("CA signature verified %d times, want once", ca.verifications)
	}
}

func TestCertificateValidAtChecksConcreteCertificateStrings(t *testing.T) {
	for name, change := range map[string]func(*ssh.Certificate){
		"key ID":     func(c *ssh.Certificate) { c.KeyId = "cert\x00x" },
		"principal":  func(c *ssh.Certificate) { c.ValidPrincipals = []string{"alice@example.com\x00x"} },
		"principals": func(c *ssh.Certificate) { c.ValidPrincipals = make([]string, 257) },
	} {
		t.Run(name, func(t *testing.T) {
			cert := testCertificate(t, ssh.UserCert, 0, ssh.CertTimeInfinity)
			change(cert)
			if err := sshtest.SignCert(cert, newSigner(t)); err != nil {
				t.Fatal(err)
			}
			if err := CertificateValidAt(cert, time.Now()); err == nil {
				t.Error("CertificateValidAt() error = nil")
			}
		})
	}
}

// AsCertificate keeps the received encoding, which x/crypto/ssh re-encodes.
func TestCertificateValidAtUsesTheEncodingAsCertificateParsed(t *testing.T) {
	pk, err := ParsePublicKey(base64.StdEncoding.EncodeToString(reencodedCertificate(t, true)))
	if err != nil {
		t.Fatalf("ParsePublicKey() error = %v", err)
	}
	cert, err := AsCertificate(pk)
	if err != nil {
		t.Fatalf("AsCertificate() error = %v", err)
	}
	if err := CertificateValidAt(cert, time.Now()); err != nil {
		t.Errorf("CertificateValidAt(AsCertificate()) error = %v", err)
	}
	if !PublicKeyEqual(cert, pk) {
		t.Error("PublicKeyEqual(AsCertificate(), pk) = false")
	}
	if cert != pk {
		t.Error("AsCertificate() did not reuse the parsed certificate")
	}

	details, err := CertificateDetails(cert)
	if err != nil {
		t.Fatal(err)
	}
	details.ValidPrincipals = []string{"mallory@example.com"}
	if err := CertificateValidAt(details, time.Now()); err == nil ||
		!strings.Contains(err.Error(), "certificate signature is invalid") {
		t.Errorf("CertificateValidAt() error = %v after changing a principal, want an invalid signature", err)
	}
}

func TestAsCertificateChecksConcreteCertificateStrings(t *testing.T) {
	cert := testCertificate(t, ssh.UserCert, 0, ssh.CertTimeInfinity)
	cert.ValidPrincipals = []string{"alice@example.com\x00x"}
	if got, err := AsCertificate(cert); got != nil || err == nil || !strings.Contains(err.Error(), "NUL byte") {
		t.Errorf("AsCertificate() = %v, %v, want a NUL byte error", got, err)
	}
}

func TestAsCertificateLeavesCallerExtraDataIntact(t *testing.T) {
	cert := testCertificate(t, ssh.UserCert, 0, ssh.CertTimeInfinity)
	cert.ExtraData = map[any]any{"caller": "metadata"}
	key, err := AsCertificate(cert)
	if err != nil || key == nil {
		t.Fatalf("AsCertificate() = %v, %v, want an immutable certificate", key, err)
	}
	if len(cert.ExtraData) != 1 || cert.ExtraData["caller"] != "metadata" {
		t.Errorf("caller ExtraData = %v, want the original metadata", cert.ExtraData)
	}
	details, err := CertificateDetails(key)
	if err != nil || details == nil {
		t.Fatalf("CertificateDetails() = %v, %v, want certificate fields", details, err)
	}
	if len(details.ExtraData) != 0 {
		t.Errorf("decoded ExtraData = %v, want no internal encoding data", details.ExtraData)
	}
}

// A parsed certificate is checked once; validating the signature reuses it.
func TestValidateStructureDoesNotReparseCertificates(t *testing.T) {
	signer := newSigner(t)
	cert := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.UserCert, ValidBefore: ssh.CertTimeInfinity}
	for i := range 256 {
		cert.ValidPrincipals = append(cert.ValidPrincipals, fmt.Sprintf("user%d@example.com", i))
	}
	if err := sshtest.SignCert(cert, newSigner(t)); err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(cert, signer)
	if err != nil {
		t.Fatal(err)
	}
	allocs := make(map[string]float64)
	for name, s := range map[string]ssh.Signer{"plain": signer, "certificate": certSigner} {
		created, err := SignatureCreate(s, "file", strings.NewReader("data"))
		if err != nil {
			t.Fatal(err)
		}
		sig, err := ParseSignature(Marshal(created))
		if err != nil {
			t.Fatal(err)
		}
		allocs[name] = testing.AllocsPerRun(10, func() { _ = validateStructure(sig) })
	}
	if allocs["certificate"] > allocs["plain"] {
		t.Errorf("validateStructure() allocations: %v for a certificate, %v for a plain key",
			allocs["certificate"], allocs["plain"])
	}
}
