// Copyright 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package flow

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"pxy.se/go/ssh-sign/internal/sshtest"
	"pxy.se/go/ssh-sign/pkg/cli"
	"pxy.se/go/ssh-sign/pkg/sshsig"
)

type typedNilSigner struct{}

func (*typedNilSigner) PublicKey() ssh.PublicKey { return nil }
func (*typedNilSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	return nil, nil
}

type nilPublicKeySigner struct {
	publicKey ssh.PublicKey
}

func (s nilPublicKeySigner) PublicKey() ssh.PublicKey { return s.publicKey }
func (nilPublicKeySigner) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	return nil, nil
}

type typedNilPublicKey struct{}

func (*typedNilPublicKey) Type() string                        { return "" }
func (*typedNilPublicKey) Marshal() []byte                     { return nil }
func (*typedNilPublicKey) Verify([]byte, *ssh.Signature) error { return nil }

func testSigner(t *testing.T) ssh.Signer {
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

func TestSign(t *testing.T) {
	signer := testSigner(t)
	keyLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))

	res, err := Sign(&SignOpts{
		DataFile:  strings.NewReader(testData),
		Namespace: "git",
		Signer:    signer,
	})
	if err != nil {
		t.Fatalf("Sign() error = %v, want nil", err)
	}

	// The signature it produced must verify against the key that made it.
	verified, errs := Check(&CheckOpts{
		AuthKey:       keyLine,
		Namespace:     "git",
		SignatureFile: strings.NewReader(res.String()),
		VerifyFile:    strings.NewReader(testData),
	})
	if len(errs) != 0 {
		t.Fatalf("Check() errors = %v, want none", errs)
	}
	if verified.Verification != "valid" || verified.Authentication != "valid" {
		t.Errorf("Check() = %+v, want it valid", verified)
	}
}

func TestSignRejectsMissingData(t *testing.T) {
	signer := testSigner(t)

	var typedNil *bytes.Reader
	// The map has to be of the interface type. Holding the cases as
	// *bytes.Reader and assigning only the non-nil ones would make both of them
	// a plain nil interface, and the typed-nil case would test nothing.
	for name, missing := range map[string]io.Reader{"nil": nil, "typed nil": typedNil} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panicked on a missing reader: %v", r)
				}
			}()
			opts := &SignOpts{DataFile: missing, Namespace: "git", Signer: signer}
			if _, err := Sign(opts); err == nil ||
				!strings.Contains(err.Error(), "data file is required") {
				t.Errorf("Sign() error = %v, want a missing-input error", err)
			}
		})
	}
}

func TestSignRejectsMissingSigner(t *testing.T) {
	var typedNil *typedNilSigner
	for name, signer := range map[string]ssh.Signer{"nil": nil, "typed nil": typedNil} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panicked on a missing signer: %v", r)
				}
			}()
			_, err := Sign(&SignOpts{
				DataFile:  strings.NewReader(testData),
				Namespace: "git",
				Signer:    signer,
			})
			if err == nil || !strings.Contains(err.Error(), "signer is required") {
				t.Errorf("Sign() error = %v, want a missing-signer error", err)
			}
		})
	}
}

func TestSignRejectsSignerWithoutPublicKey(t *testing.T) {
	var typedNil *typedNilPublicKey
	for name, publicKey := range map[string]ssh.PublicKey{"nil": nil, "typed nil": typedNil} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panicked on a signer without a public key: %v", r)
				}
			}()
			_, err := Sign(&SignOpts{
				DataFile:  strings.NewReader(testData),
				Namespace: "git",
				Signer:    nilPublicKeySigner{publicKey: publicKey},
			})
			if err == nil || !strings.Contains(err.Error(), "signer public key is required") {
				t.Errorf("Sign() error = %v, want a missing-public-key error", err)
			}
		})
	}
}

// recordedSigner returns a signature made earlier over the same message.
type recordedSigner struct {
	sig *sshsig.Signature
}

func (s recordedSigner) PublicKey() ssh.PublicKey { return s.sig.PublicKey }
func (s recordedSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	return s.sig.Signature, nil
}

// ssh.Certificate cannot name its own type for these keys, and panics instead.
func TestSignWithACertificateXCryptoCannotName(t *testing.T) {
	for name, tt := range map[string]struct{ signature, cert, certType string }{
		"ML-DSA-87": {
			readTestdata(t, "mldsa87-p384-sha512.sig"), readTestdata(t, "mldsa87-p384-cert.pub"),
			sshsig.KeyAlgoMLDSA87P384 + "-cert",
		},
		"P-384 security key": {sshtest.SKECDSA384, sshtest.SKECDSA384Cert, sshsig.CertAlgoSKECDSA384v01},
	} {
		sig, err := sshsig.SignatureRead(strings.NewReader(tt.signature))
		if err != nil {
			t.Fatal(err)
		}
		pk, err := sshsig.ParsePublicKeyLine(tt.cert)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := sshsig.CertificateDetails(pk)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewCertSigner(cert, recordedSigner{sig})
		if err != nil {
			t.Fatal(err)
		}
		var log bytes.Buffer
		for logName, logger := range map[string]*slog.Logger{
			"no log": nil,
			"log":    slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: cli.LevelDebug1})),
		} {
			t.Run(name+"/"+logName, func(t *testing.T) {
				if _, err := Sign(&SignOpts{
					DataFile: strings.NewReader("hello\n"), Namespace: "file", Signer: signer, Log: logger,
				}); err != nil {
					t.Errorf("Sign() error = %v", err)
				}
			})
		}
		if want := "key.type=" + tt.certType + " "; !strings.Contains(log.String(), want) {
			t.Errorf("%s: log = %q, want it to contain %q", name, log.String(), want)
		}
	}
}

func readTestdata(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../sshsig/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
