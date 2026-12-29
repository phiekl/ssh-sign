// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/ssh"
)

// supportedKeyTypes are the plain key types OpenSSH reads. x/crypto reads
// others, such as pure ML-DSA.
var supportedKeyTypes = map[string]bool{
	ssh.KeyAlgoRSA:        true,
	ssh.KeyAlgoECDSA256:   true,
	ssh.KeyAlgoECDSA384:   true,
	ssh.KeyAlgoECDSA521:   true,
	ssh.KeyAlgoSKECDSA256: true,
	KeyAlgoSKECDSA384:     true,
	ssh.KeyAlgoED25519:    true,
	ssh.KeyAlgoSKED25519:  true,
	KeyAlgoMLDSA44Ed25519: true,
	KeyAlgoMLDSA87P384:    true,
}

var supportedCertificateTypes = map[string]bool{
	ssh.CertAlgoRSAv01:         true,
	ssh.CertAlgoECDSA256v01:    true,
	ssh.CertAlgoECDSA384v01:    true,
	ssh.CertAlgoECDSA521v01:    true,
	ssh.CertAlgoSKECDSA256v01:  true,
	CertAlgoSKECDSA384v01:      true,
	ssh.CertAlgoED25519v01:     true,
	ssh.CertAlgoSKED25519v01:   true,
	ssh.CertAlgoMLDSA44Ed25519: true,
	certAlgoMLDSA87P384:        true,
}

// extraKeyFormats extends x/crypto with the plain keys and corresponding
// certificate types that OpenSSH 10.7 added.
var extraKeyFormats = map[string]struct {
	certType string
	parse    func([]byte) (ssh.PublicKey, error)
}{
	KeyAlgoMLDSA87P384: {certAlgoMLDSA87P384, parseMLDSA87P384Key},
	KeyAlgoSKECDSA384:  {CertAlgoSKECDSA384v01, parseSKECDSA384Key},
}

// keyTypeLabels are the further names OpenSSH's key table gives RSA and
// security keys. A key line may declare them.
var keyTypeLabels = map[string]bool{
	ssh.KeyAlgoRSASHA256:                                   true,
	ssh.KeyAlgoRSASHA512:                                   true,
	ssh.CertAlgoRSASHA256v01:                               true,
	ssh.CertAlgoRSASHA512v01:                               true,
	"webauthn-sk-ecdsa-sha2-nistp256@openssh.com":          true,
	"webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com": true,
	"webauthn-sk-ecdsa-sha2-nistp384@openssh.com":          true,
	"webauthn-sk-ecdsa-sha2-nistp384-cert-v01@openssh.com": true,
}

// KnownKeyType reports whether OpenSSH recognizes keyType as the declared type
// of a key line.
func KnownKeyType(keyType string) bool {
	return isSupportedKeyType(keyType) || keyTypeLabels[keyType]
}

// openSSHKeyNames are the names ssh-keygen prints for plain key types.
var openSSHKeyNames = map[string]string{
	ssh.KeyAlgoRSA:        "RSA",
	ssh.KeyAlgoECDSA256:   "ECDSA",
	ssh.KeyAlgoECDSA384:   "ECDSA",
	ssh.KeyAlgoECDSA521:   "ECDSA",
	ssh.KeyAlgoSKECDSA256: "ECDSA-SK",
	KeyAlgoSKECDSA384:     "ECDSA384-SK",
	ssh.KeyAlgoED25519:    "ED25519",
	ssh.KeyAlgoSKED25519:  "ED25519-SK",
	KeyAlgoMLDSA44Ed25519: "MLDSA44-ED25519",
	KeyAlgoMLDSA87P384:    "MLDSA87-P384",
}

// OpenSSHKeyName returns the name ssh-keygen prints for the type of pk, such
// as ED25519 or RSA-CERT.
func OpenSSHKeyName(pk ssh.PublicKey) string {
	if checkPublicKey(pk) != nil {
		return "UNKNOWN"
	}
	keyType, suffix := "", ""
	if cert, err := unwrapCertificate(pk); err == nil && cert != nil {
		keyType, suffix = cert.Key.Type(), "-CERT"
	} else {
		keyType = pk.Type()
	}
	if name, ok := openSSHKeyNames[keyType]; ok {
		return name + suffix
	}
	return "UNKNOWN"
}

func isSupportedKeyType(keyType string) bool {
	return supportedKeyTypes[keyType] || supportedCertificateTypes[keyType]
}

// isParsedKeyType adds DSA keys, which parse as in v0.5.1, and signature
// algorithms, which x/crypto names in its error.
func isParsedKeyType(keyType string) bool {
	switch keyType {
	case ssh.InsecureKeyAlgoDSA, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512,
		ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSASHA512v01:
		return true
	}
	return isSupportedKeyType(keyType)
}

// dsaKey is a DSA key, which x/crypto no longer reads. It never verifies.
type dsaKey struct {
	P, Q, G, Y *big.Int
}

// parseDSAKey checks a DSA key as x/crypto v0.47.0 did.
func parseDSAKey(in []byte) (ssh.PublicKey, error) {
	var wire struct {
		Name       string
		P, Q, G, Y *big.Int
		Rest       []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(in, &wire); err != nil {
		return nil, err
	}
	if len(wire.Rest) != 0 {
		return nil, errors.New("ssh: trailing junk in public key")
	}
	if size := wire.P.BitLen(); size != 1024 {
		return nil, fmt.Errorf("ssh: unsupported DSA key size %d", size)
	}
	return &dsaKey{wire.P, wire.Q, wire.G, wire.Y}, nil
}

func (k *dsaKey) Type() string { return ssh.InsecureKeyAlgoDSA }

func (k *dsaKey) Marshal() []byte {
	return ssh.Marshal(struct {
		Name       string
		P, Q, G, Y *big.Int
	}{ssh.InsecureKeyAlgoDSA, k.P, k.Q, k.G, k.Y})
}

func (k *dsaKey) Verify([]byte, *ssh.Signature) error {
	return errors.New("ssh: DSA keys are not supported")
}

// CheckKeyType refuses a DSA key, which this package parses and OpenSSH no
// longer reads. Parsing already refuses certificates of and from one. It also
// refuses a nil key and a certificate that cannot be encoded or has no CA
// signature.
func CheckKeyType(pk ssh.PublicKey) error {
	if err := checkPublicKey(pk); err != nil {
		return err
	}
	if cert, ok := pk.(*ssh.Certificate); ok {
		return checkCertificateSigned(cert)
	}
	if keyType := pk.Type(); keyType == ssh.InsecureKeyAlgoDSA {
		return &unknownKeyTypeError{keyType}
	}
	return nil
}

// unknownKeyTypeError keeps the wording of x/crypto v0.47.0, which left the
// name unquoted for the caller to escape.
type unknownKeyTypeError struct {
	keyType string
}

func (e *unknownKeyTypeError) Error() string {
	return "ssh: unknown key algorithm: " + e.keyType
}

// checkCertificateCAType refuses a certificate x/crypto parsed whose CA key
// type parsing refuses.
func checkCertificateCAType(pk ssh.PublicKey) error {
	cert, ok := pk.(*ssh.Certificate)
	if !ok || cert.SignatureKey == nil {
		return nil
	}
	if keyType := cert.SignatureKey.Type(); supportedKeyTypes[keyType] || keyType == ssh.InsecureKeyAlgoDSA {
		return nil
	}
	return fmt.Errorf("invalid certificate CA key: %w", &unknownKeyTypeError{cert.SignatureKey.Type()})
}
