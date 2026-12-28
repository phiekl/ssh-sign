// Copyright 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"crypto/sha512"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// KeyAlgoMLDSA44Ed25519 is the hybrid post-quantum key type added in OpenSSH
// 10.6, which x/crypto implements.
const KeyAlgoMLDSA44Ed25519 = ssh.KeyAlgoMLDSA44Ed25519

// The composite prefix of draft-ietf-lamps-pq-composite-sigs-18.
const compositePrefix = "CompositeAlgorithmSignatures2025"

// hybridKeyParsers parses the hybrid key types x/crypto does not know.
var hybridKeyParsers = map[string]func([]byte) (ssh.PublicKey, error){
	KeyAlgoMLDSA87P384: parseMLDSA87P384Key,
}

// OpenSSH names hybrid certificates without the usual -cert-v01@openssh.com.
const hybridCertSuffix = "-cert"

func isHybridKeyType(keyType string) bool {
	_, ok := hybridKeyParsers[keyType]
	return ok
}

// hybridCertKeyType returns the key type of a hybrid certificate type.
func hybridCertKeyType(certType string) (string, bool) {
	keyType, ok := strings.CutSuffix(certType, hybridCertSuffix)
	return keyType, ok && isHybridKeyType(keyType)
}

// compositeMessage is the message representative M' that both halves of a
// composite signature sign. OpenSSH passes no context.
func compositeMessage(label string, data []byte) []byte {
	digest := sha512.Sum512(data)
	message := make([]byte, 0, len(compositePrefix)+len(label)+1+len(digest))
	message = append(message, compositePrefix...)
	message = append(message, label...)
	message = append(message, 0)
	return append(message, digest[:]...)
}

// parsePublicKeyBlob extends ssh.ParsePublicKey with the key types x/crypto
// does not know, and rejects certificates OpenSSH cannot parse. Like OpenSSH,
// it checks an RSA key's e and n before any later field.
func parsePublicKeyBlob(in []byte) (ssh.PublicKey, error) {
	rsaErr := checkRSABlob(in)
	pk, err := decodePublicKeyBlob(in)
	switch {
	case errors.As(rsaErr, new(*KeySizeError)):
		// OpenSSH refuses a small RSA key before any later field. Callers
		// check the size of a parsed key themselves.
		if err != nil {
			return nil, rsaErr
		}
	case rsaErr != nil && err == nil:
		return nil, rsaErr
	}
	return pk, err
}

func decodePublicKeyBlob(in []byte) (ssh.PublicKey, error) {
	pk, err := parseAnyPublicKeyBlob(in)
	if err != nil {
		return nil, err
	}
	var cert *ssh.Certificate
	switch key := pk.(type) {
	case *ssh.Certificate:
		cert = key
	case *Certificate:
		cert = key.cert
	}
	if cert == nil {
		return normalizeSecurityKeyApplication(pk)
	}
	if err := checkCertificateFields(cert); err != nil {
		return nil, err
	}
	if cert.Key, err = normalizeSecurityKeyApplication(cert.Key); err != nil {
		return nil, err
	}
	if cert.SignatureKey, err = normalizeSecurityKeyApplication(cert.SignatureKey); err != nil {
		return nil, err
	}
	return pk, nil
}

func parseAnyPublicKeyBlob(in []byte) (ssh.PublicKey, error) {
	var name struct {
		Name string
		Rest []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(in, &name) == nil {
		if !isParsedKeyType(name.Name) {
			return nil, &unknownKeyTypeError{name.Name}
		}
		if name.Name == ssh.InsecureKeyAlgoDSA {
			return parseDSAKey(in)
		}
		if parse, ok := hybridKeyParsers[name.Name]; ok {
			return parse(in)
		}
		if isMLDSACertificateType(name.Name) {
			cert, err := parseCertificateWithMLDSA(in)
			if err != nil {
				return nil, err
			}
			return cert, nil
		}
	}
	pk, err := ssh.ParsePublicKey(in)
	if err != nil && isCertificateType(name.Name) {
		// The standard parser cannot parse an ML-DSA or DSA CA key inside a
		// certificate.
		cert, certErr := parseCertificateWithMLDSA(in)
		if certErr == nil {
			return cert, nil
		}
		if errors.As(certErr, new(*unknownKeyTypeError)) {
			return nil, certErr
		}
	}
	if err != nil {
		return nil, err
	}
	if err := checkCertificateCAType(pk); err != nil {
		return nil, err
	}
	return pk, nil
}

// verifiablePublicKey swaps a key x/crypto cannot verify with, such as an
// agent listing, for the parsed one. Parsing an agent certificate preserves
// the received encoding.
func verifiablePublicKey(pk ssh.PublicKey) (ssh.PublicKey, error) {
	if err := checkPublicKey(pk); err != nil {
		return nil, err
	}
	if cert, ok := pk.(*ssh.Certificate); ok {
		if err := checkCertificateSigned(cert); err != nil {
			return nil, err
		}
		encoded, err := encodable(cert)
		if err != nil {
			return nil, err
		}
		if key, ok := encoded.(*encodedMLDSACertificate); ok {
			return parseKeyBlob(key.blob)
		}
		return pk, nil
	}
	if _, ok := pk.(*agent.Key); ok && isCertificateType(pk.Type()) {
		return parseKeyBlob(pk.Marshal())
	}
	switch pk.(type) {
	case *mldsa87P384Key:
		return pk, nil
	}
	parse, ok := hybridKeyParsers[pk.Type()]
	if ok {
		return parse(pk.Marshal())
	}
	// A key, such as an agent's, must name its type in its encoding.
	var wire struct {
		Name string
		Rest []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(pk.Marshal(), &wire); err != nil {
		return nil, err
	}
	if wire.Name != pk.Type() {
		return nil, fmt.Errorf("key type %s does not match its encoding %s",
			QuoteToken(pk.Type()), QuoteToken(wire.Name))
	}
	if wire.Name == KeyAlgoMLDSA44Ed25519 {
		// A wrapper may not verify, or may hold a malformed key.
		return ssh.ParsePublicKey(pk.Marshal())
	}
	return pk, nil
}
