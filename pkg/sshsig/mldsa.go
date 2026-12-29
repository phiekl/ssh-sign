// Copyright 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"crypto/sha512"
	"errors"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// KeyAlgoMLDSA44Ed25519 is the hybrid post-quantum key type added in OpenSSH
// 10.6, which x/crypto implements.
const KeyAlgoMLDSA44Ed25519 = ssh.KeyAlgoMLDSA44Ed25519

// The composite prefix of draft-ietf-lamps-pq-composite-sigs-18.
const compositePrefix = "CompositeAlgorithmSignatures2025"

// OpenSSH names hybrid certificates without the usual -cert-v01@openssh.com.
const certAlgoMLDSA87P384 = KeyAlgoMLDSA87P384 + "-cert"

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
		if format, ok := extraKeyFormats[name.Name]; ok {
			return format.parse(in)
		}
		if isMLDSACertificateType(name.Name) || name.Name == CertAlgoSKECDSA384v01 {
			cert, err := parseExtendedCertificate(in)
			if err != nil {
				return nil, err
			}
			return cert, nil
		}
	}
	pk, err := ssh.ParsePublicKey(in)
	if err != nil && isCertificateType(name.Name) {
		// Even a familiar subject may have a CA that x/crypto cannot read.
		cert, certErr := parseExtendedCertificate(in)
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
		if key, ok := encoded.(*encodedCertificate); ok {
			return parseKeyBlob(key.blob)
		}
		return pk, nil
	}
	switch pk.(type) {
	case *mldsa87P384Key, *skECDSA384Key:
		return pk, nil
	}
	blob, err := labelledKeyBlob(pk)
	if err != nil {
		return nil, err
	}
	keyType := pk.Type()
	if _, ok := pk.(*agent.Key); ok && isCertificateType(keyType) {
		return parseKeyBlob(blob)
	}
	if _, extra := extraKeyFormats[keyType]; extra || keyType == KeyAlgoMLDSA44Ed25519 {
		// A wrapper may not verify, or may hold a malformed key.
		return parsePublicKeyBlob(blob)
	}
	return pk, nil
}
