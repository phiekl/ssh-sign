// Copyright 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// KeyAlgoMLDSA44Ed25519 is the hybrid post-quantum key type added in OpenSSH
// 10.6. It follows OpenSSH's ssh-mldsa-eddsa.c, which implements:
//
//   - https://datatracker.ietf.org/doc/html/draft-miller-sshm-mldsa44-ed25519-composite-sigs-00
//   - https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-sigs-18
//   - https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf (ML-DSA)
const KeyAlgoMLDSA44Ed25519 = "ssh-mldsa44-ed25519"

const (
	mldsa44PublicKeySize = mldsa.MLDSA44PublicKeySize
	mldsa44SignatureSize = mldsa.MLDSA44SignatureSize

	// The composite prefix and label of draft-ietf-lamps-pq-composite-sigs-18.
	compositePrefix     = "CompositeAlgorithmSignatures2025"
	mldsa44Ed25519Label = "COMPSIG-MLDSA44-Ed25519-SHA512"
)

// hybridKeyParsers parses the hybrid key types x/crypto does not know.
var hybridKeyParsers = map[string]func([]byte) (ssh.PublicKey, error){
	KeyAlgoMLDSA44Ed25519: parseMLDSA44Ed25519Key,
	KeyAlgoMLDSA87P384:    parseMLDSA87P384Key,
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

// mldsa44Ed25519Key holds the ML-DSA-44 key followed by the Ed25519 key, as
// both the wire format and the composite scheme concatenate them.
type mldsa44Ed25519Key struct {
	mldsa   *mldsa.PublicKey
	ed25519 ed25519.PublicKey
	blob    []byte
}

func parseMLDSA44Ed25519Key(in []byte) (ssh.PublicKey, error) {
	// Unmarshal aliases its input, which the caller may reuse.
	in = bytes.Clone(in)
	var wire struct {
		Name string
		Key  []byte
	}
	if err := ssh.Unmarshal(in, &wire); err != nil {
		return nil, err
	}
	if wire.Name != KeyAlgoMLDSA44Ed25519 {
		return nil, fmt.Errorf("ssh: key type %q is not %s", wire.Name, KeyAlgoMLDSA44Ed25519)
	}
	if len(wire.Key) != mldsa44PublicKeySize+ed25519.PublicKeySize {
		return nil, fmt.Errorf("ssh: invalid %s key size %d", KeyAlgoMLDSA44Ed25519, len(wire.Key))
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), wire.Key[:mldsa44PublicKeySize])
	if err != nil {
		return nil, fmt.Errorf("ssh: invalid %s key: %w", KeyAlgoMLDSA44Ed25519, err)
	}
	return &mldsa44Ed25519Key{
		mldsa:   pk,
		ed25519: ed25519.PublicKey(wire.Key[mldsa44PublicKeySize:]),
		blob:    in,
	}, nil
}

func (k *mldsa44Ed25519Key) Type() string {
	return KeyAlgoMLDSA44Ed25519
}

func (k *mldsa44Ed25519Key) Marshal() []byte {
	return bytes.Clone(k.blob)
}

// Verify requires both signatures over the composite message representative.
func (k *mldsa44Ed25519Key) Verify(data []byte, sig *ssh.Signature) error {
	if sig.Format != KeyAlgoMLDSA44Ed25519 {
		return fmt.Errorf("ssh: signature type %s for key type %s", sig.Format, KeyAlgoMLDSA44Ed25519)
	}
	if len(sig.Blob) != mldsa44SignatureSize+ed25519.SignatureSize {
		return fmt.Errorf("ssh: invalid %s signature size %d", KeyAlgoMLDSA44Ed25519, len(sig.Blob))
	}
	message := compositeMessage(mldsa44Ed25519Label, data)
	mldsaOK := mldsa.Verify(k.mldsa, message, sig.Blob[:mldsa44SignatureSize],
		&mldsa.Options{Context: mldsa44Ed25519Label}) == nil
	ed25519OK := ed25519.Verify(k.ed25519, message, sig.Blob[mldsa44SignatureSize:])
	if !mldsaOK || !ed25519OK {
		return errors.New("ssh: signature did not verify")
	}
	return nil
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
		if _, ok := hybridCertKeyType(name.Name); ok {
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
	if _, ok := pk.(*ssh.Certificate); ok {
		if key, ok := encodable(pk).(*encodedMLDSACertificate); ok {
			return parseKeyBlob(key.blob)
		}
		return pk, nil
	}
	if _, ok := pk.(*agent.Key); ok && isCertificateType(pk.Type()) {
		return parseKeyBlob(pk.Marshal())
	}
	switch pk.(type) {
	case *mldsa44Ed25519Key, *mldsa87P384Key:
		return pk, nil
	}
	parse, ok := hybridKeyParsers[pk.Type()]
	if !ok {
		return pk, nil
	}
	return parse(pk.Marshal())
}
