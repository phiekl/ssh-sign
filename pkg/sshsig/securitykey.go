// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// KeyAlgoSKECDSA384 is the P-384 security key type added in OpenSSH 10.7.
const KeyAlgoSKECDSA384 = "sk-ecdsa-sha2-nistp384@openssh.com"

// CertAlgoSKECDSA384v01 is the certificate type for KeyAlgoSKECDSA384.
const CertAlgoSKECDSA384v01 = "sk-ecdsa-sha2-nistp384-cert-v01@openssh.com"

type skECDSAWire struct {
	Name        string
	Curve       string
	Key         []byte
	Application string
}

type skECDSA384Key struct {
	key  *ecdsa.PublicKey
	blob []byte
}

func parseSKECDSA384Key(in []byte) (ssh.PublicKey, error) {
	var wire skECDSAWire
	if err := ssh.Unmarshal(in, &wire); err != nil {
		return nil, err
	}
	if wire.Name != KeyAlgoSKECDSA384 || wire.Curve != "nistp384" {
		return nil, fmt.Errorf("ssh: invalid key type or curve for %s", KeyAlgoSKECDSA384)
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), wire.Key)
	if err != nil {
		return nil, fmt.Errorf("ssh: invalid %s key: %w", KeyAlgoSKECDSA384, err)
	}
	return &skECDSA384Key{key: key, blob: bytes.Clone(in)}, nil
}

func (k *skECDSA384Key) Type() string                      { return KeyAlgoSKECDSA384 }
func (k *skECDSA384Key) Marshal() []byte                   { return bytes.Clone(k.blob) }
func (k *skECDSA384Key) CryptoPublicKey() crypto.PublicKey { return k.key }

// Verify requires user presence for direct callers, as x/crypto does for
// P-256 security keys.
func (k *skECDSA384Key) Verify(data []byte, sig *ssh.Signature) error {
	return verifySecurityKey(k, data, sig, true)
}

// verifySignature is pk.Verify, except that security key signatures need no
// user presence flag. x/crypto requires it, while ssh-keygen leaves it to the
// caller, and keys enrolled with no-touch-required sign without it.
// It also verifies with an agent's key of a type x/crypto does not know.
func verifySignature(pk ssh.PublicKey, data []byte, sig *ssh.Signature) error {
	key := pk
	if cert, err := unwrapCertificate(pk); err != nil {
		return err
	} else if cert != nil {
		key = cert.Key
	}
	if isSecurityKey(key.Type()) {
		return verifySecurityKey(key, data, sig, false)
	}
	key, err := verifiablePublicKey(key)
	if err != nil {
		return err
	}
	return key.Verify(data, sig)
}

// verifySecurityKey follows OpenSSH's PROTOCOL.u2f.
func verifySecurityKey(pk ssh.PublicKey, data []byte, sig *ssh.Signature, requirePresence bool) error {
	if err := validateSignatureFormat(pk, sig.Format); err != nil {
		return err
	}
	// Parse keys such as an agent's, which hold only their encoding.
	parsed, err := parsePublicKeyBlob(pk.Marshal())
	if err != nil {
		return err
	}
	if parsed.Type() != pk.Type() {
		return fmt.Errorf("ssh: security key type does not match its encoding")
	}
	application, err := readSecurityKeyApplication(parsed.Type(), parsed.Marshal())
	if err != nil {
		return err
	}
	fields, web, err := parseSecurityKeyFields(pk.Type(), sig)
	if err != nil {
		return err
	}
	if requirePresence && !fields.UserPresence() {
		return errors.New("ssh: signature missing required user presence flag")
	}
	var extensions []byte
	if web != nil {
		if err := web.checkChallenge(data); err != nil {
			return err
		}
		data, extensions = web.ClientData, web.Extensions
	}
	applicationDigest := sha256.Sum256([]byte(application))
	dataDigest := sha256.Sum256(data)
	signed := ssh.Marshal(struct {
		ApplicationDigest []byte `ssh:"rest"`
		Flags             byte
		Counter           uint32
		Extensions        []byte `ssh:"rest"`
		MessageDigest     []byte `ssh:"rest"`
	}{applicationDigest[:], fields.Flags, fields.Counter, extensions, dataDigest[:]})

	switch key := parsed.(ssh.CryptoPublicKey).CryptoPublicKey().(type) {
	case ed25519.PublicKey:
		if len(key) != ed25519.PublicKeySize {
			return fmt.Errorf("invalid size %d for Ed25519 public key", len(key))
		}
		if !ed25519.Verify(key, signed, sig.Blob) {
			return errors.New("ssh: signature did not verify")
		}
	case *ecdsa.PublicKey:
		r, s, err := parseECDSASignature(sig.Blob)
		if err != nil {
			return fmt.Errorf("ssh: invalid ECDSA signature: %w", err)
		}
		if !ecdsa.Verify(key, skECDSADigest(pk.Type(), signed), r, s) {
			return errors.New("ssh: signature did not verify")
		}
	default:
		return fmt.Errorf("unsupported security key type %q", pk.Type())
	}
	return nil
}

// skECDSADigest computes the outer digest. Both curves use SHA-256 for the
// application and message digests inside the signed data.
func skECDSADigest(keyType string, signed []byte) []byte {
	if keyType == KeyAlgoSKECDSA384 {
		digest := sha512.Sum384(signed)
		return digest[:]
	}
	digest := sha256.Sum256(signed)
	return digest[:]
}
