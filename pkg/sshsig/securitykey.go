// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/ssh"
)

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
		return verifySecurityKey(key, data, sig)
	}
	key, err := verifiablePublicKey(key)
	if err != nil {
		return err
	}
	return key.Verify(data, sig)
}

// verifySecurityKey follows OpenSSH's PROTOCOL.u2f.
func verifySecurityKey(pk ssh.PublicKey, data []byte, sig *ssh.Signature) error {
	if sig.Format != pk.Type() {
		return fmt.Errorf("ssh: signature type %s for key type %s", sig.Format, pk.Type())
	}
	// Parse keys such as an agent's, which hold only their encoding.
	parsed, err := ssh.ParsePublicKey(pk.Marshal())
	if err != nil {
		return err
	}
	if parsed, err = normalizeSecurityKeyApplication(parsed); err != nil {
		return err
	}
	application, err := readSecurityKeyApplication(parsed.Type(), parsed.Marshal())
	if err != nil {
		return err
	}
	var fields SecurityKeyFields
	if err := ssh.Unmarshal(sig.Rest, &fields); err != nil {
		return err
	}
	applicationDigest := sha256.Sum256([]byte(application))
	dataDigest := sha256.Sum256(data)
	signed := ssh.Marshal(struct {
		ApplicationDigest []byte `ssh:"rest"`
		Flags             byte
		Counter           uint32
		MessageDigest     []byte `ssh:"rest"`
	}{applicationDigest[:], fields.Flags, fields.Counter, dataDigest[:]})

	switch key := parsed.(ssh.CryptoPublicKey).CryptoPublicKey().(type) {
	case ed25519.PublicKey:
		if len(key) != ed25519.PublicKeySize {
			return fmt.Errorf("invalid size %d for Ed25519 public key", len(key))
		}
		if !ed25519.Verify(key, signed, sig.Blob) {
			return errors.New("ssh: signature did not verify")
		}
	case *ecdsa.PublicKey:
		var ecSig struct{ R, S *big.Int }
		if err := ssh.Unmarshal(sig.Blob, &ecSig); err != nil {
			return err
		}
		digest := sha256.Sum256(signed)
		if !ecdsa.Verify(key, digest[:], ecSig.R, ecSig.S) {
			return errors.New("ssh: signature did not verify")
		}
	default:
		return fmt.Errorf("unsupported security key type %q", pk.Type())
	}
	return nil
}
