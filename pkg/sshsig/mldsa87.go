// Copyright 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/ssh"
)

// KeyAlgoMLDSA87P384 is the hybrid post-quantum key type added in OpenSSH
// 10.7. It follows OpenSSH's ssh-mldsa-ecdsa.c, which implements:
//
//   - https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs-01
//   - https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-sigs-18
//   - https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf (ML-DSA)
const KeyAlgoMLDSA87P384 = "ssh-mldsa87-p384"

const (
	mldsa87PublicKeySize = mldsa.MLDSA87PublicKeySize
	mldsa87SignatureSize = mldsa.MLDSA87SignatureSize
	mldsa87P384Label     = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
)

// mldsa87P384Key holds the ML-DSA-87 key and the P-384 key. On the wire, the
// ML-DSA key is followed by the P-384 point as an SSH string.
type mldsa87P384Key struct {
	mldsa *mldsa.PublicKey
	ecdsa *ecdsa.PublicKey
	blob  []byte
}

func parseMLDSA87P384Key(in []byte) (ssh.PublicKey, error) {
	// Unmarshal aliases its input, which the caller may reuse.
	in = bytes.Clone(in)
	var wire struct {
		Name string
		Key  []byte
	}
	if err := ssh.Unmarshal(in, &wire); err != nil {
		return nil, err
	}
	if wire.Name != KeyAlgoMLDSA87P384 {
		return nil, fmt.Errorf("ssh: key type %q is not %s", wire.Name, KeyAlgoMLDSA87P384)
	}
	if len(wire.Key) < mldsa87PublicKeySize {
		return nil, fmt.Errorf("ssh: invalid %s key size %d", KeyAlgoMLDSA87P384, len(wire.Key))
	}
	var point struct{ Point []byte }
	if err := ssh.Unmarshal(wire.Key[mldsa87PublicKeySize:], &point); err != nil {
		return nil, fmt.Errorf("ssh: invalid %s key: %w", KeyAlgoMLDSA87P384, err)
	}
	mldsaKey, err := mldsa.NewPublicKey(mldsa.MLDSA87(), wire.Key[:mldsa87PublicKeySize])
	if err != nil {
		return nil, fmt.Errorf("ssh: invalid %s key: %w", KeyAlgoMLDSA87P384, err)
	}
	// Like OpenSSH, accept only an uncompressed point on the curve. P-384
	// has cofactor 1, which leaves no subgroup check.
	ecdsaKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), point.Point)
	if err != nil {
		return nil, fmt.Errorf("ssh: invalid %s key: %w", KeyAlgoMLDSA87P384, err)
	}
	return &mldsa87P384Key{mldsa: mldsaKey, ecdsa: ecdsaKey, blob: in}, nil
}

func (k *mldsa87P384Key) Type() string {
	return KeyAlgoMLDSA87P384
}

func (k *mldsa87P384Key) Marshal() []byte {
	return bytes.Clone(k.blob)
}

// Verify requires both signatures over the composite message representative.
// The ML-DSA signature is followed by the ECDSA r and s as SSH mpints.
func (k *mldsa87P384Key) Verify(data []byte, sig *ssh.Signature) error {
	if sig.Format != KeyAlgoMLDSA87P384 {
		return fmt.Errorf("ssh: signature type %s for key type %s", sig.Format, KeyAlgoMLDSA87P384)
	}
	if len(sig.Blob) < mldsa87SignatureSize {
		return fmt.Errorf("ssh: invalid %s signature size %d", KeyAlgoMLDSA87P384, len(sig.Blob))
	}
	r, s, err := parseECDSASignature(sig.Blob[mldsa87SignatureSize:])
	if err != nil {
		return fmt.Errorf("ssh: invalid %s signature: %w", KeyAlgoMLDSA87P384, err)
	}

	message := compositeMessage(mldsa87P384Label, data)
	mldsaOK := mldsa.Verify(k.mldsa, message, sig.Blob[:mldsa87SignatureSize],
		&mldsa.Options{Context: mldsa87P384Label}) == nil
	digest := sha512.Sum384(message)
	// Verify refuses r and s outside [1, n-1].
	ecdsaOK := ecdsa.Verify(k.ecdsa, digest[:], r, s)
	if !mldsaOK || !ecdsaOK {
		return errors.New("ssh: signature did not verify")
	}
	return nil
}

// parseECDSASignature reads the mpint pair that hybrid and security key
// signatures use for ECDSA.
func parseECDSASignature(in []byte) (*big.Int, *big.Int, error) {
	r, rest, err := parsePositiveMpint(in)
	if err != nil {
		return nil, nil, err
	}
	s, rest, err := parsePositiveMpint(rest)
	if err != nil {
		return nil, nil, err
	}
	if len(rest) != 0 {
		return nil, nil, errors.New("trailing data")
	}
	return r, s, nil
}

// maxMpintSize is OpenSSH's SSHBUF_MAX_BIGNUM, plus a zero byte that keeps
// the largest value positive.
const maxMpintSize = 16384/8 + 1

// parsePositiveMpint reads an mpint as OpenSSH's sshbuf_get_bignum2 does. It
// refuses a negative value and an encoding over maxMpintSize bytes, but
// accepts leading zero bytes within that limit.
func parsePositiveMpint(in []byte) (*big.Int, []byte, error) {
	var field struct {
		Data []byte
		Rest []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(in, &field); err != nil {
		return nil, nil, err
	}
	data := field.Data
	if len(data) != 0 && data[0]&0x80 != 0 {
		return nil, nil, errors.New("negative mpint")
	}
	if len(data) > maxMpintSize || (len(data) == maxMpintSize && data[0] != 0) {
		return nil, nil, errors.New("mpint too large")
	}
	return new(big.Int).SetBytes(data), field.Rest, nil
}
