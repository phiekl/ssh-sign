// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshtest

import (
	"crypto/dsa"
	"crypto/rand"
	"crypto/sha1"
	"errors"
	"io"
	"math/big"

	"golang.org/x/crypto/ssh"
)

// NewDSASigner returns a DSA signer, which x/crypto no longer provides.
func NewDSASigner() (ssh.Signer, error) {
	var params dsa.Parameters
	if err := dsa.GenerateParameters(&params, rand.Reader, dsa.L1024N160); err != nil {
		return nil, err
	}
	key := &dsa.PrivateKey{PublicKey: dsa.PublicKey{Parameters: params}}
	if err := dsa.GenerateKey(key, rand.Reader); err != nil {
		return nil, err
	}
	return dsaSigner{key}, nil
}

type dsaSigner struct {
	key *dsa.PrivateKey
}

func (s dsaSigner) PublicKey() ssh.PublicKey {
	k := s.key.PublicKey
	return dsaPublicKey(ssh.Marshal(struct {
		Name       string
		P, Q, G, Y *big.Int
	}{ssh.InsecureKeyAlgoDSA, k.P, k.Q, k.G, k.Y}))
}

func (s dsaSigner) Sign(random io.Reader, data []byte) (*ssh.Signature, error) {
	digest := sha1.Sum(data)
	r, sv, err := dsa.Sign(random, s.key, digest[:])
	if err != nil {
		return nil, err
	}
	blob := make([]byte, 40)
	r.FillBytes(blob[:20])
	sv.FillBytes(blob[20:])
	return &ssh.Signature{Format: ssh.InsecureKeyAlgoDSA, Blob: blob}, nil
}

type dsaPublicKey []byte

func (dsaPublicKey) Type() string      { return ssh.InsecureKeyAlgoDSA }
func (k dsaPublicKey) Marshal() []byte { return k }
func (dsaPublicKey) Verify([]byte, *ssh.Signature) error {
	return errors.New("ssh: DSA keys are not supported")
}
