// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// Package sshtest builds SSH test fixtures.
package sshtest

import (
	"crypto/rand"
	"errors"

	"golang.org/x/crypto/ssh"
)

// SignCert is ssh.Certificate.SignCert without its refusal of certificates
// with no or empty principals, which OpenSSH signs and parses.
func SignCert(cert *ssh.Certificate, authority ssh.Signer) error {
	cert.Nonce = make([]byte, 32)
	if _, err := rand.Read(cert.Nonce); err != nil {
		return err
	}
	cert.SignatureKey = authority.PublicKey()
	cert.Signature = nil
	blob := cert.Marshal()
	// Drop the empty signature field.
	signed := blob[:len(blob)-4]

	var sig *ssh.Signature
	var err error
	switch a := authority.(type) {
	case ssh.MultiAlgorithmSigner:
		if len(a.Algorithms()) == 0 {
			return errors.New("the authority has no signature algorithm")
		}
		sig, err = a.SignWithAlgorithm(rand.Reader, signed, a.Algorithms()[0])
	case ssh.AlgorithmSigner:
		if a.PublicKey().Type() == ssh.KeyAlgoRSA {
			sig, err = a.SignWithAlgorithm(rand.Reader, signed, ssh.KeyAlgoRSASHA512)
		} else {
			sig, err = a.Sign(rand.Reader, signed)
		}
	default:
		sig, err = authority.Sign(rand.Reader, signed)
	}
	if err != nil {
		return err
	}
	cert.Signature = sig
	return nil
}
