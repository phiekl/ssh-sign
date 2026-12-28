// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshtest

import (
	"crypto"

	"golang.org/x/crypto/ssh"
)

// CustomKey is a caller's own key type. It wraps a key, but names its type and
// its crypto key itself, and neither has to match the wrapped key.
type CustomKey struct {
	ssh.PublicKey
	KeyType   string
	CryptoKey crypto.PublicKey
}

func (k CustomKey) Type() string { return k.KeyType }

func (k CustomKey) CryptoPublicKey() crypto.PublicKey { return k.CryptoKey }
