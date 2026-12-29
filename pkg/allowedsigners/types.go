// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package allowedsigners

import (
	"time"

	"golang.org/x/crypto/ssh"
	"pxy.se/go/ssh-sign/internal/helper"
)

// File represents a parsed allowed signers file.
type File struct {
	Entries []Entry

	// Skipped records at most maxSkippedRecorded parse errors.
	Skipped []ParseError

	// SkippedCount includes errors beyond the recorded limit.
	SkippedCount int
}

// Entry represents a single non-comment line in an allowed signers file.
type Entry struct {
	// Source names the file, or is empty for an unnamed reader.
	Source string

	// File line number.
	Line int

	// Principal is the pattern-list of identities (USER@DOMAIN patterns).
	Principal string

	// Options are optional constraints for this key.
	Options Options

	// KeyType is the SSH public key type (e.g. "ssh-ed25519").
	KeyType string

	// KeyBase64 is the base64-encoded key material as present in the file.
	KeyBase64 string

	// Comment is any optional trailing data after the key.
	Comment string

	// PublicKey is the parsed/validated SSH public key.
	PublicKey ssh.PublicKey
}

// Options are the supported, but optional, allowed signers options.
// An unset option results in no restriction for given option.
type Options struct {
	// Namespaces restricts acceptable namespaces.
	Namespaces []string

	// ValidAfter specifies the time after which the entry is accepted.
	ValidAfter *time.Time

	// ValidBefore specifies the time before which the entry is accepted.
	ValidBefore *time.Time

	// CertAuthority makes the key a CA for user certificates.
	CertAuthority bool

	// TouchRequired requires a FIDO signature to report user presence.
	TouchRequired bool

	// VerifyRequired requires a FIDO signature to report user verification.
	VerifyRequired bool
}

// Location returns the entry's line, qualified by its source if named.
func (e *Entry) Location() string {
	return helper.Location(e.Source, e.Line)
}
