// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package flow

import (
	"fmt"
	"io"
	"log/slog"
	"time"

	"pxy.se/go/ssh-sign/pkg/sshsig"
)

// FindPrincipalsOpts configures FindPrincipals. AllowedSignersFiles and
// SignatureFile are required.
type FindPrincipalsOpts struct {
	AllowedSignersFiles []NamedBytes
	Log                 *slog.Logger
	SignatureFile       io.Reader
	Timestamp           time.Time
}

// FindPrincipals returns the principals of the first allowed signers entry
// that accepts the signature's key, like ssh-keygen -Y find-principals. They
// may be patterns. It verifies neither the signature nor its namespace.
func FindPrincipals(opts *FindPrincipalsOpts) ([]string, error) {
	if opts == nil {
		return nil, fmt.Errorf("options are required")
	}
	if len(opts.AllowedSignersFiles) == 0 {
		return nil, fmt.Errorf("allowed signers file is required")
	}
	if err := requireReader(opts.SignatureFile, "signature file"); err != nil {
		return nil, err
	}
	timestamp := opts.Timestamp
	if timestamp.IsZero() {
		timestamp = time.Now()
	}

	parsed, err := parseAllowedSigners(opts.Log, opts.AllowedSignersFiles)
	if err != nil {
		return nil, err
	}
	sig, err := sshsig.SignatureRead(opts.SignatureFile)
	if err != nil {
		return nil, err
	}
	debugSignature(opts.Log, "find-principals", sig)

	return parsed.LookupPrincipals(sig.PublicKey, timestamp)
}
