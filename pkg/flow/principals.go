// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package flow

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode"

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

	ent, err := parsed.MatchEntryIgnoringNamespace(sig.PublicKey, "", timestamp)
	if err != nil {
		return nil, fmt.Errorf("no allowed signers entry authorizes this signing key: %w", err)
	}
	var principals []string
	switch {
	case ent == nil:
		return nil, errors.New("no allowed signers entry matches this signing key")
	case ent.Options.CertAuthority:
		principals = ent.CertificatePrincipals(sig.PublicKey)
	default:
		principals = strings.Split(ent.Principal, ",")
		// Like ssh-keygen, stop at an empty pattern.
		if i := slices.Index(principals, ""); i >= 0 {
			principals = principals[:i]
		}
		// The caller prints one principal per line. Certificate principals
		// were filtered when the entry was chosen.
		principals = slices.DeleteFunc(principals, func(p string) bool {
			return strings.ContainsFunc(p, unicode.IsControl)
		})
	}
	if len(principals) == 0 {
		return nil, errors.New("the allowed signers entry for this key has no usable identities")
	}
	return principals, nil
}
