// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package allowedsigners

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"pxy.se/go/ssh-sign/pkg/sshsig"
)

type constraintError struct {
	messages            []string
	candidates          int
	namespaceMatches    int
	namespaceMismatches int
}

func (e *constraintError) Error() string {
	return strings.Join(e.messages, ", ")
}

// NamespaceConstraintResult extracts a conclusive namespace result from a
// failed [File.MatchSignature] call.
func NamespaceConstraintResult(err error) (checked, matched bool) {
	var constraintErr *constraintError
	if !errors.As(err, &constraintErr) {
		return false, false
	}
	if constraintErr.namespaceMatches > 0 {
		return true, true
	}
	if constraintErr.candidates > 0 &&
		constraintErr.namespaceMismatches == constraintErr.candidates {
		return true, false
	}
	return false, false
}

// NamespaceMode specifies how MatchSignature applies namespace restrictions.
type NamespaceMode int

const (
	// NamespaceChecked checks an entry's restriction if it has one.
	NamespaceChecked NamespaceMode = iota
	// NamespaceIgnored skips namespace restrictions.
	NamespaceIgnored
	// NamespacePreferred prefers a matching restricted entry anywhere in the file.
	NamespacePreferred
)

// MatchSignature matches the signing key, optional principal, namespace, time
// and FIDO flags. It reports whether the selected entry restricted the
// namespace. A nil entry means no match, even if the error is nil.
// The caller must also verify the signature against the signed data and check
// the key with [sshsig.CertificateValidAt], as an entry that lists a
// certificate itself matches even after the certificate has expired.
func (f *File) MatchSignature(
	sig *sshsig.Signature, principal string, ts time.Time, mode NamespaceMode,
) (*Entry, bool, error) {
	if sig == nil || sig.PublicKey == nil || sig.Signature == nil {
		return nil, false, fmt.Errorf("incomplete signature")
	}
	fields, err := sig.SecurityKeyFields()
	if err != nil {
		return nil, false, err
	}
	return f.matchEntry(sig.PublicKey, principal, sig.Namespace, ts, mode, fields)
}

// LookupPrincipals lists the names or patterns that find-principals would
// report for pk at ts. It ignores namespace and FIDO requirements and cannot
// authorize a signature. Use [File.MatchSignature] for that check.
func (f *File) LookupPrincipals(pk ssh.PublicKey, ts time.Time) ([]string, error) {
	if pk == nil {
		return nil, errors.New("a public key is required")
	}
	ent, _, err := f.matchEntry(pk, "", "", ts, NamespaceIgnored, nil)
	if err != nil {
		return nil, fmt.Errorf("no allowed signers entry authorizes this signing key: %w", err)
	}
	var principals []string
	switch {
	case ent == nil:
		return nil, errors.New("no allowed signers entry matches this signing key")
	case ent.Options.CertAuthority:
		principals = ent.CertificatePrincipals(pk)
	default:
		principals = strings.Split(ent.Principal, ",")
		// Like ssh-keygen, stop at an empty pattern.
		if i := slices.Index(principals, ""); i >= 0 {
			principals = principals[:i]
		}
		// The caller prints one principal per line. Certificate principals
		// were filtered in the same way when the entry was chosen.
		principals = slices.DeleteFunc(principals, func(p string) bool {
			return !listedPrincipal(p)
		})
	}
	if len(principals) == 0 {
		return nil, errors.New("the allowed signers entry for this key has no usable identities")
	}
	return principals, nil
}

func (f *File) matchEntry(
	pk ssh.PublicKey, principal, ns string, ts time.Time, mode NamespaceMode,
	fields *sshsig.SecurityKeyFields,
) (*Entry, bool, error) {
	// A caller's certificate may be incomplete, and then has no encoding.
	if err := sshsig.CheckKeyType(pk); err != nil {
		return nil, false, err
	}
	var errs []string
	var candidates, namespaceMatches, namespaceMismatches int
	// First usable fallback for NamespacePreferred.
	var unrestricted *Entry
	readCertificate := sync.OnceValue(func() *ssh.Certificate {
		cert, err := sshsig.CertificateDetails(pk)
		if err != nil {
			// Still find the CA of a malformed concrete certificate, so that
			// checkCertificate reports why its entry does not authorize it.
			cert, _ = pk.(*ssh.Certificate)
		}
		return cert
	})
	checkCertificate := sync.OnceValue(func() error {
		if err := sshsig.CertificateValidAt(pk, ts); err != nil {
			return err
		}
		return checkCAConstraints(pk, readCertificate(), fields)
	})
	matchPublicKey := sync.OnceValue(func() func(ssh.PublicKey) bool {
		return sshsig.PublicKeyMatcher(pk)
	})

	for i := range f.Entries {
		ent := &f.Entries[i]

		if principal != "" && !patternListMatch(ent.Principal, principal) {
			continue
		}
		var authorizationErr error
		if ent.Options.CertAuthority {
			cert := readCertificate()
			if !ent.matchesCA(cert) {
				continue
			}
			authorizationErr = checkCertificate()
			if authorizationErr == nil {
				authorizationErr = ent.authorizePrincipal(cert, principal)
			}
		} else if !matchPublicKey()(ent.PublicKey) {
			continue
		}
		candidates++
		if authorizationErr != nil {
			errs = append(errs, ent.Location()+": certificate not authorized: "+authorizationErr.Error())
		}
		restricted := mode != NamespaceIgnored && len(ent.Options.Namespaces) > 0
		if restricted {
			if !patternsMatch(ent.Options.Namespaces, ns) {
				namespaceMismatches++
				errs = append(errs, ent.Location()+": namespace mismatch")
				continue
			}
			namespaceMatches++
		}
		if authorizationErr != nil {
			continue
		}
		if fields != nil {
			if ent.Options.TouchRequired && !fields.UserPresence() {
				errs = append(errs, ent.Location()+": user presence required")
				continue
			}
			if ent.Options.VerifyRequired && !fields.UserVerification() {
				errs = append(errs, ent.Location()+": user verification required")
				continue
			}
		}
		if ent.Options.ValidAfter != nil && ts.Before(*ent.Options.ValidAfter) {
			errs = append(errs, ent.Location()+": not yet valid")
			continue
		}
		if ent.Options.ValidBefore != nil && ts.After(*ent.Options.ValidBefore) {
			errs = append(errs, ent.Location()+": expired")
			continue
		}
		if mode == NamespacePreferred && !restricted {
			if unrestricted == nil {
				unrestricted = ent
			}
			continue
		}

		return ent, restricted, nil
	}
	if unrestricted != nil {
		return unrestricted, false, nil
	}
	if len(errs) > 0 {
		return nil, false, &constraintError{
			messages:            errs,
			candidates:          candidates,
			namespaceMatches:    namespaceMatches,
			namespaceMismatches: namespaceMismatches,
		}
	}

	return nil, false, nil
}

// matchesCA reports whether cert names this entry's key as its CA.
func (e *Entry) matchesCA(cert *ssh.Certificate) bool {
	return cert != nil && cert.SignatureKey != nil &&
		sshsig.PublicKeyEqual(e.PublicKey, cert.SignatureKey)
}

// checkCAConstraints applies only when an entry trusts the issuing CA.
// Principal lookup has no verified signature flags to check.
func checkCAConstraints(pk ssh.PublicKey, cert *ssh.Certificate, fields *sshsig.SecurityKeyFields) error {
	// OpenSSH excludes SHA-1 RSA and the certificate forms of the WebAuthn
	// signature names from its list of allowed CA algorithms.
	if cert.Signature != nil {
		format := cert.Signature.Format
		if format == ssh.KeyAlgoRSA || strings.HasSuffix(format, "-cert-v01@openssh.com") {
			return fmt.Errorf("certificate signed with disallowed algorithm %q", format)
		}
	}
	required, err := sshsig.CertificateVerifyRequired(pk)
	if err != nil {
		return err
	}
	if required && fields != nil && !fields.UserVerification() {
		return fmt.Errorf("certificate requires user verification")
	}
	return nil
}

// authorizePrincipal checks whether a valid certificate authorizes a principal.
func (e *Entry) authorizePrincipal(cert *ssh.Certificate, principal string) error {
	switch {
	case len(cert.ValidPrincipals) == 0:
		return fmt.Errorf("certificate lacks principal list")
	case principal != "":
		// Certificate principals are literal names, not patterns.
		if !slices.Contains(sshsig.CertificatePrincipals(cert), principal) {
			return fmt.Errorf("name is not a listed principal")
		}
	case len(e.matchingPrincipals(cert)) == 0:
		return fmt.Errorf("no certificate principal matches the entry")
	}
	return nil
}

// CertificatePrincipals returns matching principals in certificate order.
// It returns nil unless the certificate names the entry's key as its CA.
// Validate the certificate with [sshsig.CertificateValidAt] before relying
// on these principals.
func (e *Entry) CertificatePrincipals(pk ssh.PublicKey) []string {
	if !e.Options.CertAuthority {
		return nil
	}
	cert, err := sshsig.CertificateDetails(pk)
	if err != nil || !e.matchesCA(cert) || checkCAConstraints(pk, cert, nil) != nil {
		return nil
	}
	return e.matchingPrincipals(cert)
}

func (e *Entry) matchingPrincipals(cert *ssh.Certificate) []string {
	patterns := strings.Split(e.Principal, ",")
	var principals []string
	// Git uses the first verified principal. OpenSSH 10.7 checks each
	// certificate name against the entire pattern list in turn.
	for _, p := range sshsig.CertificatePrincipals(cert) {
		if listedPrincipal(p) && patternsMatch(patterns, p) {
			principals = append(principals, p)
		}
	}
	return principals
}

// listedPrincipal excludes names that could split into several identities
// in a comma-separated list or in the line output of find-principals.
func listedPrincipal(name string) bool {
	for i := 0; i < len(name); i++ {
		if name[i] == ',' || name[i] < ' ' || name[i] == 0x7f {
			return false
		}
	}
	return name != ""
}
