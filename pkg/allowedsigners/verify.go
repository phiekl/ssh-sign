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
// failed MatchEntry call.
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

// MatchSignature matches the signing key, principal, namespace, time and FIDO
// flags. It reports whether the selected entry restricted the namespace.
// The caller must also verify the signature against the signed data.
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

// MatchEntry matches the public key, optional principal, namespace and time.
// Use MatchSignature to enforce FIDO requirements when verifying a signature.
func (f *File) MatchEntry(pk ssh.PublicKey, principal, ns string, ts time.Time) (*Entry, error) {
	ent, _, err := f.matchEntry(pk, principal, ns, ts, NamespaceChecked, nil)
	return ent, err
}

// MatchEntryIgnoringNamespace finds the first entry matching the given public
// key and optional principal, without applying the entry's namespace
// restriction. Time restrictions are still validated.
func (f *File) MatchEntryIgnoringNamespace(
	pk ssh.PublicKey, principal string, ts time.Time,
) (*Entry, error) {
	ent, _, err := f.matchEntry(pk, principal, "", ts, NamespaceIgnored, nil)
	return ent, err
}

// MatchEntryRestrictingNamespace prefers an entry whose namespaces= restriction
// permits ns. It returns an unrestricted fallback with restricted=false.
func (f *File) MatchEntryRestrictingNamespace(
	pk ssh.PublicKey, principal, ns string, ts time.Time,
) (ent *Entry, restricted bool, err error) {
	return f.matchEntry(pk, principal, ns, ts, NamespacePreferred, nil)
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
	if cert.Signature != nil && cert.Signature.Format == ssh.KeyAlgoRSA {
		return fmt.Errorf("certificate signed with disallowed algorithm %q", ssh.KeyAlgoRSA)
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
