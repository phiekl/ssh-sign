// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package allowedsigners

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"pxy.se/go/ssh-sign/internal/sshtest"
	"pxy.se/go/ssh-sign/pkg/sshsig"
)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("creating signer: %v", err)
	}
	return signer
}

func keyLine(pk ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
}

// issue signs a user certificate valid from 2020 up to, not including, 2040.
func issue(t *testing.T, ca ssh.Signer, principals ...string) *ssh.Certificate {
	t.Helper()
	return issueCert(t, ca, ssh.UserCert, at(t, "2020-01-01"), at(t, "2040-01-01"), principals...)
}

func issueCert(
	t *testing.T, ca ssh.Signer, certType uint32, after, before time.Time, principals ...string,
) *ssh.Certificate {
	t.Helper()
	cert := &ssh.Certificate{
		Key:             newSigner(t).PublicKey(),
		CertType:        certType,
		KeyId:           "test",
		ValidPrincipals: principals,
		ValidAfter:      uint64(after.Unix()),
		ValidBefore:     uint64(before.Unix()),
	}
	if err := sshtest.SignCert(cert, ca); err != nil {
		t.Fatalf("signing certificate: %v", err)
	}
	return cert
}

func TestParseCertAuthority(t *testing.T) {
	ca := newSigner(t)
	f := parseLines(t,
		"alice@example.com cert-authority "+keyLine(ca.PublicKey()),
		`alice@example.com namespaces="git",cert-authority `+keyLine(ca.PublicKey()),
	)
	if len(f.Entries) != 2 {
		t.Fatalf("len(Entries) = %d, want 2 (skipped: %v)", len(f.Entries), f.Skipped)
	}
	for _, e := range f.Entries {
		if !e.Options.CertAuthority {
			t.Errorf("line %d: CertAuthority = false, want true", e.Line)
		}
	}
	if !slices.Equal(f.Entries[1].Options.Namespaces, []string{"git"}) {
		t.Errorf("Namespaces = %q, want [git]", f.Entries[1].Options.Namespaces)
	}
}

// Stricter than ssh-keygen, which would compare the certificate's plain key.
func TestParseSkipsACertificateAuthorityCertificate(t *testing.T) {
	cert := issue(t, newSigner(t), "alice@example.com")
	f := parseLines(t, "alice@example.com cert-authority "+keyLine(cert))
	if len(f.Entries) != 0 || len(f.Skipped) != 1 {
		t.Fatalf("Entries = %d, Skipped = %v, want the line skipped", len(f.Entries), f.Skipped)
	}
}

func TestMatchSignatureCertAuthority(t *testing.T) {
	ca := newSigner(t)
	caLine := keyLine(ca.PublicKey())
	now := at(t, "2026-06-01")

	good := issue(t, ca, "alice@example.com", "bob@example.com")
	tests := []struct {
		name      string
		lines     []string
		key       ssh.PublicKey
		principal string
		ns        string
		wantLine  int
		wantErr   string
	}{
		{
			name: "listed principal", lines: []string{"*@example.com cert-authority " + caLine},
			key: good, principal: "bob@example.com", wantLine: 1,
		},
		{
			name: "no principal requested", lines: []string{"alice@example.com cert-authority " + caLine},
			key: good, wantLine: 1,
		},
		{
			name: "empty certificate principals", lines: []string{"* cert-authority " + caLine},
			key: issue(t, ca, "", "\x00"), wantErr: "no certificate principal matches",
		},
		{
			name: "principal not in the certificate", lines: []string{"* cert-authority " + caLine},
			key: good, principal: "carol@example.com", wantErr: "name is not a listed principal",
		},
		{
			name: "certificate principals are not patterns", lines: []string{"* cert-authority " + caLine},
			key: issue(t, ca, "*@example.com"), principal: "alice@example.com",
			wantErr: "name is not a listed principal",
		},
		{
			name: "requested principal is not a pattern", lines: []string{"* cert-authority " + caLine},
			key: good, principal: "alice@*", wantErr: "name is not a listed principal",
		},
		{
			name: "principal not in the line", lines: []string{"alice@example.com cert-authority " + caLine},
			key: good, principal: "bob@example.com",
		},
		{
			name:  "no certificate principal matches the line",
			lines: []string{"carol@example.com cert-authority " + caLine},
			key:   good, wantErr: "no certificate principal matches",
		},
		{
			name: "no certificate principals", lines: []string{"* cert-authority " + caLine},
			key: issue(t, ca), principal: "alice@example.com", wantErr: "lacks principal list",
		},
		{
			name:  "no certificate principals and no principal requested",
			lines: []string{"* cert-authority " + caLine},
			key:   issue(t, ca), wantErr: "lacks principal list",
		},
		{
			name: "expired certificate", lines: []string{"* cert-authority " + caLine},
			key:       issueCert(t, ca, ssh.UserCert, at(t, "2020-01-01"), now, "alice@example.com"),
			principal: "alice@example.com", wantErr: "certificate expired",
		},
		{
			name: "certificate not yet valid", lines: []string{"* cert-authority " + caLine},
			key:       issueCert(t, ca, ssh.UserCert, now.Add(time.Second), at(t, "2040-01-01"), "alice@example.com"),
			principal: "alice@example.com", wantErr: "not valid until",
		},
		{
			name: "host certificate", lines: []string{"* cert-authority " + caLine},
			key:       issueCert(t, ca, ssh.HostCert, at(t, "2020-01-01"), at(t, "2040-01-01"), "alice@example.com"),
			principal: "alice@example.com", wantErr: "not a user certificate",
		},
		{
			name: "another CA", lines: []string{"* cert-authority " + caLine},
			key: issue(t, newSigner(t), "alice@example.com"), principal: "alice@example.com",
		},
		{
			name: "the CA's own key", lines: []string{"* cert-authority " + caLine},
			key: ca.PublicKey(), principal: "alice@example.com",
		},
		{
			name: "the certificate's plain key", lines: []string{"* cert-authority " + caLine},
			key: good.Key, principal: "alice@example.com",
		},
		{
			name: "namespace restriction", lines: []string{`* cert-authority,namespaces="git" ` + caLine},
			key: good, principal: "alice@example.com", ns: "file", wantErr: "namespace mismatch",
		},
		{
			name: "validity restriction", lines: []string{`* cert-authority,valid-before="20260101Z" ` + caLine},
			key: good, principal: "alice@example.com", wantErr: "expired",
		},
		{
			name: "falls through to a later entry",
			lines: []string{
				`* cert-authority,namespaces="file" ` + caLine,
				"alice@example.com " + keyLine(good),
			},
			key: good, principal: "alice@example.com", wantLine: 2,
		},
		{
			name: "falls through past an unauthorized certificate",
			lines: []string{
				"* cert-authority " + caLine,
				"carol@example.com " + keyLine(good),
			},
			key: good, principal: "carol@example.com", wantLine: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := parseLines(t, tt.lines...)
			if len(f.Skipped) > 0 {
				t.Fatalf("Skipped = %v", f.Skipped)
			}
			ns := tt.ns
			if ns == "" {
				ns = "git"
			}
			entry, _, err := f.MatchSignature(
				testSignature(tt.key, ns), tt.principal, now, NamespaceChecked,
			)
			gotLine := 0
			if entry != nil {
				gotLine = entry.Line
			}
			if gotLine != tt.wantLine {
				t.Errorf("MatchSignature() line = %d, want %d (err: %v)", gotLine, tt.wantLine, err)
			}
			switch {
			case tt.wantErr == "" && err != nil && tt.wantLine != 0:
				t.Errorf("MatchSignature() error = %v, want nil", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("MatchSignature() error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestMatchSignatureChecksNamespaceWhenCertificatePrincipalFails(t *testing.T) {
	ca := newSigner(t)
	file, err := Parse(strings.NewReader("alice cert-authority,namespaces=\"git\" " + keyLine(ca.PublicKey())))
	if err != nil {
		t.Fatal(err)
	}
	entry, _, err := file.MatchSignature(
		testSignature(issue(t, ca, "bob"), "file"), "", at(t, "2026-06-01"), NamespaceChecked,
	)
	if entry != nil || err == nil || !strings.Contains(err.Error(), "certificate not authorized") {
		t.Fatalf("MatchSignature() = %v, %v, want a certificate authorization error", entry, err)
	}
	if checked, matched := NamespaceConstraintResult(err); !checked || matched {
		t.Errorf("NamespaceConstraintResult() = %t, %t, want a namespace mismatch", checked, matched)
	}
}

func TestMatchSignatureCertAuthorityRejectsAForgedCertificate(t *testing.T) {
	ca := newSigner(t)
	cert := issue(t, ca, "alice@example.com")
	cert.ValidPrincipals = []string{"mallory@example.com"}

	f := parseLines(t, "* cert-authority "+keyLine(ca.PublicKey()))
	entry, _, err := f.MatchSignature(
		testSignature(cert, "git"), "mallory@example.com", at(t, "2026-06-01"), NamespaceChecked,
	)
	if entry != nil || err == nil || !strings.Contains(err.Error(), "certificate signature") {
		t.Errorf("MatchSignature() = %v, %v, want a certificate signature error", entry, err)
	}
}

// OpenSSH after 10.6 refuses a CA signature with the legacy ssh-rsa SHA-1
// algorithm when a cert-authority entry matches.
func TestMatchSignatureCertAuthorityRejectsSHA1RSASignatures(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCA, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	f := parseLines(t, "* cert-authority "+keyLine(rsaCA.PublicKey()))
	for _, algorithm := range []string{ssh.KeyAlgoRSA, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512} {
		t.Run(algorithm, func(t *testing.T) {
			ca, err := ssh.NewSignerWithAlgorithms(rsaCA.(ssh.AlgorithmSigner), []string{algorithm})
			if err != nil {
				t.Fatal(err)
			}
			cert := issue(t, ca, "alice@example.com")
			if cert.Signature.Format != algorithm {
				t.Fatalf("signature format = %q, want %q", cert.Signature.Format, algorithm)
			}
			entry, _, err := f.MatchSignature(
				testSignature(cert, "git"), "alice@example.com", at(t, "2026-06-01"), NamespaceChecked,
			)
			principals := f.Entries[0].CertificatePrincipals(cert)
			if algorithm != ssh.KeyAlgoRSA {
				if entry == nil || err != nil || len(principals) != 1 {
					t.Errorf("MatchSignature() = %v, %v and CertificatePrincipals() = %q, want a match",
						entry, err, principals)
				}
				return
			}
			const want = `certificate not authorized: certificate signed with disallowed algorithm "ssh-rsa"`
			if entry != nil || err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("MatchSignature() = %v, %v, want an error containing %q", entry, err, want)
			}
			if principals != nil {
				t.Errorf("CertificatePrincipals() = %q, want nil", principals)
			}
		})
	}
}

func TestCriticalOptionsApplyOnlyWhenTrustingTheCA(t *testing.T) {
	ca := newSigner(t)
	for _, tt := range []struct {
		name, value string
		allowed     bool
	}{
		{"verify-required", "", true},
		{"verify-required", "yes", false},
		{"force-command", "true", false},
		{"source-address", "192.0.2.1", false},
		{"unknown", "", false},
	} {
		t.Run(tt.name+" "+tt.value, func(t *testing.T) {
			cert := issue(t, ca, "alice")
			cert.CriticalOptions = map[string]string{tt.name: tt.value}
			cert.Extensions = map[string]string{"example": "ok"}
			if err := sshtest.SignCert(cert, ca); err != nil {
				t.Fatal(err)
			}
			f := parseLines(t, "* cert-authority "+keyLine(ca.PublicKey()), "alice "+keyLine(cert))
			want := &f.Entries[1]
			if tt.allowed {
				want = &f.Entries[0]
			}
			got, _, err := f.MatchSignature(
				testSignature(cert, "file"), "alice", at(t, "2026-06-01"), NamespaceChecked,
			)
			if err != nil || got != want {
				t.Errorf("MatchSignature() = %v, %v, want line %d", got, err, want.Line)
			}
			if names := f.Entries[0].CertificatePrincipals(cert); (len(names) != 0) != tt.allowed {
				t.Errorf("CertificatePrincipals() = %q, want allowed = %v", names, tt.allowed)
			}
		})
	}
}

func TestCertificatePrincipals(t *testing.T) {
	ca := newSigner(t)
	cert := issue(t, ca, "alice@example.com", "bob@example.com", "carol@example.org")
	f := parseLines(t,
		"*@example.com,!bob@example.com cert-authority "+keyLine(ca.PublicKey()),
		"*@example.com "+keyLine(cert),
		"bob*,*,!carol* cert-authority "+keyLine(ca.PublicKey()),
	)

	if got := f.Entries[0].CertificatePrincipals(cert); !slices.Equal(got, []string{"alice@example.com"}) {
		t.Errorf("CertificatePrincipals() = %q, want [alice@example.com]", got)
	}
	if got := f.Entries[0].CertificatePrincipals(cert.Key); got != nil {
		t.Errorf("CertificatePrincipals(plain key) = %q, want nil", got)
	}
	if got := f.Entries[1].CertificatePrincipals(cert); got != nil {
		t.Errorf("CertificatePrincipals() = %q, want nil for a plain entry", got)
	}
	want := []string{"alice@example.com", "bob@example.com"}
	if got := f.Entries[2].CertificatePrincipals(cert); !slices.Equal(got, want) {
		t.Errorf("CertificatePrincipals() = %q, want %q in certificate order", got, want)
	}
}

func TestMatchSignatureFindsNoEntryForAMislabelledKey(t *testing.T) {
	ca, pk := newSigner(t), newSigner(t).PublicKey()
	cert := issue(t, ca, "alice")
	f := parseLines(t, "alice "+keyLine(pk), "alice cert-authority "+keyLine(ca.PublicKey()))
	for name, key := range map[string]ssh.PublicKey{
		"plain key":          &agent.Key{Format: ssh.KeyAlgoECDSA256, Blob: pk.Marshal()},
		"certificate":        &agent.Key{Format: ssh.CertAlgoRSAv01, Blob: cert.Marshal()},
		"custom plain key":   sshtest.CustomKey{PublicKey: pk, KeyType: ssh.KeyAlgoECDSA256},
		"custom certificate": sshtest.CustomKey{PublicKey: cert, KeyType: ssh.CertAlgoRSAv01},
	} {
		got, _, err := f.MatchSignature(testSignature(key, "file"), "alice", at(t, "2026-06-01"), NamespaceChecked)
		if got != nil || err != nil {
			t.Errorf("MatchSignature(%s) = %v, %v, want no match", name, got, err)
		}
	}
}

type countedCertificateKey struct {
	ssh.PublicKey
	marshalCalls int
}

func (k *countedCertificateKey) Marshal() []byte {
	k.marshalCalls++
	return k.PublicKey.Marshal()
}

func TestLookupPrincipalsParsesCertificateOnceForUnrelatedCAs(t *testing.T) {
	pk := &countedCertificateKey{PublicKey: issue(t, newSigner(t), "alice@example.com")}
	f := parseLines(t,
		"* cert-authority "+keyLine(newSigner(t).PublicKey()),
		"* cert-authority "+keyLine(newSigner(t).PublicKey()),
		"* cert-authority "+keyLine(newSigner(t).PublicKey()),
	)
	names, err := f.LookupPrincipals(pk, at(t, "2026-06-01"))
	if names != nil || err == nil || !strings.Contains(err.Error(), "no allowed signers entry") {
		t.Fatalf("LookupPrincipals() = %q, %v, want no match", names, err)
	}
	if pk.marshalCalls != 1 {
		t.Errorf("certificate encoding read %d times, want once", pk.marshalCalls)
	}
}

func TestLookupPrincipalsEncodesCertificateOnceForDirectEntries(t *testing.T) {
	cert := issue(t, newSigner(t), "alice@example.com")
	pk := &countedCertificateKey{PublicKey: cert}
	f := parseLines(t,
		"* "+keyLine(newSigner(t).PublicKey()),
		"* "+keyLine(newSigner(t).PublicKey()),
		"alice "+keyLine(cert),
	)
	names, err := f.LookupPrincipals(pk, at(t, "2026-06-01"))
	if err != nil || !slices.Equal(names, []string{"alice"}) {
		t.Fatalf("LookupPrincipals() = %q, %v, want alice from the third entry", names, err)
	}
	if pk.marshalCalls != 1 {
		t.Errorf("certificate encoding read %d times, want once", pk.marshalCalls)
	}
}

func TestCertificatePrincipalsMatchAfterAnEmptyPattern(t *testing.T) {
	ca := newSigner(t)
	cert := issue(t, ca, "alice@example.com", "bob@example.com")
	f := parseLines(t, "bob@example.com,,alice@example.com cert-authority "+keyLine(ca.PublicKey()))

	if got := f.Entries[0].CertificatePrincipals(cert); !slices.Equal(got, cert.ValidPrincipals) {
		t.Errorf("CertificatePrincipals() = %q, want %q", got, cert.ValidPrincipals)
	}
	f = parseLines(t, ",alice@example.com cert-authority "+keyLine(ca.PublicKey()))
	if entry, _, err := f.MatchSignature(
		testSignature(cert, "git"), "", at(t, "2026-06-01"), NamespaceChecked,
	); entry == nil || err != nil {
		t.Errorf("MatchSignature() = %v, %v, want a match", entry, err)
	}
}

func TestCertificatePrincipalsOmitUnlistableNames(t *testing.T) {
	ca := newSigner(t)
	cert := issue(t, ca, "Smith, Alice", "bob\ncarol", "dave\x7f", "", "eve")
	f := parseLines(t, "* cert-authority "+keyLine(ca.PublicKey()))
	if got := f.Entries[0].CertificatePrincipals(cert); !slices.Equal(got, []string{"eve"}) {
		t.Errorf("CertificatePrincipals() = %q, want [eve]", got)
	}
	now := at(t, "2026-06-01")
	if entry, _, err := f.MatchSignature(
		testSignature(cert, "git"), "Smith, Alice", now, NamespaceChecked,
	); entry == nil || err != nil {
		t.Errorf("MatchSignature() = %v, %v, want an explicit match", entry, err)
	}
	f = parseLines(t, "Smith* cert-authority "+keyLine(ca.PublicKey()),
		"eve cert-authority "+keyLine(ca.PublicKey()))
	if entry, _, err := f.MatchSignature(
		testSignature(cert, "git"), "", now, NamespaceChecked,
	); entry != &f.Entries[1] || err != nil {
		t.Errorf("MatchSignature() = %v, %v, want the second entry", entry, err)
	}
}

// Changing a certificate obtained from the parsed key must not authorize
// another principal under the CA's original signature.
func TestMatchSignatureIgnoresChangesToACertificateCopy(t *testing.T) {
	ca := newSigner(t)
	pk, err := sshsig.ParsePublicKey(strings.Fields(keyLine(issue(t, ca, "alice@example.com")))[1])
	if err != nil {
		t.Fatalf("ParsePublicKey() error = %v", err)
	}
	cert, err := sshsig.CertificateDetails(pk)
	if err != nil {
		t.Fatalf("CertificateDetails() error = %v", err)
	}
	cert.ValidPrincipals = []string{"mallory@example.com"}

	f := parseLines(t, "* cert-authority "+keyLine(ca.PublicKey()))
	if entry, _, err := f.MatchSignature(
		testSignature(pk, "git"), "mallory@example.com", at(t, "2026-06-01"), NamespaceChecked,
	); entry != nil {
		t.Errorf("MatchSignature() = %v, %v, want mallory not authorized", entry, err)
	}
	if entry, _, err := f.MatchSignature(
		testSignature(pk, "git"), "alice@example.com", at(t, "2026-06-01"), NamespaceChecked,
	); entry == nil {
		t.Errorf("MatchSignature() = nil, %v, want alice authorized", err)
	}
}

// OpenSSH cannot parse a principal with a NUL byte before its end.
func TestMatchSignatureRejectsAConcreteCertificateWithANULPrincipal(t *testing.T) {
	ca := newSigner(t)
	cert := issue(t, ca, "alice@example.com\x00x")
	f := parseLines(t, "* cert-authority "+keyLine(ca.PublicKey()))
	entry, _, err := f.MatchSignature(
		testSignature(cert, "git"), "alice@example.com", at(t, "2026-06-01"), NamespaceChecked,
	)
	if entry != nil || err == nil || !strings.Contains(err.Error(), "NUL byte") {
		t.Errorf("MatchSignature() = %v, %v, want a NUL byte error", entry, err)
	}
}

// Only a caller can supply such a certificate, as parsing refuses it.
func TestMatchingRejectsAnIncompleteCertificate(t *testing.T) {
	ca := newSigner(t)
	noKey, noCA := issue(t, ca, "alice"), issue(t, ca, "alice")
	noKey.Key = nil
	noCA.SignatureKey = nil
	dsaKey, certKey := issue(t, ca, "alice"), issue(t, ca, "alice")
	dsa, err := sshtest.NewDSASigner()
	if err != nil {
		t.Fatal(err)
	}
	dsaKey.Key = dsa.PublicKey()
	certKey.Key = issue(t, ca, "alice")
	nilAgentKey, nilAgentCA := issue(t, ca, "alice"), issue(t, ca, "alice")
	nilAgentKey.Key = (*agent.Key)(nil)
	nilAgentCA.SignatureKey = (*agent.Key)(nil)
	f := parseLines(t, "alice "+testKey, "alice cert-authority "+keyLine(ca.PublicKey()))
	now := at(t, "2026-06-01")
	for name, cert := range map[string]ssh.PublicKey{
		"nil *ssh.Certificate":    (*ssh.Certificate)(nil),
		"nil *sshsig.Certificate": (*sshsig.Certificate)(nil),
		"no key":                  noKey,
		"no CA key":               noCA,
		"DSA key":                 dsaKey,
		"certificate as key":      certKey,
		"nil *agent.Key":          (*agent.Key)(nil),
		"nil *agent.Key as key":   nilAgentKey,
		"nil *agent.Key as CA":    nilAgentCA,
	} {
		t.Run(name, func(t *testing.T) {
			if entry, _, err := f.MatchSignature(
				testSignature(cert, "git"), "alice", now, NamespaceChecked,
			); entry != nil || err == nil {
				t.Errorf("MatchSignature() = %v, %v, want an error", entry, err)
			}
			if names, err := f.LookupPrincipals(cert, now); names != nil || err == nil {
				t.Errorf("LookupPrincipals() = %q, %v, want an error", names, err)
			}
		})
	}
}

// OpenSSH 10.7 accepts this software certificate with an Ed25519 subject
// and a P-256 security key CA. The WebAuthn signature requires the extended
// certificate parser even though x/crypto recognizes both keys.
const goldenWebAuthnCA = "ssh-ed25519-cert-v01@openssh.com " +
	"AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAF3RoaXMgaXMgYSB0ZX" +
	"N0aW5nIG5vbmNlAAAAIBq7rBDZ3kchHvtVvVURwnh7qt1xfOT/g8WRB5F/wDJ8AAAAAAAA" +
	"AAEAAAABAAAABHRlc3QAAAAJAAAABWFsaWNlAAAAAAAAAAD//////////wAAAAAAAAAAAA" +
	"AAAAAAAIYAAAAic2stZWNkc2Etc2hhMi1uaXN0cDI1NkBvcGVuc3NoLmNvbQAAAAhuaXN0" +
	"cDI1NgAAAEEEAFH0NKmQqoml9cMWg4C7d6lcyaSBNYSvRZaJna/mYnsHOlV/FVypQyz5Dc" +
	"htT5AE9Hp8nmS5+l76JsZqnUeYoAAAAAtleGFtcGxlLm9yZwAAAogAAAArd2ViYXV0aG4t" +
	"c2stZWNkc2Etc2hhMi1uaXN0cDI1NkBvcGVuc3NoLmNvbQAAAEoAAAAhAKAazD3e12FMSm" +
	"JP6lXVXSpxZKKeFXOOaPOmP4dE8VC1AAAAIQDWqwDm4A8E9oR/eOPRaQ6/EE+qT4xI6vEQ" +
	"jCmmv3Oi1gUAAAAJAAAAE2h0dHBzOi8vZXhhbXBsZS5vcmcAAAHneyJ0eXBlIjoid2ViYX" +
	"V0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiQUFBQUlITnphQzFsWkRJMU5URTVMV05sY25RdGRq" +
	"QXhRRzl3Wlc1emMyZ3VZMjl0QUFBQUYzUm9hWE1nYVhNZ1lTQjBaWE4wYVc1bklHNXZibU" +
	"5sQUFBQUlCcTdyQkRaM2tjaEh2dFZ2VlVSd25oN3F0MXhmT1RfZzhXUkI1Rl93REo4QUFB" +
	"QUFBQUFBQUVBQUFBQkFBQUFCSFJsYzNRQUFBQUpBQUFBQldGc2FXTmxBQUFBQUFBQUFBRF" +
	"9fX19fX19fX193QUFBQUFBQUFBQUFBQUFBQUFBQUlZQUFBQWljMnN0WldOa2MyRXRjMmho" +
	"TWkxdWFYTjBjREkxTmtCdmNHVnVjM05vTG1OdmJRQUFBQWh1YVhOMGNESTFOZ0FBQUVFRU" +
	"FGSDBOS21RcW9tbDljTVdnNEM3ZDZsY3lhU0JOWVN2UlphSm5hX21ZbnNIT2xWX0ZWeXBR" +
	"eXo1RGNodFQ1QUU5SHA4bm1TNS1sNzZKc1pxblVlWW9BQUFBQXRsZUdGdGNHeGxMbTl5Wn" +
	"ciLCJvcmlnaW4iOiJodHRwczovL2V4YW1wbGUub3JnIiwiY3Jvc3NPcmlnaW4iOmZhbHNl" +
	"fQAAAAA="

func TestWebAuthnCA(t *testing.T) {
	pk, err := sshsig.ParsePublicKeyLine(goldenWebAuthnCA)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := sshsig.CertificateDetails(pk)
	if err != nil {
		t.Fatal(err)
	}
	if cert == nil || cert.Signature.Format != "webauthn-"+ssh.KeyAlgoSKECDSA256 {
		t.Fatal("expected a certificate with a WebAuthn signature")
	}
	ca := "* cert-authority " + keyLine(cert.SignatureKey)
	// OpenSSH permits only the plain WebAuthn signature name for a CA.
	for _, tt := range []struct {
		format   string
		wantLine int
	}{
		{"webauthn-" + ssh.KeyAlgoSKECDSA256, 1},
		{"webauthn-" + ssh.CertAlgoSKECDSA256v01, 2},
	} {
		t.Run(tt.format, func(t *testing.T) {
			cert.Signature.Format = tt.format
			if err := sshsig.CertificateSignatureValid(cert); err != nil {
				t.Fatal(err)
			}
			f := parseLines(t, ca, "alice "+keyLine(cert))
			got, _, err := f.MatchSignature(
				testSignature(cert, "file"), "alice", at(t, "2026-06-01"), NamespaceChecked,
			)
			if err != nil || got == nil || got.Line != tt.wantLine {
				t.Errorf("MatchSignature() = %v, %v, want line %d", got, err, tt.wantLine)
			}
		})
	}
}
