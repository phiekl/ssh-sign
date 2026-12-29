// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package flow

import (
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"pxy.se/go/ssh-sign/internal/sshtest"
	"pxy.se/go/ssh-sign/pkg/sshsig"
)

func findPrincipals(armored, allowed string) ([]string, error) {
	return FindPrincipals(&FindPrincipalsOpts{
		AllowedSignersFiles: []NamedBytes{{Data: []byte(allowed + "\n")}},
		SignatureFile:       strings.NewReader(armored),
		Timestamp:           time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
	})
}

func TestFindPrincipals(t *testing.T) {
	s := sign(t, "git")
	other := sign(t, "git")
	for _, tt := range []struct {
		name, allowed, wantErr string
		want                   []string
	}{
		{name: "list", allowed: "alice,*@example.com " + s.keyLine, want: []string{"alice", "*@example.com"}},
		{name: "empty pattern", allowed: "alice,,bob " + s.keyLine, want: []string{"alice"}},
		{name: "first entry", allowed: "carol " + other.keyLine + "\nalice " + s.keyLine + "\nbob " + s.keyLine,
			want: []string{"alice"}},
		{name: "namespace ignored", allowed: `alice namespaces="file" ` + s.keyLine, want: []string{"alice"}},
		{name: "expired entry skipped",
			allowed: `alice valid-before="20250101Z" ` + s.keyLine + "\nbob " + s.keyLine, want: []string{"bob"}},
		{name: "expired", allowed: `alice valid-before="20250101Z" ` + s.keyLine, wantErr: "expired"},
		{name: "unlisted", allowed: "alice " + other.keyLine, wantErr: "no allowed signers entry matches this signing key"},
		{name: "leading empty pattern", allowed: ",alice " + s.keyLine, wantErr: "no usable identities"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := findPrincipals(s.armored, tt.allowed)
			if !slices.Equal(got, tt.want) {
				t.Errorf("FindPrincipals() = %q, want %q", got, tt.want)
			}
			if (err != nil) != (tt.wantErr != "") || err != nil && !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("FindPrincipals() error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

// A line break in a certificate principal must not add a line of output.
func TestFindPrincipalsOmitsControlCharacters(t *testing.T) {
	newSigner := func() ssh.Signer {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	ca, key := newSigner(), newSigner()
	cert := &ssh.Certificate{
		Key: key.PublicKey(), CertType: ssh.UserCert, ValidBefore: ssh.CertTimeInfinity,
		ValidPrincipals: []string{"mallory\nalice", "bob"},
	}
	if err := sshtest.SignCert(cert, ca); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewCertSigner(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(strings.NewReader(testData), signer, sshsig.HashSHA512, "git")
	if err != nil {
		t.Fatal(err)
	}
	got, err := findPrincipals(string(sshsig.Armor(sig)),
		"* cert-authority "+string(ssh.MarshalAuthorizedKey(ca.PublicKey())))
	if err != nil || !slices.Equal(got, []string{"bob"}) {
		t.Errorf("FindPrincipals() = %q, %v, want only bob", got, err)
	}
}

// Only ASCII control characters make a certificate principal unusable, so an
// entry chosen for another name must still report it.
func TestFindPrincipalsKeepsTheNameThatMatchedTheEntry(t *testing.T) {
	s := signWithPrincipals(t, 0, ssh.CertTimeInfinity, "alice\u0085smith", "bob")
	got, err := findPrincipals(s.armored, "charlie,,a* cert-authority "+s.caLine+"\nbob cert-authority "+s.caLine)
	if err != nil || !slices.Equal(got, []string{"alice\u0085smith"}) {
		t.Errorf("FindPrincipals() = %q, %v, want the first certificate principal", got, err)
	}
}
