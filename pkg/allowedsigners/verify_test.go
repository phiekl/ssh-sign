// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package allowedsigners

import (
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"pxy.se/go/ssh-sign/internal/sshtest"
	"pxy.se/go/ssh-sign/pkg/sshsig"
)

// otherKey is a valid ssh-ed25519 key that differs from testKey.
const otherKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH+xLwvXBGWKOTvJcDkfLmZOaTRUwbHqPTLjxlKcVsRR"

// at parses a YYYY-MM-DD date as a UTC instant.
func at(t *testing.T, date string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.DateOnly, date)
	if err != nil {
		t.Fatalf("parsing %q: %v", date, err)
	}
	return parsed
}

// testSignature supplies the fields MatchSignature checks for non-FIDO keys.
func testSignature(key ssh.PublicKey, ns string) *sshsig.Signature {
	return &sshsig.Signature{PublicKey: key, Namespace: ns, Signature: &ssh.Signature{}}
}

func TestMatchSignatureWithoutConstraints(t *testing.T) {
	f := parseLines(t, "alice@example.com "+testKey)
	key := f.Entries[0].PublicKey

	t.Run("no principal requested", func(t *testing.T) {
		entry, _, err := f.MatchSignature(testSignature(key, "git"), "", time.Now(), NamespaceChecked)
		if err != nil || entry == nil {
			t.Fatalf("MatchSignature() = %v, %v, want an entry", entry, err)
		}
	})

	t.Run("matching principal", func(t *testing.T) {
		entry, _, err := f.MatchSignature(
			testSignature(key, "git"), "alice@example.com", time.Now(), NamespaceChecked,
		)
		if err != nil || entry == nil {
			t.Fatalf("MatchSignature() = %v, %v, want an entry", entry, err)
		}
	})

	t.Run("other principal is not an error", func(t *testing.T) {
		entry, _, err := f.MatchSignature(
			testSignature(key, "git"), "bob@example.com", time.Now(), NamespaceChecked,
		)
		if err != nil {
			t.Fatalf("MatchSignature() error = %v, want nil", err)
		}
		if entry != nil {
			t.Error("MatchSignature() matched a principal that is not listed")
		}
	})
}

func TestMatchSignatureRejectsAnUnlistedKey(t *testing.T) {
	f := parseLines(t, "alice@example.com "+testKey)
	other := parseLines(t, "alice@example.com "+otherKey)

	entry, _, err := f.MatchSignature(
		testSignature(other.Entries[0].PublicKey, "git"), "alice@example.com", time.Now(), NamespaceChecked,
	)
	if err != nil {
		t.Fatalf("MatchSignature() error = %v, want nil", err)
	}
	if entry != nil {
		t.Error("MatchSignature() matched an entry holding a different key")
	}
}

func TestMatchSignatureNamespaceConstraint(t *testing.T) {
	f := parseLines(t, `alice@example.com namespaces="git,email" `+testKey)
	key := f.Entries[0].PublicKey

	if entry, _, err := f.MatchSignature(
		testSignature(key, "email"), "", time.Now(), NamespaceChecked,
	); err != nil || entry == nil {
		t.Fatalf("MatchSignature() = %v, %v, want an entry for an allowed namespace", entry, err)
	}

	entry, _, err := f.MatchSignature(testSignature(key, "file"), "", time.Now(), NamespaceChecked)
	if entry != nil {
		t.Error("MatchSignature() matched a namespace outside the constraint")
	}
	if err == nil || !strings.Contains(err.Error(), "namespace mismatch") {
		t.Errorf("MatchSignature() error = %v, want a namespace mismatch", err)
	}
}

func TestLookupPrincipals(t *testing.T) {
	f := parseLines(t,
		`alice@example.com namespaces="email",valid-before="20260201Z" `+testKey,
	)
	key := f.Entries[0].PublicKey

	names, err := f.LookupPrincipals(key, at(t, "2026-01-15"))
	if err != nil || !slices.Equal(names, []string{"alice@example.com"}) {
		t.Fatalf("LookupPrincipals() = %q, %v, want alice@example.com", names, err)
	}

	names, err = f.LookupPrincipals(key, at(t, "2026-02-02"))
	if names != nil || err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("LookupPrincipals() = %q, %v, want an expiry error", names, err)
	}
}

func TestMatchSignatureRequiresFIDOFlags(t *testing.T) {
	for _, tt := range []struct {
		name, armored, wantErr string
	}{
		{"no touch", sshtest.SKNoTouch, "user presence required"},
		{"touch only", sshtest.SKTouched, "user verification required"},
		{"both flags", sshtest.SKVerified, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sig, err := sshsig.SignatureRead(strings.NewReader(tt.armored))
			if err != nil {
				t.Fatal(err)
			}
			f := parseLines(t, "alice touch-required,verify-required "+keyLine(sig.PublicKey))
			now := time.Now()
			names, err := f.LookupPrincipals(sig.PublicKey, now)
			if err != nil || !slices.Equal(names, []string{"alice"}) {
				t.Fatalf("LookupPrincipals() = %q, %v, want alice", names, err)
			}
			for _, mode := range []NamespaceMode{NamespaceChecked, NamespaceIgnored, NamespacePreferred} {
				entry, _, err := f.MatchSignature(sig, "alice", now, mode)
				if tt.wantErr == "" {
					if err != nil || entry == nil {
						t.Errorf("mode %d matched %v, %v, want an entry", mode, entry, err)
					}
				} else if entry != nil || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("mode %d matched %v, %v, want %q", mode, entry, err, tt.wantErr)
				}
			}
		})
	}
}

func TestMatchSignatureValidityWindow(t *testing.T) {
	f := parseLines(t,
		`alice@example.com valid-after="20260101Z",valid-before="20260201Z" `+testKey,
	)
	key := f.Entries[0].PublicKey

	tests := []struct {
		name    string
		when    string
		wantErr string
	}{
		{name: "inside the window", when: "2026-01-15"},
		{name: "before the window", when: "2025-12-31", wantErr: "not yet valid"},
		{name: "after the window", when: "2026-02-02", wantErr: "expired"},
		// The bounds themselves are inclusive, matching ssh-keygen.
		{name: "on valid-after", when: "2026-01-01"},
		{name: "on valid-before", when: "2026-02-01"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry, _, err := f.MatchSignature(
				testSignature(key, "git"), "", at(t, tt.when), NamespaceChecked,
			)
			if tt.wantErr == "" {
				if err != nil || entry == nil {
					t.Fatalf("MatchSignature() = %v, %v, want an entry", entry, err)
				}
				return
			}
			if entry != nil {
				t.Error("MatchSignature() matched outside the validity window")
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("MatchSignature() error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

// Only the second entry for the key permits the requested namespace.
func TestMatchSignaturePrefersALaterUsableEntry(t *testing.T) {
	f := parseLines(t,
		`alice@example.com namespaces="email" `+testKey,
		`alice@example.com namespaces="git" `+testKey,
	)

	entry, _, err := f.MatchSignature(
		testSignature(f.Entries[0].PublicKey, "git"), "", time.Now(), NamespaceChecked,
	)
	if err != nil {
		t.Fatalf("MatchSignature() error = %v, want nil", err)
	}
	if entry == nil {
		t.Fatal("MatchSignature() did not match, want the second entry")
	}
	if entry.Line != 2 {
		t.Errorf("matched line %d, want 2", entry.Line)
	}
}

func TestMatchSignatureNamespacePreferred(t *testing.T) {
	restrictedFirst := parseLines(t,
		`alice@example.com namespaces="git" `+testKey,
		"alice@example.com "+testKey,
	)
	unrestrictedFirst := parseLines(t,
		"alice@example.com "+testKey,
		`alice@example.com namespaces="git" `+testKey,
	)

	for name, tt := range map[string]struct {
		file     *File
		ns       string
		wantLine int
		want     bool
	}{
		"restricted listed first":  {file: restrictedFirst, ns: "git", wantLine: 1, want: true},
		"restricted listed second": {file: unrestrictedFirst, ns: "git", wantLine: 2, want: true},
		"restriction excludes it":  {file: unrestrictedFirst, ns: "email", wantLine: 1},
	} {
		t.Run(name, func(t *testing.T) {
			key := tt.file.Entries[0].PublicKey
			ent, restricted, err := tt.file.MatchSignature(
				testSignature(key, tt.ns), "", time.Now(), NamespacePreferred,
			)
			if err != nil || ent == nil {
				t.Fatalf("MatchSignature() = %v, %v, want an entry", ent, err)
			}
			if ent.Line != tt.wantLine {
				t.Errorf("matched line %d, want %d", ent.Line, tt.wantLine)
			}
			if restricted != tt.want {
				t.Errorf("restricted = %v, want %v", restricted, tt.want)
			}
		})
	}
}

func TestMatchSignatureNamespacePreferredKeepsTimeConstraints(t *testing.T) {
	f := parseLines(t, `alice@example.com valid-before="20260201Z" `+testKey)
	key := f.Entries[0].PublicKey

	ent, restricted, err := f.MatchSignature(
		testSignature(key, "git"), "", at(t, "2026-02-02"), NamespacePreferred,
	)
	if ent != nil || restricted {
		t.Errorf("MatchSignature() = %v, %v, want no entry", ent, restricted)
	}
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("MatchSignature() error = %v, want an expiry error", err)
	}
}

// When both entries for the key fail, the caller learns why each one failed.
func TestMatchSignatureReportsEveryConstraintFailure(t *testing.T) {
	f := parseLines(t,
		`alice@example.com namespaces="email" `+testKey,
		`alice@example.com valid-before="20200101Z" `+testKey,
	)

	entry, _, err := f.MatchSignature(
		testSignature(f.Entries[0].PublicKey, "git"), "", time.Now(), NamespaceChecked,
	)
	if entry != nil {
		t.Error("MatchSignature() matched an unusable entry")
	}
	if err == nil {
		t.Fatal("MatchSignature() error = nil, want the constraint failures")
	}
	for _, want := range []string{"line=1: namespace mismatch", "line=2: expired"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("MatchSignature() error = %v, want it to contain %q", err, want)
		}
	}
}
