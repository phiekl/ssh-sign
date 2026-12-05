// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package revokedkeys

import (
	"crypto/dsa"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"pxy.se/go/ssh-sign/internal/helper"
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

func newDSASigner(t *testing.T) ssh.Signer {
	t.Helper()
	var key dsa.PrivateKey
	if err := dsa.GenerateParameters(&key.Parameters, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatalf("generating DSA parameters: %v", err)
	}
	if err := dsa.GenerateKey(&key, rand.Reader); err != nil {
		t.Fatalf("generating DSA key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(&key)
	if err != nil {
		t.Fatalf("creating DSA signer: %v", err)
	}
	return signer
}

func keyLine(pk ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
}

func issue(t *testing.T, ca ssh.Signer, pk ssh.PublicKey) *ssh.Certificate {
	t.Helper()
	cert := &ssh.Certificate{
		Key:             pk,
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{"alice@example.com"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatalf("signing certificate: %v", err)
	}
	return cert
}

func parse(t *testing.T, content string) *List {
	t.Helper()
	l, err := ParseSource(strings.NewReader(content), "revoked")
	if err != nil {
		t.Fatalf("ParseSource() error = %v", err)
	}
	return l
}

func TestRevoked(t *testing.T) {
	ca := newSigner(t)
	user := newSigner(t).PublicKey()
	cert := issue(t, ca, user)
	other := newSigner(t).PublicKey()

	tests := []struct {
		name     string
		list     string
		key      ssh.PublicKey
		wantLine int
		wantCA   bool
	}{
		{name: "empty", list: "", key: user},
		{name: "plain key", list: keyLine(user), key: user, wantLine: 1},
		{name: "plain key revokes its certificates", list: keyLine(user), key: cert, wantLine: 1},
		{name: "certificate revokes its plain key", list: keyLine(cert), key: user, wantLine: 1},
		{name: "another certificate of the key",
			list: keyLine(issue(t, newSigner(t), user)), key: cert, wantLine: 1},
		{name: "CA key", list: keyLine(ca.PublicKey()), key: cert, wantLine: 1, wantCA: true},
		{name: "CA key is not revoked as a signer", list: keyLine(user), key: ca.PublicKey()},
		{name: "other key", list: keyLine(other), key: user},
		{
			name:     "comments, blank lines and whitespace",
			list:     "# revoked\n\n \t\n  # indented\n\t " + keyLine(other) + "\n  " + keyLine(user) + "  lost laptop\n",
			key:      user,
			wantLine: 6,
		},
		{name: "CRLF", list: keyLine(other) + "\r\n" + keyLine(user) + "\r\n", key: user, wantLine: 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ca, err := parse(t, tt.list).Revoked(tt.key)
			if err != nil {
				t.Fatalf("Revoked() error = %v", err)
			}
			gotLine := 0
			if got != nil {
				gotLine = got.Line
			}
			if gotLine != tt.wantLine || ca != tt.wantCA {
				t.Errorf("Revoked() = line %d, CA %v, want line %d, CA %v", gotLine, ca, tt.wantLine, tt.wantCA)
			}
			if want := fmt.Sprintf(`file="revoked" line=%d`, tt.wantLine); got != nil && got.Location() != want {
				t.Errorf("Location() = %q", got.Location())
			}
		})
	}
}

// Like ssh-keygen, fail rather than skip a line that might have listed the key.
func TestParseFailsClosed(t *testing.T) {
	user := keyLine(newSigner(t).PublicKey())
	blob := strings.Fields(user)[1]

	tests := map[string]string{
		"garbage":           "garbage\n",
		"garbage after key": user + "\ngarbage\n",
		"type only":         "ssh-ed25519\n",
		"no type":           blob + "\n",
		"type mismatch":     "ssh-rsa " + blob + "\n",
		"options":           "cert-authority " + user + "\n",
		"bad base64":        "ssh-ed25519 not-base64!\n",
		"KRL":               "SSHKRL\n\x00" + strings.Repeat("\x00", 16),
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := ParseSource(strings.NewReader(content), "revoked")
			if err == nil {
				t.Fatal("ParseSource() error = nil, want an error")
			}
			if !strings.HasPrefix(err.Error(), `file="revoked"`) {
				t.Errorf("ParseSource() error = %v, want it to name the line", err)
			}
		})
	}
}

func TestParseRejectsTruncatedKRL(t *testing.T) {
	_, err := Parse(strings.NewReader("SSHKRL\n\x00"))
	if err == nil || !strings.Contains(err.Error(), "KRL") {
		t.Errorf("Parse() error = %v, want a KRL error", err)
	}
}

func TestParseFailsOnAnOverlongLine(t *testing.T) {
	_, err := Parse(strings.NewReader("#\n# " + strings.Repeat("x", helper.MaxLineSize) + "\n"))
	if err == nil || !strings.HasPrefix(err.Error(), "line=2: ") {
		t.Errorf("Parse() error = %v, want it to name line 2", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestParseFailsOnUnreadableInput(t *testing.T) {
	if _, err := Parse(failingReader{}); err == nil {
		t.Error("Parse() error = nil, want an error")
	}
}

func TestAppendKeepsOrderAndSources(t *testing.T) {
	user := newSigner(t).PublicKey()
	l := parse(t, "# first\n")
	second, err := ParseSource(strings.NewReader(keyLine(user)+"\n"), "second")
	if err != nil {
		t.Fatalf("ParseSource() error = %v", err)
	}
	l.Append(second)

	got, _, err := l.Revoked(user)
	if err != nil {
		t.Fatalf("Revoked() error = %v", err)
	}
	if got == nil || got.Source != "second" || got.Line != 1 {
		t.Errorf("Revoked() = %+v, want second line 1", got)
	}
}

// certificateTypedKey has a certificate type but an arbitrary encoding.
type certificateTypedKey struct{ blob []byte }

func (certificateTypedKey) Type() string                        { return ssh.CertAlgoED25519v01 }
func (k certificateTypedKey) Marshal() []byte                   { return k.blob }
func (certificateTypedKey) Verify([]byte, *ssh.Signature) error { return errors.New("not a signer") }

func TestRevokedFailsOnAnUnparseableCertificate(t *testing.T) {
	user := newSigner(t).PublicKey()
	cert := issue(t, newSigner(t), user)
	blob := cert.Marshal()
	l := parse(t, keyLine(user)+"\n")

	key, _, err := l.Revoked(certificateTypedKey{blob[:len(blob)-1]})
	if key != nil || err == nil || !strings.Contains(err.Error(), "certificate is unparseable") {
		t.Errorf("Revoked() = %+v, %v, want a certificate parse error", key, err)
	}
}

// ssh-keygen fails a list with a DSA key, which it no longer reads.
func TestParseRejectsDSAKeys(t *testing.T) {
	dsa := newDSASigner(t)
	signer := newSigner(t)
	dsaLine := ssh.InsecureKeyAlgoDSA + " " + base64.StdEncoding.EncodeToString(dsa.PublicKey().Marshal())
	tests := map[string]struct{ content, want string }{
		"key": {dsaLine, "ssh: unknown key algorithm: ssh-dss"},
		"certificate from a DSA CA": {
			keyLine(issue(t, dsa, signer.PublicKey())),
			`unsupported certificate signature algorithm "ssh-dss"`,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseSource(strings.NewReader(tt.content+"\n"), "revoked"); err == nil ||
				!strings.Contains(err.Error(), tt.want) {
				t.Errorf("ParseSource() error = %v, want %q", err, tt.want)
			}
		})
	}
}

// ssh-keygen skips a line refused for its key length, such as a certificate
// of a small RSA key, but fails the list on a certificate from one. It reads
// the declared type first, and only the blob's type afterwards.
func TestParseSkipsSmallRSACertificateSubjects(t *testing.T) {
	n := new(big.Int).Lsh(big.NewInt(1), 767)
	small, err := ssh.ParsePublicKey(ssh.Marshal(struct {
		Name string
		E, N *big.Int
	}{ssh.KeyAlgoRSA, big.NewInt(65537), n.Add(n, big.NewInt(1))}))
	if err != nil {
		t.Fatal(err)
	}
	ca, other := newSigner(t), newSigner(t)
	blob := strings.Fields(keyLine(issue(t, ca, small)))[1]
	for _, label := range []string{
		ssh.CertAlgoRSAv01, ssh.KeyAlgoRSA, ssh.KeyAlgoED25519,
		ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSASHA512v01,
		"webauthn-sk-ecdsa-sha2-nistp256@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
	} {
		for _, key := range []string{blob, strings.Fields(keyLine(small))[1]} {
			l := parse(t, label+" "+key+"\n"+keyLine(other.PublicKey())+"\n")
			if len(l.Keys) != 1 || l.Keys[0].Line != 2 {
				t.Errorf("%s: Keys = %+v, want only line 2", label, l.Keys)
			}
		}
	}
	if _, err := ParseSource(strings.NewReader("ssh-unknown "+blob+"\n"), "revoked"); err == nil ||
		!strings.Contains(err.Error(), `unknown key type "ssh-unknown"`) {
		t.Errorf("ParseSource(unknown key type) error = %v, want an unknown key type error", err)
	}
	// ssh-keygen reads the subject key before the CA key.
	fromDSA := issue(t, newDSASigner(t), small)
	bothSmall := issue(t, ca, small)
	bothSmall.SignatureKey = small
	for name, cert := range map[string]*ssh.Certificate{"DSA CA": fromDSA, "small CA": bothSmall} {
		if l := parse(t, keyLine(cert)+"\n"); len(l.Keys) != 0 {
			t.Errorf("%s: Keys = %+v, want none", name, l.Keys)
		}
	}

	fromSmallCA := issue(t, ca, other.PublicKey())
	fromSmallCA.SignatureKey = small
	const want = "certificate CA key: RSA key size 768 is below the minimum of 1024"
	if _, err := ParseSource(strings.NewReader(keyLine(fromSmallCA)+"\n"), "revoked"); err == nil ||
		!strings.Contains(err.Error(), want) {
		t.Errorf("ParseSource(certificate from a small CA) error = %v, want %q", err, want)
	}
}

// rsaFields returns an RSA key or certificate blob with raw e and n fields
// after the name and, for a certificate, its nonce. rest follows them.
func rsaFields(name string, cert bool, e, n, rest []byte) []byte {
	blob := ssh.Marshal(struct{ Name string }{name})
	if cert {
		blob = append(blob, ssh.Marshal(struct{ Nonce []byte }{[]byte("nonce")})...)
	}
	blob = append(blob, ssh.Marshal(struct{ E, N []byte }{e, n})...)
	return append(blob, rest...)
}

// ssh-keygen checks an RSA key's length right after decoding e and n, before
// any later field. It refuses a malformed e or n before the length.
func TestParseChecksRSAKeyLengthAfterTheModulus(t *testing.T) {
	small := new(big.Int).Lsh(big.NewInt(1), 767)
	small.Add(small, big.NewInt(1))
	// A leading zero keeps the top bit clear, as in a canonical encoding.
	n := append([]byte{0}, small.Bytes()...)
	e := big.NewInt(65537).Bytes()
	other := newSigner(t)

	cert := issue(t, newSigner(t), newSigner(t).PublicKey())
	var fields struct {
		Name  string
		Nonce []byte
		Key   []byte
		Rest  []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(cert.Marshal(), &fields); err != nil {
		t.Fatal(err)
	}
	// The certificate fields after an Ed25519 subject key, with a bad type.
	certRest := fields.Rest
	badType := append([]byte{}, certRest...)
	badType[8+3] = 3 // serial (8 bytes), then the uint32 type

	tests := map[string]struct {
		label string
		blob  []byte
		skip  bool
	}{
		"key with trailing data":      {ssh.KeyAlgoRSA, rsaFields(ssh.KeyAlgoRSA, false, e, n, []byte("junk")), true},
		"key encoded as rsa-sha2-256": {ssh.KeyAlgoRSA, rsaFields(ssh.KeyAlgoRSASHA256, false, e, n, nil), true},
		"certificate of type 3": {ssh.CertAlgoRSAv01,
			rsaFields(ssh.CertAlgoRSAv01, true, e, n, badType), true},
		"certificate encoded as rsa-sha2-512": {ssh.CertAlgoRSAv01,
			rsaFields(ssh.CertAlgoRSASHA512v01, true, e, n, certRest), true},
		"negative exponent": {ssh.CertAlgoRSAv01,
			rsaFields(ssh.CertAlgoRSAv01, true, []byte{0x81, 0, 1}, n, certRest), false},
		"overlong exponent": {ssh.KeyAlgoRSA,
			rsaFields(ssh.KeyAlgoRSA, false, append(make([]byte, 2049), e...), n, nil), false},
		"negative modulus": {ssh.KeyAlgoRSA, rsaFields(ssh.KeyAlgoRSA, false, e, n[1:], nil), false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			line := tt.label + " " + base64.StdEncoding.EncodeToString(tt.blob)
			l, err := ParseSource(strings.NewReader(line+"\n"+keyLine(other.PublicKey())+"\n"), "revoked")
			if tt.skip && (err != nil || len(l.Keys) != 1 || l.Keys[0].Line != 2) {
				t.Errorf("ParseSource() = %+v, %v, want only line 2", l, err)
			}
			if !tt.skip && err == nil {
				t.Errorf("ParseSource() = %+v, want an error", l)
			}
		})
	}
}
