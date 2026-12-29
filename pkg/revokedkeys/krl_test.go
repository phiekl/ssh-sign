// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package revokedkeys

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"math"
	"math/big"
	"os"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"pxy.se/go/ssh-sign/internal/sshtest"
	"pxy.se/go/ssh-sign/pkg/sshsig"
)

func krlDocument(sections ...[]byte) []byte {
	header := struct {
		Format               uint32
		Version, Date, Flags uint64
		Reserved, Comment    string
	}{Format: 1}
	return bytes.Join(append([][]byte{[]byte(krlMagic), ssh.Marshal(header)}, sections...), nil)
}

func krlRecord(kind byte, data []byte) []byte {
	return ssh.Marshal(struct {
		Kind byte
		Data []byte
	}{kind, data})
}

func krlCertRecord(subsections ...[]byte) []byte {
	header := ssh.Marshal(struct{ CA, Reserved []byte }{})
	return krlRecord(krlCertificates, bytes.Join(append([][]byte{header}, subsections...), nil))
}

func TestKRLSerialEncodings(t *testing.T) {
	data := krlDocument(krlCertRecord(
		krlRecord(krlSerialList, ssh.Marshal(struct{ First, Second uint64 }{1, 100})),
		krlRecord(krlSerialRange, ssh.Marshal(krlRange{50, 60})),
		krlRecord(krlSerialBitmap, ssh.Marshal(krlBitmap{1000, []byte{0x01, 0x82}})),
		krlRecord(krlKeyID, ssh.Marshal(struct{ ID string }{"retired"})),
	))
	l := parse(t, string(data))
	for _, tt := range []struct {
		serial uint64
		id     string
		want   bool
	}{
		{1, "", true}, {2, "", false}, {100, "", true},
		{49, "", false}, {50, "", true}, {60, "", true}, {61, "", false},
		{999, "", false}, {1000, "", false}, {1001, "", true},
		{1007, "", true}, {1008, "", true}, {1009, "", false},
		{0, "retired", true}, {0, "", false},
	} {
		cert := &ssh.Certificate{Serial: tt.serial, KeyId: tt.id}
		if got := l.krls[0].list.revokedCertificate(cert, []byte("any CA")); got != tt.want {
			t.Errorf("serial %d, key ID %q: revoked = %v, want %v", tt.serial, tt.id, got, tt.want)
		}
	}
}

func TestKRLSectionErrors(t *testing.T) {
	extension := func(critical bool) []byte {
		return ssh.Marshal(struct {
			Name     string
			Critical bool
			Data     []byte
		}{"test@example.test", critical, nil})
	}
	for _, tt := range []struct {
		name    string
		section []byte
	}{
		{"unknown", krlRecord(99, nil)},
		{"signed", krlRecord(krlSignature, nil)},
		{"critical extension", krlRecord(krlExtension, extension(true))},
		{"critical certificate extension", krlCertRecord(krlRecord(krlCertExtension, extension(true)))},
		{"short fingerprint", krlRecord(krlSHA256, ssh.Marshal(struct{ Hash []byte }{[]byte{1}}))},
		{"truncated serial list", krlCertRecord(krlRecord(krlSerialList, []byte{1}))},
		{"inverted serial range", krlCertRecord(krlRecord(krlSerialRange, ssh.Marshal(krlRange{10, 9})))},
		{"overflowing bitmap", krlCertRecord(krlRecord(krlSerialBitmap, ssh.Marshal(krlBitmap{math.MaxUint64, []byte{2}})))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse(bytes.NewReader(krlDocument(tt.section))); err == nil {
				t.Fatal("Parse accepted an invalid or unsupported KRL section")
			}
		})
	}
	optional := krlDocument(krlRecord(krlExtension, extension(false)),
		krlCertRecord(krlRecord(krlCertExtension, extension(false))))
	if _, err := Parse(bytes.NewReader(optional)); err != nil {
		t.Errorf("Parse rejected optional extensions: %v", err)
	}
}

func TestAppendOrdersTextAndBinaryRevocations(t *testing.T) {
	key := newSigner(t).PublicKey()
	data := krlDocument(krlRecord(krlExplicitKeys, ssh.Marshal(struct{ Key []byte }{key.Marshal()})))
	binary, err := ParseSource(bytes.NewReader(data), "revoked.krl")
	if err != nil {
		t.Fatal(err)
	}
	text, err := ParseSource(strings.NewReader(keyLine(key)), "revoked.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]*List{{binary, text}, {text, binary}} {
		var combined List
		combined.Append(pair[0])
		combined.Append(pair[1])
		want, _, _ := pair[0].Revoked(key)
		got, _, _ := combined.Revoked(key)
		if got == nil || got.Location() != want.Location() {
			t.Errorf("Revoked() = %+v, want %s", got, want.Location())
		}
	}
}

// OpenSSH reads the bitmap as a bignum of at most 2048 bytes, plus a zero.
func TestKRLSerialBitmapSizeLimit(t *testing.T) {
	bitmap := func(size int, first byte) []byte {
		bits := make([]byte, size)
		bits[0], bits[size-1] = first, 1
		return krlDocument(krlCertRecord(krlRecord(krlSerialBitmap, ssh.Marshal(krlBitmap{1000, bits}))))
	}
	for _, tt := range []struct {
		name    string
		data    []byte
		wantErr string
	}{
		{name: "2048 bytes", data: bitmap(2048, 1)},
		{name: "2049 bytes with a leading zero", data: bitmap(2049, 0)},
		{name: "2049 bytes", data: bitmap(2049, 1), wantErr: "serial bitmap exceeds 2048 bytes"},
		{name: "2050 bytes with a leading zero", data: bitmap(2050, 0),
			wantErr: "serial bitmap exceeds 2048 bytes"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(bytes.NewReader(tt.data))
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("Parse() error = %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Parse() error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestKRLExplicitKeysAllowUnknownAlgorithms(t *testing.T) {
	revoked := newSigner(t).PublicKey()
	unknown := ssh.Marshal(struct{ Name, Key string }{"ssh-future@example.test", "opaque key data"})
	section := ssh.Marshal(struct{ Unknown, Revoked []byte }{unknown, revoked.Marshal()})
	l := parse(t, string(krlDocument(krlRecord(krlExplicitKeys, section))))
	if key, _, err := l.Revoked(revoked); key == nil || err != nil {
		t.Errorf("Revoked(listed key) = %v, %v, want a match", key, err)
	}
	if key, _, err := l.Revoked(newSigner(t).PublicKey()); key != nil || err != nil {
		t.Errorf("Revoked(unlisted key) = %v, %v, want no match", key, err)
	}
}

func TestKRLCAKeyErrorsOmitBase64(t *testing.T) {
	blob := ssh.Marshal(struct{ Name, Key string }{"ssh-ed25519", "short"})
	data := krlDocument(krlRecord(krlCertificates, ssh.Marshal(struct{ CA, Reserved []byte }{CA: blob})))
	_, err := Parse(bytes.NewReader(data))
	if err == nil || !strings.Contains(err.Error(), "invalid KRL public key: ") {
		t.Fatalf("Parse() error = %v, want an invalid KRL public key", err)
	}
	if encoded := base64.StdEncoding.EncodeToString(blob); strings.Contains(err.Error(), encoded[:16]) {
		t.Errorf("Parse() error = %v, want it without the base64 key", err)
	}
}

func TestParseBytesReadsKRLInPlace(t *testing.T) {
	const size = 8 << 20
	padding := ssh.Marshal(struct {
		Name     string
		Critical bool
		Data     []byte
	}{"padding@example.test", false, make([]byte, size)})
	data := krlDocument(krlRecord(krlExtension, padding))

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := ParseBytes(data, "")
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("ParseBytes() error = %v", err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > size/2 {
		t.Errorf("ParseBytes() allocated %d bytes for a %d byte KRL", allocated, len(data))
	}
}

func TestParseBytesDoesNotRetainInput(t *testing.T) {
	pk := newSigner(t).PublicKey()
	data := krlDocument(krlRecord(krlExplicitKeys, ssh.Marshal(struct{ Key []byte }{pk.Marshal()})))
	list, err := ParseBytes(data, "buffered.krl")
	if err != nil {
		t.Fatal(err)
	}
	clear(data)
	key, _, err := list.Revoked(pk)
	if err != nil || key == nil || key.Source != "buffered.krl" {
		t.Errorf("Revoked() = %v, %v, want a match from buffered.krl", key, err)
	}
}

func TestRevokedFailsOnACertificateWithoutAPlainKey(t *testing.T) {
	ca := newSigner(t)
	nested := issue(t, ca, ca.PublicKey())
	nested.Key = issue(t, ca, ca.PublicKey())
	for name, tt := range map[string]struct {
		pk      ssh.PublicKey
		wantErr string
	}{
		"no key":                  {&ssh.Certificate{}, "certificate has no key"},
		"nil *ssh.Certificate":    {(*ssh.Certificate)(nil), "certificate has no key"},
		"nil *sshsig.Certificate": {(*sshsig.Certificate)(nil), "certificate has no key"},
		"certificate as key":      {nested, "certificate key is a certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			var l List
			if _, _, err := l.Revoked(tt.pk); err == nil || err.Error() != tt.wantErr {
				t.Errorf("Revoked() error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func agentKey(pk ssh.PublicKey) *agent.Key {
	return &agent.Key{Format: pk.Type(), Blob: pk.Marshal()}
}

// A list a Go caller built can hold entries that parsing would refuse. Ignoring
// one could miss a revoked key.
func TestRevokedFailsOnAnInvalidEntry(t *testing.T) {
	ca := newSigner(t)
	pk := newSigner(t).PublicKey()
	nested := issue(t, ca, pk)
	nested.Key = issue(t, ca, pk)
	nulKeyID := issue(t, ca, pk)
	nulKeyID.KeyId = "cert\x00x"
	noCA, noSignature, certCA := issue(t, ca, pk), issue(t, ca, pk), issue(t, ca, pk)
	noCA.SignatureKey = nil
	noSignature.Signature = nil
	certCA.SignatureKey = issue(t, ca, pk)
	nestedAgentKey := issue(t, ca, pk)
	nestedAgentKey.Key = agentKey(issue(t, ca, pk))
	modified, fromDSA := issue(t, ca, pk), issue(t, newDSASigner(t), pk)
	modified.Serial++
	noPoint, err := ssh.NewPublicKey(&ecdsa.PublicKey{Curve: elliptic.P256()})
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		entry   ssh.PublicKey
		wantErr string
	}{
		"nil key":                   {nil, "a public key is required"},
		"nil certificate":           {(*ssh.Certificate)(nil), "certificate has no key"},
		"nil agent key":             {(*agent.Key)(nil), "a public key is required"},
		"ECDSA key without a point": {noPoint, "invalid ECDSA key"},
		"certificate as key":        {nested, "certificate key is a certificate"},
		"NUL byte in the key ID":    {nulKeyID, "certificate key ID contains a NUL byte"},
		"no CA key":                 {noCA, "certificate signature is missing"},
		"no signature":              {noSignature, "certificate signature is missing"},
		"certificate as CA key":     {certCA, "certificate signature key is a certificate"},
		"certificate labelled as a plain key": {
			&agent.Key{Format: pk.Type(), Blob: issue(t, ca, pk).Marshal()},
			`key type "ssh-ed25519" does not match its encoding "ssh-ed25519-cert-v01@openssh.com"`,
		},
		"custom certificate labelled as a plain key": {
			sshtest.CustomKey{PublicKey: issue(t, ca, pk), KeyType: pk.Type()},
			`key type "ssh-ed25519" does not match its encoding "ssh-ed25519-cert-v01@openssh.com"`,
		},
		"agent certificate as key": {
			nestedAgentKey, `unsupported certificate key type "ssh-ed25519-cert-v01@openssh.com"`,
		},
		"DSA key":    {newDSASigner(t).PublicKey(), "ssh: unknown key algorithm: ssh-dss"},
		"DSA CA key": {fromDSA, `unsupported certificate signature algorithm "ssh-dss"`},
		"modified certificate": {
			modified, "certificate signature is invalid: ssh: signature did not verify",
		},
		"modified agent certificate": {
			agentKey(modified), "certificate signature is invalid: ssh: signature did not verify",
		},
	} {
		t.Run(name, func(t *testing.T) {
			invalid := Key{Source: "revoked", Line: 2, PublicKey: tt.entry}
			beforeKRL := &List{Keys: []Key{invalid}}
			beforeKRL.Append(parse(t, string(krlDocument())))
			want := `file="revoked" line=2: invalid revoked key: ` + tt.wantErr
			for _, l := range []*List{{Keys: []Key{invalid}}, beforeKRL} {
				if key, _, err := l.Revoked(pk); key != nil || err == nil || err.Error() != want {
					t.Errorf("Revoked() = %v, %v, want error %q", key, err, want)
				}
			}
			l := List{Keys: []Key{{Source: "revoked", Line: 1, PublicKey: pk}, invalid}}
			if key, _, err := l.Revoked(pk); key == nil || err != nil {
				t.Errorf("Revoked(earlier entry) = %v, %v, want a match", key, err)
			}
		})
	}
}

func TestRevokedReadsEntriesFromGoCallers(t *testing.T) {
	pk := newSigner(t).PublicKey()
	cert := issue(t, newSigner(t), pk)
	for name, entry := range map[string]ssh.PublicKey{
		"certificate":       cert,
		"agent key":         agentKey(pk),
		"agent certificate": agentKey(cert),
	} {
		t.Run(name, func(t *testing.T) {
			l := List{Keys: []Key{{PublicKey: entry}}}
			if key, _, err := l.Revoked(pk); key == nil || err != nil {
				t.Errorf("Revoked(listed key) = %v, %v, want a match", key, err)
			}
			if key, _, err := l.Revoked(newSigner(t).PublicKey()); key != nil || err != nil {
				t.Errorf("Revoked(unlisted key) = %v, %v, want no match", key, err)
			}
		})
	}
}

// ssh.Certificate.SignCert keeps the CA key an agent lists, and x/crypto's own
// agent.Key cannot verify with this type.
func TestRevokedReadsACertificateFromAnMLDSA87AgentCA(t *testing.T) {
	line, err := os.ReadFile("../sshsig/testdata/mldsa87-p384-cert.pub")
	if err != nil {
		t.Fatal(err)
	}
	pk, err := sshsig.ParsePublicKeyLine(string(line))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := sshsig.CertificateDetails(pk)
	if err != nil {
		t.Fatal(err)
	}
	cert.SignatureKey = agentKey(cert.SignatureKey)
	l := List{Keys: []Key{{PublicKey: cert}}}
	if key, _, err := l.Revoked(pk); key == nil || err != nil {
		t.Errorf("Revoked(listed key) = %v, %v, want a match", key, err)
	}
	if key, _, err := l.Revoked(newSigner(t).PublicKey()); key != nil || err != nil {
		t.Errorf("Revoked(unlisted key) = %v, %v, want no match", key, err)
	}
}

// Text lists skip an entry for a key that is too small, while KRLs keep it. One in
// a list from a Go caller matches that key, and other lookups do not fail.
func TestRevokedMatchesSmallRSAKeys(t *testing.T) {
	small, err := ssh.NewPublicKey(&rsa.PublicKey{E: 65537, N: new(big.Int).SetBit(big.NewInt(1), 767, 1)})
	if err != nil {
		t.Fatal(err)
	}
	cert := issue(t, newSigner(t), small)
	pk := newSigner(t).PublicKey()
	lists := map[string]*List{
		"KRL": parse(t, string(krlDocument(krlRecord(krlExplicitKeys,
			ssh.Marshal(struct{ Key []byte }{small.Marshal()}))))),
	}
	for name, entry := range map[string]ssh.PublicKey{
		"key": small, "certificate": cert, "agent certificate": agentKey(cert),
	} {
		lists[name] = &List{Keys: []Key{{Line: 1, PublicKey: entry}}}
	}
	for name, l := range lists {
		t.Run(name, func(t *testing.T) {
			l.Append(&List{Keys: []Key{{Line: 2, PublicKey: pk}}})
			for _, revoked := range []ssh.PublicKey{small, cert} {
				if key, _, err := l.Revoked(revoked); err != nil || key == nil || key.Line == 2 {
					t.Errorf("Revoked(small %s) = %v, %v, want the first entry", revoked.Type(), key, err)
				}
			}
			if key, _, err := l.Revoked(pk); err != nil || key == nil || key.Line != 2 {
				t.Errorf("Revoked(second key) = %v, %v, want line 2", key, err)
			}
			if key, _, err := l.Revoked(newSigner(t).PublicKey()); key != nil || err != nil {
				t.Errorf("Revoked(unlisted key) = %v, %v, want no match", key, err)
			}
		})
	}
}

// OpenSSH cannot parse this key ID, so it must not match "cert".
func TestRevokedFailsOnAConcreteCertificateWithANULKeyID(t *testing.T) {
	cert := issue(t, newSigner(t), newSigner(t).PublicKey())
	cert.KeyId = "cert\x00x"
	data := krlDocument(krlCertRecord(krlRecord(krlKeyID, ssh.Marshal(struct{ ID string }{"cert"}))))
	key, _, err := parse(t, string(data)).Revoked(cert)
	if key != nil || err == nil || !strings.Contains(err.Error(), "NUL byte") {
		t.Errorf("Revoked() = %+v, %v, want a NUL byte error", key, err)
	}
}

// OpenSSH refuses a KRL whose CA key is an RSA key under 1024 bits, but keeps
// explicit keys as opaque blobs.
func TestKRLRejectsSmallRSACAKeys(t *testing.T) {
	n := new(big.Int).Lsh(big.NewInt(1), 1022)
	small := ssh.Marshal(struct {
		Name string
		E, N *big.Int
	}{ssh.KeyAlgoRSA, big.NewInt(65537), n.Add(n, big.NewInt(1))})
	data := krlDocument(krlRecord(krlCertificates, ssh.Marshal(struct{ CA, Reserved []byte }{CA: small})))
	_, err := Parse(bytes.NewReader(data))
	if err == nil || !strings.Contains(err.Error(), "invalid KRL public key: RSA key size 1023 is below the minimum of 1024") {
		t.Errorf("Parse(small CA) error = %v, want the minimum size error", err)
	}
	section := ssh.Marshal(struct{ Key []byte }{small})
	if _, err := Parse(bytes.NewReader(krlDocument(krlRecord(krlExplicitKeys, section)))); err != nil {
		t.Errorf("Parse(small explicit key) error = %v, want nil", err)
	}
}

func TestKRLRejectsDSACAKeys(t *testing.T) {
	ca := ssh.Marshal(struct{ CA, Reserved []byte }{CA: newDSASigner(t).PublicKey().Marshal()})
	_, err := Parse(bytes.NewReader(krlDocument(krlRecord(krlCertificates, ca))))
	const want = "invalid KRL public key: ssh: unknown key algorithm: ssh-dss"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("Parse() error = %v, want %q", err, want)
	}
}
