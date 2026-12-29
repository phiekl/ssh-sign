// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"pxy.se/go/ssh-sign/internal/sshtest"
)

// The certificate is for goldenSKECDSA384Key.
const goldenSKECDSA384Cert = sshtest.SKECDSA384Cert

// OpenSSH 10.7's test authenticator signed goldenData with keys enrolled
// with -O no-touch-required.
const goldenSKECDSA256NoTouch = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAH8AAAAic2stZWNkc2Etc2hhMi1uaXN0cDI1NkBvcGVuc3NoLmNvbQ
AAAAhuaXN0cDI1NgAAAEEEwgZrGWQsfs5x5Qml3zNjSONxj2fVVvGC695vTcdUsoFXEsJX
BxwrISbSM0nbc9s/Z2UQWyVhlQXT4tYSsjahDwAAAARzc2g6AAAABGZpbGUAAAAAAAAABn
NoYTUxMgAAAHgAAAAic2stZWNkc2Etc2hhMi1uaXN0cDI1NkBvcGVuc3NoLmNvbQAAAEkA
AAAgWssLpKTeatesXKQY9wS/DEblORPKBkc0QyGXfU1SeMAAAAAhALDR4SdLgJbBZx+KWM
EHzq95f5F9xg0TQPU/ialna2ixABI0Vng=
-----END SSH SIGNATURE-----
`

const goldenSKECDSA384NoTouch = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAJ8AAAAic2stZWNkc2Etc2hhMi1uaXN0cDM4NEBvcGVuc3NoLmNvbQ
AAAAhuaXN0cDM4NAAAAGEEX0vxBe937uNXNhWemegEdzcyFdUDbtEYIozyEZRxt+vKtPQ7
aQE8OafMl0FllpAHAswxD05ZKIf1cHvjrYzoKFeyO0vFZqzimHoa124CVYgXCkt5BkIYnn
vh13mbl9B1AAAABHNzaDoAAAAEZmlsZQAAAAAAAAAGc2hhNTEyAAAAmAAAACJzay1lY2Rz
YS1zaGEyLW5pc3RwMzg0QG9wZW5zc2guY29tAAAAaQAAADEAtowugR+4iVh0dd4G33VbzR
owJAoHdmtU5YSgY6zDEfhQkaDU6F9vq6C/sFybMiLiAAAAMAmGQeCsxPvj6KsQn2gYS3jY
UotER+ugoCVHwJGSuoilPs033QHMfuzW1OJgz+msaQASNFZ4
-----END SSH SIGNATURE-----
`

func TestSecurityKeyVerifyRequiresUserPresence(t *testing.T) {
	for _, tt := range []struct {
		name, armored string
		touched       bool
	}{
		{"P256 with touch", goldenSKECDSA, true},
		{"P256 without touch", goldenSKECDSA256NoTouch, false},
		{"P384 with touch", goldenSKECDSA384, true},
		{"P384 without touch", goldenSKECDSA384NoTouch, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sig, err := SignatureRead(strings.NewReader(tt.armored))
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(strings.NewReader(goldenData), sig); err != nil {
				t.Fatalf("Verify() error = %v", err)
			}
			err = sig.PublicKey.Verify(signedDataFor(t, sig), sig.Signature)
			if tt.touched {
				if err != nil {
					t.Errorf("PublicKey.Verify() error = %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "user presence") {
				t.Errorf("PublicKey.Verify() error = %v, want a user presence error", err)
			}
		})
	}
}

func TestSKECDSA384Certificate(t *testing.T) {
	pk, err := ParsePublicKeyLine(goldenSKECDSA384Cert)
	if err != nil {
		t.Fatal(err)
	}
	if got := OpenSSHKeyName(pk); got != "ECDSA384-SK-CERT" {
		t.Errorf("OpenSSHKeyName() = %q, want ECDSA384-SK-CERT", got)
	}
	// x/crypto cannot marshal a P-384 security key certificate itself.
	cert, err := CertificateDetails(pk)
	if err != nil {
		t.Fatal(err)
	}
	if got := PublicKeyString(cert); got != goldenSKECDSA384Cert {
		t.Error("PublicKeyString() changed the certificate")
	}
	if err := CertificateValidAt(cert, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := CheckKeyType(cert); err != nil {
		t.Errorf("CheckKeyType() error = %v", err)
	}
	sig, err := SignatureRead(strings.NewReader(goldenSKECDSA384))
	if err != nil {
		t.Fatal(err)
	}
	sig.PublicKey, err = verifiablePublicKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignatureVerify(strings.NewReader(goldenData), sig); err != nil {
		t.Errorf("SignatureVerify() error = %v", err)
	}
}

func TestSKECDSA384KeyEncoding(t *testing.T) {
	pk, err := ParsePublicKeyLine(goldenSKECDSA384Key)
	if err != nil {
		t.Fatal(err)
	}
	if got := OpenSSHKeyName(pk); got != "ECDSA384-SK" {
		t.Errorf("OpenSSHKeyName() = %q, want ECDSA384-SK", got)
	}
	var wire skECDSAWire
	if err := ssh.Unmarshal(pk.Marshal(), &wire); err != nil {
		t.Fatal(err)
	}
	wire.Application += "\x00"
	if got, err := ParsePublicKeyBlob(ssh.Marshal(wire)); err != nil || !bytes.Equal(got.Marshal(), pk.Marshal()) {
		t.Fatalf("ParsePublicKeyBlob() = %v, %v, want the normalized key", got, err)
	}
	wire.Application += "extra"
	badApp := ssh.Marshal(wire)
	wire.Application = "ssh:"
	wire.Curve = "nistp256"
	badCurve := ssh.Marshal(wire)
	wire.Curve = "nistp384"
	wire.Key = make([]byte, len(wire.Key))
	for name, blob := range map[string][]byte{
		"application": badApp,
		"curve":       badCurve,
		"point":       ssh.Marshal(wire),
		"truncated":   pk.Marshal()[:40],
		"trailing":    append(pk.Marshal(), 0),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParsePublicKeyBlob(blob); err == nil {
				t.Error("ParsePublicKeyBlob() accepted a malformed security key")
			}
		})
	}
}

func TestSKECDSASignatureSizeLimit(t *testing.T) {
	for name, armored := range map[string]string{
		"P256": goldenSKECDSA,
		"P384": goldenSKECDSA384,
	} {
		t.Run(name, func(t *testing.T) {
			sig, err := SignatureRead(strings.NewReader(armored))
			if err != nil {
				t.Fatal(err)
			}
			var parts struct{ R, S []byte }
			if err := ssh.Unmarshal(sig.Signature.Blob, &parts); err != nil {
				t.Fatal(err)
			}
			parts.R = append(make([]byte, maxMpintSize-len(parts.R)), parts.R...)
			sig.Signature.Blob = ssh.Marshal(parts)
			if err := Verify(strings.NewReader(goldenData), sig); err != nil {
				t.Errorf("Verify rejected a padded signature: %v", err)
			}
			parts.R = append([]byte{0}, parts.R...)
			sig.Signature.Blob = ssh.Marshal(parts)
			if err := Verify(strings.NewReader(goldenData), sig); err == nil {
				t.Error("Verify accepted an oversized mpint")
			}
		})
	}
}
