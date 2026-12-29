// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// These software signatures over goldenData use the WebAuthn encoding in
// OpenSSH's PROTOCOL.u2f. OpenSSH 10.7 verifies both with either signature
// name for the curve. Only the P-384 signature carries extensions.
const goldenWebAuthn256 = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAIYAAAAic2stZWNkc2Etc2hhMi1uaXN0cDI1NkBvcGVuc3No
LmNvbQAAAAhuaXN0cDI1NgAAAEEE7LmZ/v2jeZyhfhbCcJ9/m03xqgbZpyTH6Kes
/vnkhA/UI/aK7WNwXMNeBvctzHU570Ehd05IdKpy3phawIj+3gAAAAtleGFtcGxl
Lm9yZwAAAARmaWxlAAAAAAAAAAZzaGE1MTIAAAF5AAAAK3dlYmF1dGhuLXNrLWVj
ZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAABJAAAAIB+uT/DtPBYJuM7d
uScZ8W47YUa6G/CbozkvU/Q3PfT1AAAAIQDse0HJjSP5gNgw3n3Y+AoUBqJV2vPy
HVzSGpyf+3dJhgUAAAAJAAAAE2h0dHBzOi8vZXhhbXBsZS5vcmcAAADZeyJ0eXBl
Ijoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiVTFOSVUwbEhBQUFBQkdacGJH
VUFBQUFBQUFBQUJuTm9ZVFV4TWdBQUFFRG53aXVaVEZuWnp5dEk1VW14NGtabVky
QkZrdzA5cDhHc3NwblJ3N2Y1TWZsS3JrSHQyaXdySUhvMjRRLUx5NDFGSWo1VWg0
OWJNVzU4NDdhOEFaWXAiLCJvcmlnaW4iOiJodHRwczovL2V4YW1wbGUub3JnIiwi
Y3Jvc3NPcmlnaW4iOmZhbHNlfQAAAAA=
-----END SSH SIGNATURE-----
`

const goldenWebAuthn384 = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAKYAAAAic2stZWNkc2Etc2hhMi1uaXN0cDM4NEBvcGVuc3No
LmNvbQAAAAhuaXN0cDM4NAAAAGEEgn3ycg15juNW7HC45DtSWNtw6z2Ts0E7jC2U
Wl930JGbvZMMN7OyQ+e1HgNSsU/R6U1oYwgAOkFW7QofMMtT+Jv3K1/stnxN6bkZ
p+TvuwV55M+J2B8YmNk7ZpZIJoa+AAAAC2V4YW1wbGUub3JnAAAABGZpbGUAAAAA
AAAABnNoYTUxMgAAAaAAAAArd2ViYXV0aG4tc2stZWNkc2Etc2hhMi1uaXN0cDM4
NEBvcGVuc3NoLmNvbQAAAGoAAAAxAMhULTGQ5AcG5SEon8K5JjSEx3DWqXn4dHa0
Aj/1tkcYOTng3aLyCjFIvIu/oWNEJwAAADEAjot9luAJMMc+v33gt502WSI3yC0u
N9QG5z9G7bh2y9eohr8s4qPlocmw8MrgAUP8hQAAAAkAAAATaHR0cHM6Ly9leGFt
cGxlLm9yZwAAANl7InR5cGUiOiJ3ZWJhdXRobi5nZXQiLCJjaGFsbGVuZ2UiOiJV
MU5JVTBsSEFBQUFCR1pwYkdVQUFBQUFBQUFBQm5Ob1lUVXhNZ0FBQUVEbndpdVpU
Rm5aenl0STVVbXg0a1ptWTJCRmt3MDlwOEdzc3BuUnc3ZjVNZmxLcmtIdDJpd3JJ
SG8yNFEtTHk0MUZJajVVaDQ5Yk1XNTg0N2E4QVpZcCIsIm9yaWdpbiI6Imh0dHBz
Oi8vZXhhbXBsZS5vcmciLCJjcm9zc09yaWdpbiI6ZmFsc2V9AAAABqFjdXZtgA==
-----END SSH SIGNATURE-----
`

func TestWebAuthnSignatures(t *testing.T) {
	for name, armored := range map[string]string{
		"P256": goldenWebAuthn256,
		"P384": goldenWebAuthn384,
	} {
		t.Run(name, func(t *testing.T) {
			sig, err := SignatureRead(strings.NewReader(armored))
			if err != nil {
				t.Fatal(err)
			}
			info := NewSignatureInfo(sig).Signature.SecurityKey
			if info == nil || !info.UserPresence || !info.UserVerification || info.Counter != 9 {
				t.Errorf("unexpected security key fields: %+v", info)
			}
			if err := Verify(strings.NewReader(goldenData), sig); err != nil {
				t.Fatal(err)
			}
			if err := Verify(strings.NewReader("other data"), sig); err == nil {
				t.Error("Verify accepted a signature for a different challenge")
			}
			sig.Signature.Format = strings.Replace(
				sig.Signature.Format, "@openssh.com", certificateSuffix, 1,
			)
			if err := Verify(strings.NewReader(goldenData), sig); err != nil {
				t.Errorf("Verify with the certificate signature name: %v", err)
			}
			otherCurve := "webauthn-" + ssh.KeyAlgoSKECDSA256
			if sig.PublicKey.Type() == ssh.KeyAlgoSKECDSA256 {
				otherCurve = "webauthn-" + KeyAlgoSKECDSA384
			}
			sig.Signature.Format = otherCurve
			if err := Verify(strings.NewReader(goldenData), sig); err == nil {
				t.Error("Verify accepted a signature name for another curve")
			}
		})
	}
}

func TestWebAuthnRejectsMalformedFields(t *testing.T) {
	for name, mutate := range map[string]func(*webAuthnFields){
		"attested data":      func(w *webAuthnFields) { w.Flags |= 0x40 },
		"missing extensions": func(w *webAuthnFields) { w.Extensions = nil },
		"missing flag":       func(w *webAuthnFields) { w.Flags &^= 0x80 },
		"quote in origin":    func(w *webAuthnFields) { w.Origin += `"` },
		"NUL in origin":      func(w *webAuthnFields) { w.Origin += "\x00x" },
	} {
		t.Run(name, func(t *testing.T) {
			sig := alterWebAuthnFields(t, mutate)
			if _, err := ParseSignature(Marshal(sig)); err == nil {
				t.Error("ParseSignature accepted malformed WebAuthn fields")
			}
		})
	}
}

func TestWebAuthnVerifiesClientDataAndExtensions(t *testing.T) {
	for name, mutate := range map[string]func(*webAuthnFields){
		"origin":     func(w *webAuthnFields) { w.Origin = "https://other.example" },
		"extra data": func(w *webAuthnFields) { w.ClientData = append(w.ClientData, ' ') },
		"extensions": func(w *webAuthnFields) { w.Extensions[0]++ },
	} {
		t.Run(name, func(t *testing.T) {
			sig := alterWebAuthnFields(t, mutate)
			if err := Verify(strings.NewReader(goldenData), sig); err == nil {
				t.Error("Verify accepted altered WebAuthn fields")
			}
		})
	}
}

func alterWebAuthnFields(t *testing.T, mutate func(*webAuthnFields)) *Signature {
	t.Helper()
	sig, err := SignatureRead(strings.NewReader(goldenWebAuthn384))
	if err != nil {
		t.Fatal(err)
	}
	var fields webAuthnFields
	if err := ssh.Unmarshal(sig.Signature.Rest, &fields); err != nil {
		t.Fatal(err)
	}
	mutate(&fields)
	sig.Signature.Rest = ssh.Marshal(fields)
	return sig
}
