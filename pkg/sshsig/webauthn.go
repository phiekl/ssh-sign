// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"bytes"
	"encoding/base64"
	"errors"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
	"pxy.se/go/ssh-sign/internal/helper"
)

// OpenSSH accepts both WebAuthn signature names for each ECDSA security
// key, whether or not a certificate holds the key.
var webAuthnFormats = map[string][]string{
	ssh.KeyAlgoSKECDSA256: {
		"webauthn-" + ssh.KeyAlgoSKECDSA256,
		"webauthn-" + ssh.CertAlgoSKECDSA256v01,
	},
	KeyAlgoSKECDSA384: {
		"webauthn-" + KeyAlgoSKECDSA384,
		"webauthn-" + CertAlgoSKECDSA384v01,
	},
}

// webAuthnFields extends the native flags and counter with the browser's
// origin, client data and the authenticator's extensions.
type webAuthnFields struct {
	Flags      byte
	Counter    uint32
	Origin     string
	ClientData []byte
	Extensions []byte
}

func parseSecurityKeyFields(
	keyType string, sig *ssh.Signature,
) (*SecurityKeyFields, *webAuthnFields, error) {
	if !slices.Contains(webAuthnFormats[keyType], sig.Format) {
		var fields SecurityKeyFields
		if err := ssh.Unmarshal(sig.Rest, &fields); err != nil {
			return nil, nil, err
		}
		return &fields, nil, nil
	}
	var web webAuthnFields
	if err := ssh.Unmarshal(sig.Rest, &web); err != nil {
		return nil, nil, err
	}
	if !helper.ValidCString(web.Origin) || strings.ContainsRune(web.Origin, '"') {
		return nil, nil, errors.New("invalid WebAuthn origin")
	}
	// Assertions cannot contain attested credential data. The extension
	// flag must agree with the presence of extension bytes.
	hasExtensions := web.Flags&0x80 != 0
	if web.Flags&0x40 != 0 || hasExtensions != (len(web.Extensions) != 0) {
		return nil, nil, errors.New("invalid WebAuthn flags")
	}
	return &SecurityKeyFields{Flags: web.Flags, Counter: web.Counter}, &web, nil
}

// checkChallenge matches OpenSSH's fixed clientData prefix. Other fields
// such as crossOrigin may follow and are covered by the signature too.
func (w *webAuthnFields) checkChallenge(data []byte) error {
	challenge := base64.RawURLEncoding.EncodeToString(data)
	prefix := `{"type":"webauthn.get","challenge":"` + challenge +
		`","origin":"` + helper.CString(w.Origin) + `"`
	if !bytes.HasPrefix(w.ClientData, []byte(prefix)) {
		return errors.New("ssh: WebAuthn client data does not match the challenge and origin")
	}
	return nil
}
